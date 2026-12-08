"""검증을 통과한 취약점 키우기 결과의 반영 (ESC-02, ESC-05, ESC-07, EVD-05, EVD-08).

새 발견, 단독 평가, 체인, 작업 기록을 저장한다. 작업 큐가 이 함수를 작업 단위의 완료와
한 트랜잭션으로 부르므로, 도중에 실패하면 아무것도 남지 않는다.
"""

from __future__ import annotations

from sat.escalate.overlap import IMPACT_ORDER, LIKELIHOOD_ORDER, grades, link_set
from sat.escalate.prompt import KIND_ESCALATE, KIND_REEVAL
from sat.escalate.status import attacker_standing, chain_status
from sat.escalate.validate import ChainExtras, EscalateCheck, units_overlapping
from sat.models.records import (
    Assessment,
    Chain,
    ChainLink,
    ChainStatus,
    EscalationRecord,
    FindingKind,
    FindingStatus,
    MissingLink,
    OpenMissingLink,
    Origin,
)
from sat.orchestrator.queue import WorkUnit
from sat.project import Project
from sat.review.apply import register_finding
from sat.review.chunker import SourceCache

STAGE = "S3"
REASON_NOT_REESTABLISHED = "다시 평가했으나 성립하지 않았다"


def find_overlapping(project: Project, draft) -> str | None:
    """같은 종류이고 줄 범위가 겹치는 등록된 발견.

    이 단계의 워커들은 서로의 결과를 모른 채 같은 코드를 따라가므로 같은 곳을 거듭 적어 낸다.
    코드 검토의 기준(REV-26)보다 넓게, 종류가 같고 줄이 겹치면 같은 발견으로 본다.
    """
    unit = project.store.get_unit(draft.unit_id)
    rows = project.store.query(
        "SELECT finding_id, json_extract(data, '$.location[0].line_start') AS line_start, "
        "json_extract(data, '$.location[0].line_end') AS line_end FROM findings "
        "WHERE kind = ? AND status = ? AND json_extract(data, '$.location[0].bundle_path') = ? "
        "ORDER BY finding_id",
        [draft.kind, FindingStatus.REGISTERED, unit.bundle_path],
    )
    for row in rows:
        if row["line_start"] <= draft.line_end and draft.line_start <= row["line_end"]:
            return row["finding_id"]
    return None


def _mark_patch_checked(project: Project, links: list[ChainLink]) -> None:
    """ESC-16, SCP-18: 알려진 취약점을 확인된 고리로 쓴 것은 수정 여부를 원문으로 확인한 것이다.

    검증이 근거 위치가 있는 것만 확인된 고리로 받았다. 여기서는 그 사실을 발견에 남긴다.
    """
    from sat.extract.osv import UNVERIFIED_BACKPORT, UNVERIFIED_PATCH, UNVERIFIED_REACH

    settled = (UNVERIFIED_BACKPORT, UNVERIFIED_PATCH, UNVERIFIED_REACH)
    store = project.store
    for link in links:
        if not link.verified or link.evidence is None:
            continue
        finding = store.get_finding(link.finding_id)
        if finding is None or finding.kind is not FindingKind.KNOWN_VULN:
            continue
        if finding.known_vuln is None or finding.known_vuln.patch_checked:
            continue
        vuln = finding.known_vuln.model_copy(update={"patch_checked": True})
        note = (
            f"수정 여부를 원문으로 확인함: {link.evidence.bundle_path} "
            f"{link.evidence.line_start}-{link.evidence.line_end}행"
        )
        store.save_finding(
            finding.model_copy(
                update={
                    "known_vuln": vuln,
                    "verified": [*finding.verified, note],
                    "unverified": [u for u in finding.unverified if u not in settled],
                }
            )
        )


def apply_policy(project: Project, wu: WorkUnit, check: EscalateCheck) -> list[str]:
    """SRF-15: 체인의 범위 판정만 바꾼다. 상태와 등급은 건드리지 않는다."""
    store = project.store
    changed = []
    for chain_id, verdict in sorted(check.policy_verdicts.items()):
        chain = store.get_chain(chain_id)
        if chain is None or chain.policy_scope == verdict:
            continue
        store.save_chain(
            chain.model_copy(update={"policy_scope": verdict, "updated_at": store.now()})
        )
        changed.append(chain_id)
    store.log_event(
        "policy_rejudged",
        {"work_unit": wu.id, "chains": changed, "dropped": check.dropped_fields},
    )
    return changed


def _covering(chains, key: tuple[str, ...], draft) -> Chain | None:
    """새 체인의 고리를 모두 담고 있고 두 등급이 낮지 않은, 이미 성립한 체인.

    워커들은 서로의 결과를 모르므로 같은 체인의 일부나 순서만 다른 것을 거듭 적어 낸다.
    """
    wanted = frozenset(key)
    likelihood = LIKELIHOOD_ORDER[draft.likelihood.grade]
    impact = IMPACT_ORDER[draft.impact.grade]
    for chain in sorted(chains, key=lambda c: c.id):
        if chain.status is not ChainStatus.ESTABLISHED or not wanted <= link_set(chain):
            continue
        held = grades(chain)
        if held[0] >= likelihood and held[1] >= impact:
            return chain
    return None


def _signature(chain: Chain) -> tuple:
    return (
        chain.status,
        chain.attacker_standing,
        chain.likelihood.grade,
        chain.impact.grade,
        tuple(link.finding_id for link in chain.links),
    )


def apply_escalation(
    project: Project,
    wu: WorkUnit,
    check: EscalateCheck,
    source: SourceCache,
    *,
    run_id: str,
    session_id: str,
    started_at: str,
    tool_calls: int = 0,
) -> EscalationRecord:
    store = project.store
    output = check.output
    payload = wu.payload
    origin = Origin(stage=STAGE, run_id=run_id, session_id=session_id, work_unit_id=wu.id)
    limit = project.config.escalate.missing_units_max

    # 새 발견은 코드 검토와 같은 기준으로 등록한다 (ESC-07).
    refs: dict[str, str] = {}
    created_findings: list[str] = []
    for ref, draft in check.drafts.items():
        finding_id, created = find_overlapping(project, draft), False
        if finding_id is None:
            finding_id, created = register_finding(
                project, draft, store.get_unit(draft.unit_id), source, origin
            )
        refs[ref] = finding_id
        if created:
            created_findings.append(finding_id)

    def resolve(finding_id: str) -> str:
        return refs.get(finding_id, finding_id)

    assessed = []
    for assessment in output.solo_assessments:
        finding_id = resolve(assessment.finding_id)
        finding = store.get_finding(finding_id)
        if (
            finding is None
            or finding.kind is not FindingKind.SLOPPY
            or finding.status is not FindingStatus.REGISTERED
        ):
            continue
        store.save_assessment(
            Assessment(
                finding_id=finding_id,
                likelihood=assessment.likelihood,
                impact=assessment.impact,
                origin=origin,
            )
        )
        assessed.append(finding_id)

    def to_missing(draft) -> MissingLink:
        units: list[str] = []
        for ref in draft.next_locations:
            units += [u for u in units_overlapping(project, ref) if u not in units]
        return MissingLink(
            precondition=draft.precondition,
            capability=draft.capability,
            searched=draft.searched,
            next_unit_ids=units[:limit],
        )

    target = payload.get("chain_id")
    existing = {
        tuple(link.finding_id for link in chain.links): chain for chain in store.list_chains()
    }
    created_chains: list[str] = []
    replaced_chains: list[str] = []
    merged_chains: list[str] = []
    open_links: list[OpenMissingLink] = []
    index_to_id: dict[int, str] = {}
    changed = bool(created_findings)
    rewritten = any(draft.replaces for draft in output.chains)

    for index, draft in enumerate(output.chains):
        extras = check.extras.get(index) or ChainExtras()
        links = [
            ChainLink(
                finding_id=resolve(link.finding_id),
                satisfies=link.satisfies,
                gains=link.gains,
                verified=link.verified,
                evidence=link.evidence,
                asm_range=extras.asm_ranges.get(number),
            )
            for number, link in enumerate(draft.links)
        ]
        _mark_patch_checked(project, links)
        missing = [to_missing(m) for m in output.missing_links if m.chain_index == index]
        key = tuple(link.finding_id for link in links)
        replaces = draft.replaces
        if not rewritten and payload["kind"] == KIND_ESCALATE and target:
            # 영향 확대의 응답이 대상 체인을 같은 고리로 다시 적고 `replaces`만 비운 것이다.
            # 그대로 두면 아래에서 "같은 고리의 체인이 이미 있다"로 버려져, 시도한 내역과 고친
            # 등급이 남지 않는다. 대상을 고쳐 쓴 것으로 받는다.
            aimed = store.get_chain(target)
            if aimed is not None and key == tuple(link.finding_id for link in aimed.links):
                replaces = target
                rewritten = True
        # ESC-26, SRF-17: 상태와 공격자 구분은 워커가 적은 필드로 여기서 정한다.
        status, reason = chain_status(
            draft.likelihood.grade, len(missing), draft.controller, extras.assumptions
        )
        standing = attacker_standing(
            status,
            draft.attacker_model,
            extras.assumptions,
            project.config.escalate.reportable_attackers,
        )
        holds = status is ChainStatus.ESTABLISHED
        previous = store.get_chain(replaces) if replaces else existing.get(key)
        twin = existing.get(key)
        if (
            replaces
            and twin is not None
            and twin.id != replaces
            and twin.status is not ChainStatus.NEEDS_REEVALUATION
        ):
            # 고쳐 쓴 고리가 다른 체인과 똑같다. 같은 고리의 체인을 둘 두지 않고 그 체인으로 친다.
            # 다시 평가하던 대상은 아래에서 성립하지 않은 것으로 닫힌다 (ESC-17).
            merged_chains.append(twin.id)
            index_to_id[index] = twin.id
            continue
        if (
            payload["kind"] == KIND_ESCALATE
            and replaces
            and not holds
            and previous is not None
            and previous.status is ChainStatus.ESTABLISHED
        ):
            # 영향 확대는 성립한 체인을 무너뜨리지 않는다. 대상은 시도 내역만 더해 그대로 두고,
            # 고리가 모자란 확대안은 성립하지 못한 체인으로 따로 남긴다.
            target_chain = previous.model_copy(
                update={
                    "escalation_attempts": previous.escalation_attempts + draft.escalation_attempts,
                    "updated_at": store.now(),
                }
            )
            store.save_chain(target_chain)
            existing[tuple(link.finding_id for link in previous.links)] = target_chain
            replaced_chains.append(previous.id)
            if key == tuple(link.finding_id for link in previous.links):
                index_to_id[index] = previous.id
                continue
            replaces = None
            previous = existing.get(key)
        if (
            previous is not None
            and not replaces
            and previous.status is not ChainStatus.NEEDS_REEVALUATION
        ):
            # 같은 고리로 된 체인이 이미 있다. 다른 묶음에서 먼저 나온 것을 그대로 둔다.
            merged_chains.append(previous.id)
            index_to_id[index] = previous.id
            continue
        if previous is None and holds:
            # 성립한 체인에 고리가 모두 들어 있고 등급도 높지 않으면 그 체인의 일부일 뿐이다.
            cover = _covering(existing.values(), key, draft)
            if cover is not None:
                merged_chains.append(cover.id)
                index_to_id[index] = cover.id
                continue
        chain = Chain(
            id=previous.id if previous is not None else store.next_id("C"),
            hypothesis=draft.hypothesis,
            attacker_model=draft.attacker_model,
            entry_surfaces=list(dict.fromkeys(draft.entry_surfaces)),
            controller=draft.controller,
            caller_assumptions=extras.assumptions,
            attack_scenario=draft.attack_scenario,
            mitigations=draft.mitigations,
            mitigations_note=draft.mitigations_note,
            memory=draft.memory,
            affected_api=extras.affected_api,
            policy_scope=extras.policy_scope,
            cwe=draft.cwe,
            attacker_standing=standing,
            links=links,
            likelihood=draft.likelihood,
            impact=draft.impact,
            escalation_attempts=(
                (previous.escalation_attempts if previous is not None else [])
                + draft.escalation_attempts
            ),
            missing_links=missing,
            dynamic_checks=draft.dynamic_checks,
            assumptions=draft.assumptions,
            repro_draft=draft.repro_draft,
            status=status,
            status_reason=reason,
            origin=previous.origin if previous is not None and previous.origin else origin,
            updated_at=store.now(),
        )
        store.save_chain(chain)
        if previous is not None:
            existing.pop(tuple(link.finding_id for link in previous.links), None)
        existing[key] = chain
        index_to_id[index] = chain.id
        if previous is None:
            created_chains.append(chain.id)
            changed = True
        else:
            replaced_chains.append(chain.id)
            changed = changed or _signature(previous) != _signature(chain)

    for draft in output.missing_links:
        chain_id = index_to_id.get(draft.chain_index) if draft.chain_index is not None else target
        open_links.append(OpenMissingLink(chain_id=chain_id, link=to_missing(draft)))

    # 다시 평가한 체인이 응답에 없으면 성립하지 않은 것이다 (ESC-17).
    if payload["kind"] == KIND_REEVAL and target and target not in replaced_chains:
        chain = store.get_chain(target)
        if chain is not None:
            store.save_chain(
                chain.model_copy(
                    update={
                        "status": ChainStatus.NOT_ESTABLISHED,
                        "status_reason": REASON_NOT_REESTABLISHED,
                        "updated_at": store.now(),
                    }
                )
            )
            changed = True

    record = EscalationRecord(
        work_unit_id=wu.id,
        kind=payload["kind"],
        round=max(wu.round, 1),
        session_id=session_id,
        finding_ids=list(payload.get("finding_ids", [])),
        assessed_ids=sorted(assessed),
        new_finding_ids=created_findings,
        chain_ids=created_chains,
        replaced_chain_ids=replaced_chains,
        merged_chain_ids=merged_chains,
        changed=changed,
        candidate_verdicts=output.candidate_verdicts,
        missing_links=open_links,
        opened=output.opened,
        tool_calls=tool_calls,
        dropped_fields=[*check.dropped_fields, *check.dropped_hints],
        started_at=started_at,
        finished_at=store.now(),
    )
    store.execute(
        "INSERT INTO escalations (work_unit_id, data, created_at) VALUES (?, ?, ?)",
        [wu.id, record.model_dump_json(), store.now()],
    )
    return record
