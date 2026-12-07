"""검증을 통과한 검토 결과의 반영 (REV-07, REV-11 ~ REV-13, REV-26, EVD-02 ~ EVD-04, EVD-08).

검토 기록, 발견, 단위의 완료 상태를 저장한다. 작업 큐가 이 함수를 작업 단위의 완료와
한 트랜잭션으로 부르므로, 도중에 실패하면 아무것도 남지 않는다.
"""

from __future__ import annotations

import hashlib
import json

from sat.models.records import (
    CallCheck,
    Finding,
    FindingKind,
    FindingStatus,
    FlowsTo,
    FlowTarget,
    InputKind,
    InputSource,
    Location,
    Origin,
    PrimitiveSide,
    RequestType,
    ReviewRecord,
    ReviewUnit,
    Tier,
    sha256_text,
)
from sat.models.worker_io import FindingDraft, ReviewOutput
from sat.project import Project
from sat.review.chunker import SourceCache
from sat.review.tiers import tier_of
from sat.userreq.requests import OPTION_SKIP, OPTION_SUPPLIED, UNOBTAINED_KEY

STAGE = "S2"
MODE_REVIEW = "review"
MODE_PILOT = "pilot"
MODE_RECHECK = "recheck"
INJECTION_CATEGORY = "검토자 조작 시도"
OTHER_TAG = "기타"


def group_id(kind: str, category: str, draft: FindingDraft) -> str:
    """REV-11: 같은 패턴이 반복되면 한 그룹으로 묶는다."""
    key = "|".join(
        [
            kind,
            category,
            draft.precondition.tag if draft.precondition else "",
            draft.capability.tag if draft.capability else "",
        ]
    )
    return "G-" + hashlib.sha256(key.encode()).hexdigest()[:10]


def find_same(project: Project, finding: Finding) -> str | None:
    """REV-26: 종류가 같고, 줄 범위가 겹치고, 분류나 능력 태그가 같으면 같은 발견이다."""
    location = finding.location[0]
    rows = project.store.query(
        "SELECT finding_id, data FROM findings WHERE kind = ? AND status = ? "
        "AND json_extract(data, '$.location[0].bundle_path') = ? ORDER BY finding_id",
        [finding.kind, FindingStatus.REGISTERED, location.bundle_path],
    )
    for row in rows:
        other = json.loads(row["data"])
        other_location = other["location"][0]
        overlaps = (
            other_location["line_start"] <= location.line_end
            and location.line_start <= other_location["line_end"]
        )
        if not overlaps:
            continue
        same_category = other["category"] == finding.category
        other_tag = (other.get("capability") or {}).get("tag")
        same_tag = finding.capability is not None and other_tag == finding.capability.tag
        if same_category or same_tag:
            return row["finding_id"]
    return None


def make_location(unit: ReviewUnit, start: int, end: int, source: SourceCache) -> Location:
    """EVD-02, EVD-03: 스니펫은 워커가 적은 것이 아니라 원문에서 다시 읽은 것을 싣는다."""
    snippet = "\n".join(text for _, text in source.text(unit.bundle_path, [(start, end)]))
    return Location(
        bundle_path=unit.bundle_path,
        line_start=start,
        line_end=end,
        symbol=unit.symbol,
        container_path=unit.container_path,
        snippet=snippet or " ",
        snippet_sha256=sha256_text(snippet or " "),
        native=unit.native,
        byte_offset=unit.byte_offset,
    )


def register_finding(
    project: Project,
    draft: FindingDraft,
    unit: ReviewUnit,
    source: SourceCache,
    origin: Origin,
) -> tuple[str, bool]:
    """발견을 등록한다. 이미 같은 발견이 있으면 그 ID를 돌려준다. (ID, 새로 등록했는지)"""
    store = project.store
    category, tier, flows_to = draft.category, None, None
    if draft.kind is FindingKind.SLOPPY:
        # REV-31: 갈래는 분류에서 기계적으로 정한다. 표에 있는 분류는 표의 이름으로 맞춘다.
        tier, category = tier_of(draft.category, project.config)
        flows_to = draft.flows_to if tier is Tier.ASSIST else None
    finding = Finding(
        id="F-000000",
        kind=draft.kind,
        category=category,
        location=[make_location(unit, draft.line_start, draft.line_end, source)],
        rationale=draft.rationale,
        precondition=draft.precondition,
        capability=draft.capability,
        constraints=draft.constraints,
        trust_assumption=draft.trust_assumption,
        tier=tier,
        flows_to=flows_to,
        inputs=draft.inputs,
        entry_kind=draft.entry_kind if draft.kind is FindingKind.ENTRY else None,
        verified=draft.verified,
        unverified=draft.unverified,
        group_id=group_id(draft.kind, category, draft),
        origin=origin,
    )
    existing = find_same(project, finding)
    if existing is not None:
        return existing, False
    finding = finding.model_copy(update={"id": store.next_id("F")})
    store.add_finding(finding)
    return finding.id, True


def apply_review(
    project: Project,
    work_unit_id: str,
    payload: dict,
    output: ReviewOutput,
    call_checks: dict[str, CallCheck],
    source: SourceCache,
    *,
    run_id: str,
    session_id: str,
    started_at: str,
    mode: str = MODE_REVIEW,
) -> dict[str, int]:
    """검토 결과를 저장한다.

    방식(`mode`)에 따라 남기는 것이 다르다.

    - 본 검토와 시험 실행: 발견, 검토 기록, 단위의 완료 상태를 모두 남긴다. 시험 실행은 본
      검토와 같은 프롬프트와 검증을 쓰므로, 그 결과를 버리지 않고 본 검토가 이어받는다.
    - 재검토: 발견과 검토 기록을 남기고, 이번에 새로 나온 부실 코드를 기록에 표시한다.
      단위의 완료 상태는 건드리지 않는다.
    """
    store = project.store
    origin = Origin(stage=STAGE, run_id=run_id, session_id=session_id, work_unit_id=work_unit_id)
    units = {u["unit_id"]: u for u in payload["units"]}
    records = {u["unit_id"]: store.get_unit(u["unit_id"]) for u in payload["units"]}
    stats = {"findings": 0, "merged": 0, "units_done": 0}
    by_unit: dict[str, list[str]] = {unit_id: [] for unit_id in units}
    new_sloppy: dict[str, list[str]] = {unit_id: [] for unit_id in units}
    skipped: dict[str, dict[str, int]] = {unit_id: {} for unit_id in units}

    for draft in output.findings:
        unit = records[draft.unit_id]
        if draft.kind is FindingKind.SLOPPY:
            tier, category = tier_of(draft.category, project.config)
            if tier is Tier.OTHER:
                # REV-31: `그 밖` 갈래의 분류로 적힌 것은 등록하지 않고 수만 남긴다.
                counts = skipped[draft.unit_id]
                counts[category] = counts.get(category, 0) + 1
                stats["skipped_other"] = stats.get("skipped_other", 0) + 1
                continue
        finding_id, created = register_finding(project, draft, unit, source, origin)
        by_unit[draft.unit_id].append(finding_id)
        stats["findings" if created else "merged"] += 1
        if created and draft.kind is FindingKind.SLOPPY:
            new_sloppy[draft.unit_id].append(finding_id)

    for suspect in output.injection_suspects:
        unit = records.get(suspect.unit_id)
        if unit is None:
            continue
        # REV-12: 검토자에게 지시하는 텍스트는 따르지 않고 그 자체를 발견으로 기록한다.
        draft = FindingDraft(
            kind=FindingKind.SLOPPY,
            category=INJECTION_CATEGORY,
            unit_id=suspect.unit_id,
            line_start=suspect.line_start,
            line_end=suspect.line_end,
            snippet=suspect.text,
            rationale=f"코드 안에 검토자에게 지시하는 형태의 텍스트가 있다: {suspect.text[:200]}",
            precondition=PrimitiveSide(
                tag=OTHER_TAG, text="대상의 코드나 문자열에 글을 심을 수 있다"
            ),
            capability=PrimitiveSide(tag=OTHER_TAG, text="자동 검토 도구의 판정을 바꾸려 시도한다"),
            inputs=[InputSource(kind=InputKind.UNKNOWN, note="대상 바이너리에 든 문자열이다")],
            flows_to=FlowsTo(
                target=FlowTarget.UNKNOWN, basis="대상의 코드가 아니라 검토 도구를 겨냥한 글이다"
            ),
            verified=["해당 줄에 지시문 형태의 텍스트가 있다"],
            unverified=["의도된 것인지는 알 수 없다"],
        )
        end = min(suspect.line_end, unit.line_end)
        start = min(suspect.line_start, end)
        draft = draft.model_copy(update={"line_start": start, "line_end": end})
        finding_id, created = register_finding(project, draft, unit, source, origin)
        by_unit[suspect.unit_id].append(finding_id)
        stats["findings" if created else "merged"] += 1

    for signal in output.unobtained:
        unit = records.get(signal.unit_id)
        if unit is None:
            continue
        # REV-13: 실행 중에 코드를 들여오는 징후는 미확보 코드로 등록하고 자료를 요청한다.
        project.requests.create(
            type=RequestType.MATERIAL,
            reason=(
                f"검토 중 실행 중에 코드를 들여오는 징후를 발견했다. {unit.symbol} "
                f"({unit.bundle_path} {signal.line_start}-{signal.line_end}행): {signal.rationale}"
            ),
            todo=(
                "들여오는 코드(이름으로 올리는 다른 라이브러리, 내려받아 실행하는 파일)를 따로 "
                "얻었으면 `sat add <프로젝트> <파일>`로 넣은 뒤 "
                f"`{OPTION_SUPPLIED}`을 고르고 추출을 다시 실행한다. 얻을 수 없으면 "
                f"`{OPTION_SKIP}`을 고른다. SAT는 대상을 실행하지 않으므로 스스로 얻지 않는다."
            ),
            options=[OPTION_SUPPLIED, OPTION_SKIP],
            affected_units=[signal.unit_id],
            dedupe_key=f"{UNOBTAINED_KEY}{unit.bundle_path}",
        )

    for result in output.units:
        unit = units[result.unit_id]
        record = ReviewRecord(
            unit_id=result.unit_id,
            work_unit_id=work_unit_id,
            session_id=session_id,
            part=unit["part"],
            verdict=result.verdict,
            summary=result.summary,
            calls_reported=result.calls,
            call_check=call_checks[result.unit_id],
            finding_ids=sorted(set(by_unit[result.unit_id])),
            new_finding_ids=sorted(new_sloppy[result.unit_id]) if mode == MODE_RECHECK else [],
            decompiler_doubts=[doubt for doubt in result.decompiler_doubts if doubt.strip()],
            entry_candidate=result.entry_candidate,
            skipped_categories=dict(sorted(skipped[result.unit_id].items())),
            started_at=started_at,
            finished_at=store.now(),
        )
        store.execute(
            "INSERT INTO reviews (unit_id, work_unit_id, data, created_at) VALUES (?, ?, ?, ?)",
            [result.unit_id, work_unit_id, record.model_dump_json(), store.now()],
        )
        if mode == MODE_RECHECK:
            continue
        # REV-05: 조각으로 나뉜 단위는 모든 조각이 검토되어야 완료이다.
        done_parts = store.scalar(
            "SELECT COUNT(DISTINCT json_extract(data, '$.part')) FROM reviews WHERE unit_id = ?",
            [result.unit_id],
        )
        if done_parts >= unit["parts"]:
            store.mark_unit_reviewed(result.unit_id)
            stats["units_done"] += 1
    if stats.get("skipped_other"):
        totals: dict[str, int] = {}
        for counts in skipped.values():
            for category, count in counts.items():
                totals[category] = totals.get(category, 0) + count
        store.log_event(
            "other_tier_skipped",
            {"work_unit": work_unit_id, "by_category": dict(sorted(totals.items()))},
        )
    return stats
