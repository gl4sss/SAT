"""취약점 키우기 단계(S3)의 실행 (요구 명세서 5.5절, ORC-03).

1라운드에서 묶음마다 단독 평가와 체인 구성을 하고, 그 뒤의 라운드에서 빠진 고리 탐색과 영향
확대를 한다. 각 라운드의 계획은 직전 라운드의 기록에서 결정적으로 나온다. LLM은 주입받은
워커 함수만 부른다.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

from sat.attack_surface import ALL, expand
from sat.config import TRIAGE_STAGE, WEB_SEARCH_OFF
from sat.escalate import control, overlap
from sat.escalate.apply import STAGE, apply_escalation, apply_policy
from sat.escalate.bundles import BUNDLE_SCHEME, build_bundles, load_input, plan_stats
from sat.escalate.candidates import link_candidates
from sat.escalate.prompt import (
    KIND_BUNDLE,
    KIND_ESCALATE,
    KIND_FOCUS,
    KIND_MISSING,
    KIND_POLICY,
    KIND_REEVAL,
    OTHER_CHAINS_MAX,
    build_escalate_prompt,
    policy_documents,
    prompt_version,
)
from sat.escalate.triage import (
    KIND_TRIAGE,
    META_TRIAGE,
    ROUND_TRIAGE,
    apply_triage,
    build_triage_prompt,
    select,
    triage_enabled,
    triage_payloads,
    validate_triage,
)
from sat.escalate.validate import unit_at, validate_escalation, validate_policy
from sat.extract.policy import META_POLICY, sync_policy
from sat.models import worker_schema
from sat.models.records import (
    AttackerStanding,
    Chain,
    ChainStatus,
    EscalationRecord,
    FindingKind,
    FindingStatus,
    Likelihood,
    PolicyScope,
    RequestType,
)
from sat.orchestrator import stages
from sat.orchestrator.queue import (
    BLOCKED,
    DONE,
    FAILED,
    PENDING,
    RETIRED,
    RUNNING,
    Validation,
    WorkUnit,
    run_stage,
)
from sat.project import EVIDENCE_DIR, Project
from sat.review.chunker import SourceCache
from sat.review.run import (
    BUDGET_KEY,
    _decision,
    _preflight_request,
    add_usage,
    failed_call,
    over_budget,
    preflight,
    save_rejected,
    stage_worker,
    start_run,
)
from sat.userreq.requests import OPTION_EXEMPT, OPTION_PROCEED, OPTION_RETRY, OPTION_STOP

META_STATE = "escalate_state"
META_EXEMPT = "escalate_exempt"
META_HANDLED = "escalate_failed_handled"
# 오탐 표시를 되돌린 발견. 체인 ID → 다시 평가할 때 함께 줄 발견 ID.
META_RESTORED = "escalate_restored"
FAILED_KEY = "escalate-failed:"
ACTIVE = (PENDING, RUNNING, BLOCKED, FAILED)
MAX_PASSES = 8
# 사용자가 지정한 체인의 작업은 탐색의 라운드와 섞이지 않게 따로 둔다 (ESC-23).
ROUND_FOCUS = 90

# 범위 판정만 다시 하는 작업도 탐색의 라운드와 섞이지 않게 따로 둔다 (SRF-15).
ROUND_POLICY = 80
# 사용자가 지정해 한 번 더 돌리는 묶음 작업도 탐색의 라운드와 섞이지 않게 따로 둔다.
ROUND_AGAIN = 95
POLICY_BATCH = 10
META_POLICY_SEEN = "escalate_policy_seen"
META_BUNDLE_PLAN = "escalate_bundle_plan"
BUNDLE_PLAN_KEY = "bundle-plan"
# 앞선 묶음 계획을 두고 한 `중단` 응답. 계획이 달라지면 새 계획을 두고 다시 묻는다.
OLD_PLAN_SUFFIX = ":앞선 계획"
# 명세나 문맥이 바뀌어 상태나 공격자 구분이 달라진 체인. 영향 확대를 계획할 때까지 적어 둔다.
META_REJUDGED = "escalate_rejudged_chains"

_POLICY_ORDER = {PolicyScope.IN: 0, PolicyScope.UNKNOWN: 1, PolicyScope.OUT: 2}


def on_selected_surface(selected: tuple[str, ...], chain: Chain) -> bool:
    """체인이 선택한 공격 표면으로 들어오는지 (SRF-10, SRF-11)."""
    return bool(expand(selected) & set(chain.entry_surfaces or ()))


def _focus_rank(project: Project, chain: Chain) -> tuple:
    """라운드의 상한 안에서 체인을 고르는 순서 (ESC-09).

    맨 앞의 열쇠는 공격자 구분이다. `그 밖의 공격자`인 체인은 `보고할 만한 공격자`인 체인을 모두
    고른 뒤에 고른다. 그다음은 선택한 진입 경로(SRF-10), 등급의 순이고, 범위 문서가 있으면 같은
    등급 안에서 `범위 안`, `불명`, `범위 밖`의 순이다. 순서만 정하며 대상에서 빼지 않는다.
    """
    standing = 1 if chain.attacker_standing is AttackerStanding.OTHER else 0
    selected = project.config.scope.attack_surfaces
    surface = 0 if ALL in selected or on_selected_surface(selected, chain) else 1
    likelihood, impact = overlap.grades(chain)
    policy = _POLICY_ORDER[chain.policy_scope.scope] if chain.policy_scope is not None else 1
    return (standing, surface, -likelihood, -impact, policy, -len(chain.links), chain.id)


REASON_NOTHING_NEW = "새 프리미티브나 새 체인이 더 나오지 않았다"
REASON_ROUND_LIMIT = "설정한 반복 횟수에 도달했다"
REASON_NOTHING_LEFT = "더 찾아볼 빠진 고리와 확대할 체인이 없다"
REASON_BUDGET = "사용량 한도에 도달했다"
REASON_ALL_LINKS_GONE = "모든 고리가 조합에서 빠졌다"
REASON_EXEMPTED = "다시 평가하는 데 실패했고 사용자가 면제했다"
REASON_ROUND_CAP = "라운드의 작업 상한을 넘었다"


class EscalateError(RuntimeError):
    pass


class Worker(Protocol):
    """워커가 갖춰야 할 호출 형태. 실제 구현은 sat.worker.codex.CodexRunner이다."""

    def call(self, prompt: str, schema: dict, *, web_search: str, cwd): ...


@dataclass
class EscalateSummary:
    status: str = "완료"
    message: str = ""
    planned: int = 0
    completed: int = 0
    failed_attempts: int = 0
    split: int = 0
    given_up: list[str] = field(default_factory=list)
    round: int = 1
    finish_reason: str | None = None
    stage: str = "S3"
    # ESC-23: 지정한 체인마다의 결과. 체인 ID, 앞뒤의 상태와 등급, 끝났는지, 실패한 사유.
    focus: list[dict] = field(default_factory=list)
    again: list[dict] = field(default_factory=list)
    # ESC-28: 묶음 계획. 묶음의 수, 발견 하나가 실린 평균 횟수, 예상 작업 수.
    bundle_plan: dict | None = None
    # CTX-05: 통제 인자 명세에서 거부한 항목의 사유.
    control_problems: list[str] = field(default_factory=list)


def policy_schema() -> dict:
    return worker_schema("worker_policy_output")


def escalate_schema() -> dict:
    return worker_schema("worker_escalate_output")


def triage_schema() -> dict:
    return worker_schema("worker_triage_output")


# ---------------------------------------------------------------- 상태


def _fresh_state() -> dict:
    return {"round": 1, "current": [], "finished": False, "reason": None, "history": []}


def load_state(project: Project) -> dict:
    return project.store.get_meta(META_STATE, _fresh_state())


def _held_units(project: Project) -> list[WorkUnit]:
    """실패해서 닫았고, 사용자의 응답을 기다리고 있는 작업 단위."""
    pending = project.requests.pending_keys()
    return [wu for wu in project.queue.list(STAGE, RETIRED) if f"{FAILED_KEY}{wu.id}" in pending]


def refresh_gate_meta(project: Project) -> dict[str, int]:
    """G3이 보는 수치를 상태에서 다시 센다."""
    store = project.store
    exempt = set(store.get_meta(META_EXEMPT, []))
    rows = store.query(
        "SELECT finding_id FROM findings WHERE kind = ? AND status = ? "
        "AND finding_id NOT IN (SELECT finding_id FROM assessments)",
        [FindingKind.SLOPPY, FindingStatus.REGISTERED],
    )
    pending_solo = len({row["finding_id"] for row in rows} - exempt)
    waiting = [wu for state in ACTIVE for wu in project.queue.list(STAGE, state)]
    waiting += _held_units(project)
    candidates = sum(len(wu.payload.get("candidates", [])) for wu in waiting)
    reevaluate = store.scalar(
        "SELECT COUNT(*) FROM chains WHERE status = ?", [ChainStatus.NEEDS_REEVALUATION]
    )
    with store.transaction():
        store.set_meta(stages.META_PENDING_SOLO, pending_solo)
        store.set_meta(stages.META_PENDING_CANDIDATES, candidates + reevaluate)
    return {"pending_solo": pending_solo, "pending_candidates": candidates + reevaluate}


# ---------------------------------------------------------------- 계획


def _plan(project: Project, payloads: list[dict], round: int) -> list[str]:
    """작업 단위를 넣는다. 이미 있는 것 뒤에 이어서 번호를 매긴다."""
    if not payloads:
        return []
    last = project.store.scalar("SELECT COUNT(*) FROM work_units WHERE stage = ?", [STAGE])
    units = [
        WorkUnit(
            id=f"{STAGE}-{last + number:06d}",
            stage=STAGE,
            kind=payload["kind"],
            payload=payload,
            round=round,
        )
        for number, payload in enumerate(payloads, start=1)
    ]
    project.queue.plan(units)
    return [wu.id for wu in units]


def _registered(project: Project, finding_ids: list[str]) -> tuple[list[str], list[str]]:
    """조합에 쓸 수 있는 발견과 빠진 발견으로 나눈다. 순서를 지키고 겹치는 것은 뺀다."""
    kept: list[str] = []
    removed: list[str] = []
    for finding_id in dict.fromkeys(finding_ids):
        finding = project.store.get_finding(finding_id)
        usable = finding is not None and finding.status is FindingStatus.REGISTERED
        (kept if usable else removed).append(finding_id)
    return kept, removed


def _context_units(project: Project, finding_ids: list[str]) -> list[str]:
    units = set()
    for finding_id in finding_ids:
        finding = project.store.get_finding(finding_id)
        if finding is None or not finding.location:
            continue
        location = finding.location[0]
        unit = unit_at(project, location.bundle_path, location.line_start, location.line_end)
        if unit is not None:
            units.add(unit)
    return sorted(units)


def plan_base(project: Project) -> list[str]:
    """묶음마다 1라운드의 작업 단위를 만든다 (ESC-14, WRK-02).

    새 발견이 더해진 묶음과, 단독 평가가 없는 부실 코드가 남은 묶음만 계획한다. 그래서 여러 번
    불러도 같은 작업이 다시 생기지 않는다.
    """
    store = project.store
    queue = project.queue
    data = load_input(project)
    if triage_enabled(project):
        # ESC-22: 선별 평가에서 걸러진 부실 코드는 체인 구성의 재료에서 뺀다.
        for finding_id in select(project).dropped:
            data.findings.pop(finding_id, None)
            data.unit_of.pop(finding_id, None)
            data.order.pop(finding_id, None)
    bundles = build_bundles(project, data)
    limit = project.config.escalate.candidates_max
    # 묶음의 모양을 정하는 설정. 사용자가 고치면 아직 하지 않은 묶음 작업을 다시 계획한다 (ESC-28).
    settings = [project.config.escalate.reach_depth, project.config.escalate.bundle_max_findings]

    bundle_units = [wu for wu in queue.list(STAGE) if wu.payload["kind"] == KIND_BUNDLE]
    # 묶는 방식이 바뀌었으면, 앞선 방식으로 계획해 두고 아직 하지 않은 작업은 닫는다.
    for wu in bundle_units:
        if wu.state != PENDING:
            continue
        if wu.payload.get("scheme", 1) != BUNDLE_SCHEME:
            queue.retire(wu.id, "묶는 방식이 바뀌어 다시 계획함")
        elif wu.payload.get("settings", settings) != settings:
            queue.retire(wu.id, "묶음을 만드는 설정이 바뀌어 다시 계획함")
    bundle_units = [wu for wu in queue.list(STAGE) if wu.payload["kind"] == KIND_BUNDLE]
    # 이미 어느 묶음 작업에 실린 발견. 닫은 작업의 것은 세지 않는다.
    covered: set[str] = set()
    for wu in bundle_units:
        if wu.state != RETIRED:
            covered.update(wu.payload["finding_ids"])

    # 원문을 따라가며 평가한 부실 코드. 선별 평가만 받은 것은 아직 그렇게 평가하지 않은 것이다.
    assessed = {
        row["finding_id"]
        for row in store.query(
            "SELECT finding_id FROM assessments "
            "WHERE COALESCE(json_extract(data, '$.triage'), 0) = 0"
        )
    }

    def handled(finding_id: str) -> bool:
        """다른 작업이 이미 다룬 발견인지. 이런 발견은 묶음을 다시 계획할 사유가 아니다.

        이 단계에서 찾은 발견은 찾은 작업이 평가했다. 선별에서 걸러졌다가 묶음 작업이 원문을
        따라가다 다시 찾아 평가한 부실 코드도 그렇다 (ESC-22).
        """
        finding = data.findings.get(finding_id)
        return finding is None or finding.origin.stage == STAGE or finding_id in assessed

    def fresh(bundle) -> bool:
        # 어느 작업에도 실린 적이 없는 발견이 있을 때만 다시 계획한다. 묶음의 경계는 발견이
        # 하나 늘어도 밀리므로, 묶음마다 따로 견주면 같은 일을 거듭 계획하게 된다.
        return any(fid not in covered and not handled(fid) for fid in bundle.finding_ids)

    replan = {bundle.key for bundle in bundles if fresh(bundle)}
    for wu in bundle_units:
        if wu.state == PENDING and wu.payload["bundle"] in replan:
            queue.retire(wu.id, "묶음에 새 발견이 더해져 다시 계획함")

    # 이미 다룬 발견 때문에 다시 계획해 둔 작업은 할 일이 없다. 끝난 묶음을 한 번 더 도는 것이다.
    finished: set[str] = set()
    for wu in bundle_units:
        if wu.state == DONE:
            finished.update(wu.payload["finding_ids"])
    for wu in bundle_units:
        if wu.state != PENDING or wu.payload["bundle"] in replan:
            continue
        if wu.payload.get("scheme", 1) != BUNDLE_SCHEME or wu.payload.get("assess_ids"):
            continue
        members = wu.payload["finding_ids"]
        if all(fid in finished or handled(fid) for fid in members) and not all(
            fid in finished for fid in members
        ):
            queue.retire(wu.id, "다른 작업이 이미 다룬 발견만 더해진 묶음이라 닫음")

    owned = set(assessed)
    owned |= set(store.get_meta(META_EXEMPT, []))
    for state in ACTIVE:
        for wu in queue.list(STAGE, state):
            owned |= set(wu.payload.get("assess_ids", []))
    for wu in _held_units(project):
        owned |= set(wu.payload.get("assess_ids", []))

    payloads = []
    for bundle in bundles:
        # ESC-02: 부실 코드는 처음 든 묶음에서 한 번만 단독 평가한다.
        assess = [
            fid
            for fid in bundle.finding_ids
            if data.findings[fid].kind is FindingKind.SLOPPY and fid not in owned
        ]
        if bundle.key not in replan and not assess:
            continue
        owned |= set(assess)
        members = [*bundle.finding_ids, *bundle.bridge_ids]
        payloads.append(
            {
                "kind": KIND_BUNDLE,
                "scheme": BUNDLE_SCHEME,
                "settings": settings,
                "bundle": bundle.key,
                "label": bundle.label,
                "root": bundle.root,
                "group": bundle.group,
                "finding_ids": list(bundle.finding_ids),
                "bridge_ids": list(bundle.bridge_ids),
                "assess_ids": assess,
                "candidates": link_candidates(data, members, limit),
                "context_unit_ids": sorted(
                    {data.unit_of[fid] for fid in bundle.finding_ids if data.unit_of[fid]}
                ),
            }
        )
    created = _plan(project, payloads, 1)
    # ESC-28: 워커를 돌리기 전에 묶음 계획을 남긴다.
    stats = plan_stats(bundles) | {
        "scheme": BUNDLE_SCHEME,
        "planned_work_units": len(created),
        "pending_work_units": sum(
            1 for wu in queue.list(STAGE, PENDING) if wu.payload["kind"] == KIND_BUNDLE
        ),
        "threshold": project.config.escalate.bundle_repeat_threshold,
        "settings": settings,
    }
    previous = store.get_meta(META_BUNDLE_PLAN)
    if created or previous is None or previous.get("settings", settings) != settings:
        with store.transaction():
            store.set_meta(META_BUNDLE_PLAN, stats)
            store.log_event("bundles_planned", stats)
            if previous is not None and previous["average_repeat"] != stats["average_repeat"]:
                # 계획이 달라졌다. 앞선 계획을 두고 한 `중단`은 이 계획에 대한 응답이 아니다.
                store.execute(
                    "UPDATE requests SET dedupe_key = dedupe_key || ? WHERE dedupe_key = ? "
                    "AND state = 'responded' AND json_extract(data, '$.response') = ?",
                    [OLD_PLAN_SUFFIX, BUNDLE_PLAN_KEY, OPTION_STOP],
                )
    return created


def bundle_plan_blocked(project: Project) -> dict | None:
    """ESC-28: 발견 하나가 실린 평균 횟수가 기준을 넘으면 묻는다. 막혔으면 계획을 돌려준다."""
    stats = project.store.get_meta(META_BUNDLE_PLAN)
    if not stats or stats["average_repeat"] <= project.config.escalate.bundle_repeat_threshold:
        return None
    answer = _decision(project, BUNDLE_PLAN_KEY)
    if answer == OPTION_PROCEED:
        return None
    if answer is None:
        project.requests.create(
            type=RequestType.DECISION,
            reason=(
                f"취약점 키우기의 묶음을 계획했다. 묶음 {stats['bundles']:,}개, 발견 "
                f"{stats['findings']:,}건, 발견 하나가 실린 평균 횟수 {stats['average_repeat']}회, "
                f"대기 중인 묶음 작업 {stats['pending_work_units']:,}개이다. 평균 횟수가 기준"
                f"({stats['threshold']})을 넘는다. 같은 발견을 여러 번 살피게 되어 사용량이 "
                "늘어난다."
            ),
            todo=(
                f"그대로 시작하려면 `{OPTION_PROCEED}`을 고르고 다시 실행한다. 줄이려면 "
                "`escalate.reach_depth`나 `escalate.bundle_max_findings`를 고친 뒤 다시 실행한다."
            ),
            options=[OPTION_PROCEED, OPTION_STOP],
            dedupe_key=BUNDLE_PLAN_KEY,
        )
    return stats


def plan_policy(project: Project) -> list[str]:
    """SRF-15: 범위 문서가 바뀌었으면 체인의 범위 판정만 다시 하는 작업을 만든다.

    분모와 검토 기록, 체인의 상태와 등급은 그대로 둔다. 문서가 모두 없어졌으면 워커를 쓰지 않고
    범위 판정을 지운다.
    """
    store = project.store
    digest = policy_digest(project)
    seen = store.get_meta(META_POLICY_SEEN)
    if seen == digest:
        return []
    chains = store.list_chains()
    created: list[str] = []
    with store.transaction():
        if seen is not None and chains:
            if not policy_documents(project):
                for chain in chains:
                    if chain.policy_scope is not None:
                        store.save_chain(
                            chain.model_copy(
                                update={"policy_scope": None, "updated_at": store.now()}
                            )
                        )
            else:
                for wu in store_pending_policy(project):
                    project.queue.retire(wu.id, "범위 문서가 다시 바뀌어 새로 계획함")
                ids = [chain.id for chain in chains]
                payloads = [
                    {
                        "kind": KIND_POLICY,
                        "label": f"범위 판정 다시 하기 {index // POLICY_BATCH + 1}",
                        "chain_ids": ids[index : index + POLICY_BATCH],
                        "finding_ids": [],
                        "assess_ids": [],
                        "candidates": [],
                    }
                    for index in range(0, len(ids), POLICY_BATCH)
                ]
                created = _plan(project, payloads, ROUND_POLICY)
            store.log_event("policy_changed", {"chains": len(chains), "work_units": len(created)})
        store.set_meta(META_POLICY_SEEN, digest)
    return created


def store_pending_policy(project: Project) -> list[WorkUnit]:
    return [wu for wu in project.queue.list(STAGE, PENDING) if wu.payload["kind"] == KIND_POLICY]


def plan_reeval(project: Project) -> list[str]:
    """ESC-17: `재평가 필요`인 체인마다, 그 체인만 다시 평가하는 작업 단위를 만든다."""
    store = project.store
    active = {
        wu.payload["chain_id"]
        for state in ACTIVE
        for wu in project.queue.list(STAGE, state)
        if wu.payload["kind"] == KIND_REEVAL
    }
    active |= {wu.payload.get("chain_id") for wu in _held_units(project)}
    payloads = []
    restored = store.get_meta(META_RESTORED, {})
    for chain in store.list_chains(ChainStatus.NEEDS_REEVALUATION):
        if chain.id in active:
            continue
        # 오탐 표시가 되돌려진 발견은 체인에서 빠져 있더라도 다시 재료로 준다.
        back = restored.pop(chain.id, [])
        kept, removed = _registered(project, [*[link.finding_id for link in chain.links], *back])
        if not kept:
            store.save_chain(
                chain.model_copy(
                    update={
                        "status": ChainStatus.NOT_ESTABLISHED,
                        "status_reason": REASON_ALL_LINKS_GONE,
                        "updated_at": store.now(),
                    }
                )
            )
            continue
        payloads.append(
            {
                "kind": KIND_REEVAL,
                "chain_id": chain.id,
                "label": f"체인 {chain.id}의 재평가",
                "finding_ids": kept,
                "removed_ids": removed,
                "assess_ids": [],
                "candidates": [],
                "context_unit_ids": _context_units(project, kept),
            }
        )
    store.set_meta(META_RESTORED, restored)
    return _plan(project, payloads, 1)


def _records(project: Project, work_unit_ids: list[str]) -> list[EscalationRecord]:
    if not work_unit_ids:
        return []
    marks = ",".join("?" for _ in work_unit_ids)
    rows = project.store.query(
        f"SELECT data FROM escalations WHERE work_unit_id IN ({marks}) ORDER BY work_unit_id, id",
        work_unit_ids,
    )
    return [EscalationRecord.model_validate_json(row["data"]) for row in rows]


def chain_version(chain: Chain) -> str:
    """체인의 고리와 등급이 바뀌면 달라지는 값. 같은 체인을 거듭 확대하지 않기 위해 쓴다."""
    text = json.dumps(
        [
            [link.finding_id for link in chain.links],
            chain.likelihood.grade,
            chain.impact.grade,
            chain.attacker_model,
        ],
        ensure_ascii=False,
    )
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def _missing_payloads(project: Project, records: list[EscalationRecord], all_units) -> list:
    """ESC-07: 빠진 고리를 찾아볼 작업. 돌려주는 것은 (작업 내용 또는 None, 체인 ID)의 목록이다.

    같은 곳을 거듭 찾지 않도록 세 가지를 거른다. 발생 가능성이 `낮음`인 체인(도달 경로가 없거나
    방어 코드를 확인한 것)은 찾지 않는다. 고리가 절반 이상 겹치는 체인으로 이미 찾아본 단위는
    뺀다. 라운드의 상한을 넘는 것은 하지 않는다(작업 내용이 None이다).
    """
    store = project.store
    limit = project.config.escalate.missing_max_per_round
    # 이미 찾아본 곳. 체인이 있는 탐색은 그때의 고리 집합과 함께, 없는 탐색은 따로 둔다.
    by_links: list[tuple[frozenset[str], set[str]]] = []
    loose: set[str] = set()
    for wu in all_units:
        if wu.payload["kind"] != KIND_MISSING:
            continue
        if wu.payload.get("chain_id"):
            by_links.append((frozenset(wu.payload["finding_ids"]), set(wu.payload["unit_ids"])))
        else:
            loose.update(wu.payload["unit_ids"])

    items = []
    for record in records:
        for item in record.missing_links:
            chain = store.get_chain(item.chain_id) if item.chain_id else None
            if chain is not None and (
                chain.status is not ChainStatus.NOT_ESTABLISHED
                or chain.likelihood.grade is Likelihood.LOW
            ):
                continue
            rank = _focus_rank(project, chain) if chain else (9,)
            items.append((rank, len(items), record, item, chain))

    result = []
    planned = 0
    for _, _, record, item, chain in sorted(items, key=lambda entry: entry[:2]):
        if chain is not None:
            links = overlap.link_set(chain)
            seen: set[str] = set()
            for other, units in by_links:
                if overlap.related(links, other):
                    seen |= units
        else:
            seen = loose
        units = [unit for unit in item.link.next_unit_ids if unit not in seen]
        if not units:
            continue
        if planned >= limit:
            result.append((None, item.chain_id))
            continue
        planned += 1
        if chain is not None:
            by_links.append((links, set(units)))
        else:
            loose.update(units)
        source_ids = [link.finding_id for link in chain.links] if chain else record.finding_ids
        kept, _ = _registered(project, source_ids)
        label = f"체인 {item.chain_id}의 빠진 고리 탐색" if chain else "빠진 고리 탐색"
        result.append(
            (
                {
                    "kind": KIND_MISSING,
                    "chain_id": item.chain_id,
                    "label": label,
                    "finding_ids": kept,
                    "assess_ids": [],
                    "candidates": [],
                    "precondition": item.link.precondition,
                    "capability": item.link.capability,
                    "searched": item.link.searched,
                    "unit_ids": units,
                    "context_unit_ids": units,
                },
                item.chain_id,
            )
        )
    return result


def _escalate_payloads(project: Project, records: list[EscalationRecord], all_units) -> list:
    """방금 끝난 라운드의 기록이 내거나 바꾼 체인 가운데 영향을 따로 키워 볼 것."""
    targets: set[str] = set()
    for record in records:
        targets.update(record.chain_ids)
        targets.update(record.replaced_chain_ids)
    return _escalate_targets(project, targets, all_units)


def _lost_escalations(project: Project, all_units) -> set[str]:
    """결과가 버려진 영향 확대의 작업 단위.

    앞선 판은 응답이 대상 체인을 다시 적으면서 `replaces`를 비우면 그 체인을 "같은 고리의 체인이
    이미 있다"로 보고 버렸다. 기록에는 대상이 고쳐 쓴 체인이 아니라 합쳐진 체인으로 남는다. 그런
    작업은 확대를 해 본 것으로 치지 않는다.
    """
    done = {
        wu.id: wu.payload["chain_id"]
        for wu in all_units
        if wu.payload["kind"] == KIND_ESCALATE and wu.state == DONE
    }
    return {
        record.work_unit_id
        for record in _records(project, sorted(done))
        if done[record.work_unit_id] in record.merged_chain_ids
        and done[record.work_unit_id] not in record.replaced_chain_ids
    }


def remember_lost(project: Project) -> list[str]:
    """결과가 버려진 영향 확대의 체인을 다시 확대할 것으로 적어 둔다. 그 체인의 ID를 준다.

    체인이 그 뒤로 바뀌었거나 같은 체인을 다시 확대한 결과가 남아 있으면 다시 하지 않는다.
    """
    store = project.store
    all_units = project.queue.list(STAGE)
    lost = _lost_escalations(project, all_units)
    if not lost:
        return []
    kept = {
        (wu.payload["chain_id"], wu.payload["chain_version"])
        for wu in all_units
        if wu.payload["kind"] == KIND_ESCALATE and wu.id not in lost
    }
    again = set()
    for wu in all_units:
        if wu.id not in lost:
            continue
        chain = store.get_chain(wu.payload["chain_id"])
        pair = (wu.payload["chain_id"], wu.payload["chain_version"])
        if chain is not None and pair not in kept and pair[1] == chain_version(chain):
            again.add(chain.id)
    waiting = set(store.get_meta(META_REJUDGED, []))
    fresh = sorted(again - waiting)
    if fresh:
        store.set_meta(META_REJUDGED, sorted(waiting | again))
        store.log_event("escalate_lost_found", {"chains": fresh})
    return sorted(again)


def _escalate_targets(project: Project, targets: set[str], all_units) -> list:
    """ESC-08: 영향을 따로 키워 볼 체인. 돌려주는 것은 (작업 내용 또는 None, 체인 ID)의 목록이다.

    체인을 만든 작업이 이미 체인마다 확대를 시도해 적어 두었다. 여기서 만드는 작업은 다른
    묶음의 체인과 결합해 보는 것이 목적이므로, 겹치는 체인마다 하지 않는다. 다른 성립 체인에
    덮이는 체인은 빼고, 묶음마다 등급이 가장 높은 체인부터 돌아가며 고르되 이미 고른 체인과
    고리가 절반 이상 겹치는 것은 뒤로 미룬다. 라운드의 상한을 넘는 것은 하지 않는다.
    """
    store = project.store
    limit = project.config.escalate.escalate_max_per_round
    lost = _lost_escalations(project, all_units)
    tried = {
        (wu.payload["chain_id"], wu.payload["chain_version"])
        for wu in all_units
        if wu.payload["kind"] == KIND_ESCALATE and wu.id not in lost
    }
    escalated = [
        frozenset(wu.payload["finding_ids"])
        for wu in all_units
        if wu.payload["kind"] == KIND_ESCALATE
    ]
    top, _ = overlap.split_covered(store.list_chains(ChainStatus.ESTABLISHED))
    by_origin: dict[str, list[Chain]] = {}
    for chain in top:
        if chain.id in targets and (chain.id, chain_version(chain)) not in tried:
            origin = chain.origin.work_unit_id if chain.origin else ""
            by_origin.setdefault(origin, []).append(chain)
    for group in by_origin.values():
        group.sort(key=lambda chain: _focus_rank(project, chain))

    # 묶음마다 하나씩 돌아가며 늘어놓는다.
    groups = sorted(by_origin.values(), key=lambda group: _focus_rank(project, group[0]))
    ordered: list[Chain] = []
    for depth in range(max((len(group) for group in groups), default=0)):
        ordered += [group[depth] for group in groups if depth < len(group)]

    fresh: list[Chain] = []
    later: list[Chain] = []
    for chain in ordered:
        links = overlap.link_set(chain)
        close = any(overlap.related(links, other) for other in escalated)
        (later if close else fresh).append(chain)
        escalated.append(links)

    ranked = sorted(top, key=lambda chain: _focus_rank(project, chain))
    result = []
    for number, chain in enumerate([*fresh, *later]):
        if number >= limit:
            result.append((None, chain.id))
            continue
        links = overlap.link_set(chain)
        kept, _ = _registered(project, [link.finding_id for link in chain.links])
        # 결합해 볼 만한 것은 이 체인과 겹치지 않는 체인이다.
        others = [
            other.id
            for other in ranked
            if other.id != chain.id and not overlap.related(links, overlap.link_set(other))
        ]
        result.append(
            (
                {
                    "kind": KIND_ESCALATE,
                    "chain_id": chain.id,
                    "chain_version": chain_version(chain),
                    "label": f"체인 {chain.id}의 영향 확대",
                    "finding_ids": kept,
                    "assess_ids": [],
                    "candidates": [],
                    "other_chain_ids": others[:OTHER_CHAINS_MAX],
                    "context_unit_ids": _context_units(project, kept),
                },
                chain.id,
            )
        )
    return result


def remember_rejudged(project: Project, spec) -> None:
    """명세나 문맥으로 상태나 공격자 구분이 달라진 체인을 적어 둔다 (SRF-18)."""
    changed = set(spec.changed_chains or [])
    if changed:
        store = project.store
        store.set_meta(META_REJUDGED, sorted(changed | set(store.get_meta(META_REJUDGED, []))))


def plan_rejudged(project: Project, round: int) -> list[str]:
    """ESC-08, SRF-18: 뒤늦게 `성립`이 된 체인의 영향 확대를 계획한다.

    체인을 만든 작업은 그때 성립한 체인에만 확대를 시도했다. 통제 인자 명세나 문맥으로 가정이 풀려
    나중에 성립한 체인은 확대를 받은 적이 없다. 성립하지 않은 체인과, 같은 판으로 이미 확대한
    체인은 `_escalate_targets`가 뺀다.
    """
    store = project.store
    waiting = set(store.get_meta(META_REJUDGED, []))
    if not waiting:
        return []
    found = _escalate_targets(project, waiting, project.queue.list(STAGE))
    created = _plan(project, [payload for payload, _ in found if payload is not None], round)
    dropped = [chain_id for payload, chain_id in found if payload is None]
    if dropped:
        store.log_event(
            "escalate_skipped",
            {"kind": KIND_ESCALATE, "reason": REASON_ROUND_CAP, "chains": dropped, "round": round},
        )
    store.set_meta(META_REJUDGED, [])
    return created


def policy_digest(project: Project) -> str:
    documents = project.store.get_meta(META_POLICY, [])
    return hashlib.sha256(
        json.dumps(documents, ensure_ascii=False, sort_keys=True).encode()
    ).hexdigest()[:16]


def plan_next_round(project: Project, current: list[str], round: int) -> list[str]:
    """ESC-07, ESC-08, ORC-03: 방금 끝난 라운드의 기록에서 다음 라운드의 작업을 만든다.

    영향 확대 작업이 낸 체인과 빠진 고리는 다음 탐색의 출발점으로 쓰지 않는다. 확대한 것을 다시
    확대하면 서로 겹치는 체인만 늘어난다.
    """
    records = [r for r in _records(project, current) if r.kind != KIND_ESCALATE]
    all_units = project.queue.list(STAGE)
    payloads: list[dict] = []
    for kind, found in (
        (KIND_MISSING, _missing_payloads(project, records, all_units)),
        (KIND_ESCALATE, _escalate_payloads(project, records, all_units)),
    ):
        payloads += [payload for payload, _ in found if payload is not None]
        dropped = [chain_id for payload, chain_id in found if payload is None]
        if dropped:
            project.store.log_event(
                "escalate_skipped",
                {"kind": kind, "reason": REASON_ROUND_CAP, "chains": dropped, "round": round + 1},
            )
    return _plan(project, payloads, round + 1)


# ---------------------------------------------------------------- 실행


def _process(
    project: Project,
    worker: Worker,
    *,
    run_id: str,
    should_stop: Callable[[], bool],
    round: int,
    triage_worker: Worker | None = None,
):
    store = project.store
    evidence = project.directory / EVIDENCE_DIR
    source = SourceCache(evidence)
    schema = escalate_schema()
    mode = project.config.escalate.web_search
    checks: dict[str, object] = {}
    started: dict[str, str] = {}
    # 검증에 불합격한 사유. 같은 작업을 다시 시킬 때 알려 주지 않으면 같은 답이 되풀이된다.
    # 호출이 실패한 사유(시간 제한, 제공자의 차단)는 워커가 고칠 것이 아니므로 넣지 않는다.
    rejections: dict[str, str] = {}
    sent: dict[str, str] = {}  # 막힌 호출의 기록에 남길, 보낸 프롬프트

    def prepare(wu: WorkUnit) -> str:
        started[wu.id] = store.now()
        if wu.payload["kind"] == KIND_TRIAGE:
            return build_triage_prompt(project, wu.payload, feedback=wu.last_error)
        return build_escalate_prompt(
            project, wu.payload, web_search=mode, feedback=rejections.get(wu.id)
        )

    def schema_for(wu: WorkUnit) -> dict:
        return policy_schema() if wu.payload["kind"] == KIND_POLICY else schema

    def call(wu: WorkUnit, prompt: str):
        sent[wu.id] = prompt
        if wu.payload["kind"] == KIND_TRIAGE:
            # ESC-22: 선별 평가는 원문을 열지 않는다. 빈 작업 폴더에서 웹 검색 없이 실행한다.
            chosen = triage_worker or worker
            return chosen.call(prompt, triage_schema(), web_search=WEB_SEARCH_OFF, cwd=None)
        if wu.payload["kind"] == KIND_POLICY:
            # 범위 문서만 읽으면 되므로 웹 검색을 끈다.
            return worker.call(prompt, schema_for(wu), web_search=WEB_SEARCH_OFF, cwd=evidence)
        # ESC-19, WRK-06: 증적 묶음의 루트에서 읽기 전용으로 실행한다.
        return worker.call(prompt, schema, web_search=mode, cwd=evidence)

    def validate(wu: WorkUnit, result) -> Validation:
        add_usage(project, result)
        prompt = sent.pop(wu.id, None)
        if not result.ok:
            return failed_call(result, project, wu, prompt)
        if wu.payload["kind"] == KIND_TRIAGE:
            check = validate_triage(wu.payload, result.output)
            checks[wu.id] = check
            if not check.ok:
                store.log_event("escalate_rejected", {"work_unit": wu.id, "error": check.error})
                save_rejected(project, wu, result.output, check.error)
            return Validation(check.ok, check.error)
        if wu.payload["kind"] == KIND_POLICY:
            check = validate_policy(project, wu.payload, result.output)
        else:
            check = validate_escalation(project, wu.payload, result.output, source)
        checks[wu.id] = check
        if not check.ok:
            # 다시 시도해 성공하면 작업 단위의 오류가 지워지므로, 불합격 사유를 따로 남긴다.
            store.log_event("escalate_rejected", {"work_unit": wu.id, "error": check.error})
            save_rejected(project, wu, result.output, check.error)
            if wu.payload["kind"] != KIND_POLICY and check.error:
                rejections[wu.id] = check.error
        elif check.dropped_fields:
            # WRK-13: 보조 필드를 버린 것은 결과를 받아들이되 이력에 남긴다.
            store.log_event(
                "escalate_field_dropped",
                {
                    "work_unit": wu.id,
                    "count": len(check.dropped_fields),
                    "examples": check.dropped_fields[:5],
                },
            )
        if check.ok and check.dropped_hints:
            store.log_event(
                "escalate_hint_dropped",
                {
                    "work_unit": wu.id,
                    "count": len(check.dropped_hints),
                    "examples": check.dropped_hints[:3],
                },
            )
        return Validation(check.ok, check.error)

    def apply(wu: WorkUnit, result) -> None:
        if wu.payload["kind"] == KIND_TRIAGE:
            apply_triage(
                project,
                wu,
                checks.pop(wu.id),
                run_id=run_id,
                session_id=result.session_id or "unknown",
            )
            started.pop(wu.id, None)
            return
        if wu.payload["kind"] == KIND_POLICY:
            apply_policy(project, wu, checks.pop(wu.id))
            started.pop(wu.id, None)
            return
        apply_escalation(
            project,
            wu,
            checks.pop(wu.id),
            source,
            run_id=run_id,
            session_id=result.session_id or "unknown",
            started_at=started.pop(wu.id, store.now()),
            tool_calls=getattr(result, "tool_calls", 0),
        )

    return run_stage(
        project.queue,
        STAGE,
        worker=call,
        validate=validate,
        apply=apply,
        concurrency=project.config.worker.concurrency,
        should_stop=lambda: should_stop() or over_budget(project),
        round=round,
        prepare=prepare,
    )


def _handle_failures(project: Project, summary: EscalateSummary) -> list[str]:
    """시도 횟수를 다 쓴 작업 단위를 처리한다. 새로 만든 작업 단위의 ID를 돌려준다."""
    queue = project.queue
    created: list[str] = []
    for wu in queue.list(STAGE, FAILED):
        kind = wu.payload["kind"]
        assess = wu.payload.get("assess_ids", [])
        if kind == KIND_TRIAGE:
            # 선별 평가가 거듭 실패하면 기록을 반으로 나눈다. 하나짜리도 실패하면 그대로 둔다.
            # 선별 평가가 없는 부실 코드는 체인 구성에 들어가 거기서 평가받는다.
            ids = wu.payload["finding_ids"]
            if len(ids) > 1:
                half = (len(ids) + 1) // 2
                parts = [
                    {**wu.payload, "finding_ids": part, "assess_ids": part}
                    for part in (ids[:half], ids[half:])
                ]
                created += _plan(project, parts, wu.round)
                summary.split += 1
            queue.retire(wu.id, f"선별 평가 실패. 마지막 오류: {wu.last_error}")
            continue
        if kind == KIND_POLICY:
            # 범위 판정을 다시 하지 못한 체인은 앞선 판정을 그대로 둔다. 단계를 막지 않는다.
            queue.retire(wu.id, f"범위 판정을 다시 하지 못함. 마지막 오류: {wu.last_error}")
            project.store.log_event(
                "escalate_skipped",
                {
                    "work_unit": wu.id,
                    "kind": kind,
                    "chains": wu.payload["chain_ids"],
                    "error": wu.last_error,
                },
            )
            continue
        if kind == KIND_BUNDLE and len(assess) > 1:
            # 단독 평가할 것을 반으로 나눈 작업 둘로 바꾼다. 연결 후보는 앞쪽에만 둔다.
            half = (len(assess) + 1) // 2
            first = {**wu.payload, "assess_ids": assess[:half]}
            second = {**wu.payload, "assess_ids": assess[half:], "candidates": []}
            created += _plan(project, [first, second], wu.round)
            queue.retire(wu.id, f"작업 둘로 나눔. 마지막 오류: {wu.last_error}")
            summary.split += 1
        elif kind in (KIND_BUNDLE, KIND_REEVAL):
            queue.retire(wu.id, f"반복 실패. 마지막 오류: {wu.last_error}")
            project.requests.create(
                type=RequestType.DECISION,
                reason=(
                    f"취약점 키우기 작업 {wu.id}({wu.payload.get('label', kind)})가 "
                    f"{queue.attempts_for(STAGE)}회 실패했다. 이 작업이 끝나야 다음 단계로 "
                    "넘어간다."
                ),
                todo=(
                    f"다시 시도하려면 `{OPTION_RETRY}`를, 이 작업의 평가를 건너뛰려면 "
                    f"`{OPTION_EXEMPT}`를 고르고 다시 실행한다."
                ),
                options=[OPTION_RETRY, OPTION_EXEMPT],
                error_text=wu.last_error,
                dedupe_key=f"{FAILED_KEY}{wu.id}",
            )
            summary.given_up.append(wu.id)
        else:
            # 빠진 고리 탐색과 영향 확대는 실패해도 단계를 막지 않는다. 건너뛴 것을 남긴다.
            queue.retire(wu.id, f"탐색 작업 실패로 건너뜀. 마지막 오류: {wu.last_error}")
            project.store.log_event(
                "escalate_skipped", {"work_unit": wu.id, "kind": kind, "error": wu.last_error}
            )
    return created


def _restore_failed(project: Project) -> list[str]:
    """실패한 작업에 대한 사용자의 응답을 반영한다."""
    store = project.store
    handled = set(store.get_meta(META_HANDLED, []))
    exempt = set(store.get_meta(META_EXEMPT, []))
    created: list[str] = []
    for wu in project.queue.list(STAGE, RETIRED):
        if wu.id in handled:
            continue
        answer = _decision(project, f"{FAILED_KEY}{wu.id}")
        if answer is None:
            continue
        if answer == OPTION_RETRY:
            created += _plan(project, [wu.payload], wu.round)
        elif answer == OPTION_EXEMPT:
            exempt |= set(wu.payload.get("assess_ids", []))
            chain = store.get_chain(wu.payload.get("chain_id") or "")
            if wu.payload["kind"] == KIND_REEVAL and chain is not None:
                store.save_chain(
                    chain.model_copy(
                        update={
                            "status": ChainStatus.NOT_ESTABLISHED,
                            "status_reason": REASON_EXEMPTED,
                            "updated_at": store.now(),
                        }
                    )
                )
        handled.add(wu.id)
    with store.transaction():
        store.set_meta(META_HANDLED, sorted(handled))
        store.set_meta(META_EXEMPT, sorted(exempt))
    return created


def _drain(
    project: Project,
    worker: Worker,
    run_id: str,
    should_stop: Callable[[], bool],
    summary: EscalateSummary,
    state: dict,
    triage_worker: Worker | None = None,
) -> bool:
    """대기 중인 작업 단위를 라운드 순서로 처리한다. 남김없이 끝났으면 참을 돌려준다."""
    queue = project.queue
    for _ in range(MAX_PASSES):
        rounds = queue.pending_rounds(STAGE)
        if not rounds or should_stop() or over_budget(project):
            break
        for number in rounds:
            stats = _process(
                project,
                worker,
                run_id=run_id,
                should_stop=should_stop,
                round=number,
                triage_worker=triage_worker,
            )
            summary.completed += stats.completed
            summary.failed_attempts += stats.failed_attempts
            if should_stop() or over_budget(project):
                break
        state["current"] += _handle_failures(project, summary)
    return not queue.pending_rounds(STAGE) and not should_stop()


def _run_triage(
    project: Project,
    worker: Worker,
    triage_worker: Worker,
    run_id: str,
    should_stop: Callable[[], bool],
    summary: EscalateSummary,
) -> bool:
    """ESC-22: 선별 평가를 끝까지 돌린다. 남김없이 끝났으면 참을 돌려준다.

    단독 평가가 없는 부실 코드마다 값싼 작업으로 등급을 매긴다. 끝나면 체인 구성에 넣을 것과
    뺄 것의 수를 상태에 남긴다. 묶음은 이 결과를 보고 만든다.
    """
    store = project.store
    queue = project.queue
    active = {
        fid
        for state_name in ACTIVE
        for wu in queue.list(STAGE, state_name)
        if wu.payload["kind"] == KIND_TRIAGE
        for fid in wu.payload["finding_ids"]
    }
    summary.planned += len(_plan(project, triage_payloads(project, active), ROUND_TRIAGE))
    for _ in range(MAX_PASSES):
        if ROUND_TRIAGE not in queue.pending_rounds(STAGE):
            break
        if should_stop() or over_budget(project):
            return False
        stats = _process(
            project,
            worker,
            run_id=run_id,
            should_stop=should_stop,
            round=ROUND_TRIAGE,
            triage_worker=triage_worker,
        )
        summary.completed += stats.completed
        summary.failed_attempts += stats.failed_attempts
        _handle_failures(project, summary)
    if ROUND_TRIAGE in queue.pending_rounds(STAGE) or should_stop():
        return False
    selection = select(project)
    result = {
        "kept": len(selection.kept),
        "dropped": len(selection.dropped),
        "reasons": selection.reasons,
        "min_impact": project.config.escalate.chain_min_impact,
    }
    with store.transaction():
        previous = store.get_meta(META_TRIAGE)
        store.set_meta(META_TRIAGE, result)
        if previous != result:
            store.log_event("triage_finished", result)
    return True


def triage_report(project: Project) -> dict:
    """선별의 결과와, 영향 기준마다 체인 구성에 남는 수와 묶음의 수.

    기준을 정하는 데 쓴다. 저장된 선별 평가만 읽으며 아무것도 바꾸지 않는다.
    """
    from sat.escalate.overlap import IMPACT_ORDER
    from sat.escalate.triage import keeps
    from sat.models.records import Impact

    triaged = [a for a in project.store.list_assessments() if a.triage]
    result = {
        "triaged": len(triaged),
        "chainable": sum(1 for a in triaged if a.chainable),
        "by_impact": {g.value: sum(1 for a in triaged if a.impact.grade is g) for g in Impact},
        "by_likelihood": {
            g.value: sum(1 for a in triaged if a.likelihood.grade is g) for g in Likelihood
        },
        "by_threshold": {},
    }
    for grade in (Impact.HIGH, Impact.MEDIUM, Impact.LOW):
        dropped = {a.finding_id for a in triaged if not keeps(a, IMPACT_ORDER[grade])[0]}
        data = load_input(project)
        for finding_id in dropped:
            data.findings.pop(finding_id, None)
            data.unit_of.pop(finding_id, None)
            data.order.pop(finding_id, None)
        result["by_threshold"][grade.value] = {
            "kept": len(triaged) - len(dropped),
            "dropped": len(dropped),
            "bundles": len(build_bundles(project, data)),
        }
    return result


def _finish(project: Project, state: dict, reason: str) -> None:
    """ESC-09: 탐색을 끝내고 사유를 남긴다."""
    store = project.store
    state.update(finished=True, reason=reason)
    with store.transaction():
        store.set_meta(META_STATE, state)
        store.set_meta(stages.META_EXPLORATION_FINISHED, True)
        store.log_event("escalate_finished", {"reason": reason, "rounds": state["round"]})


def run_escalate(
    project: Project,
    worker: Worker,
    *,
    codex_cli_version: str | None = None,
    codex_config: str | None = None,
    should_stop: Callable[[], bool] = lambda: False,
    triage_only: bool = False,
) -> EscalateSummary:
    """취약점 키우기 단계를 실행한다. 멈춘 곳에서 다시 부르면 이어서 진행한다 (OPS-01).

    `triage_only`이면 선별 평가까지만 하고 멈춘다. 걸러진 수를 보고 기준을 정한 뒤 체인 구성을
    시작하려는 것이다.
    """
    store = project.store
    summary = EscalateSummary()
    snapshot = stages.read_snapshot(store)
    summary.stage = snapshot.stage
    if snapshot.stage in (stages.Stage.S1, stages.Stage.S2):
        gate = stages.current_gate(snapshot)
        summary.status = "시작할 수 없음"
        summary.message = "앞 단계가 끝나지 않았다: " + "; ".join(gate.reasons)
        return summary
    if snapshot.stage is not stages.Stage.S3:
        # 보고서 단계나 완료 단계에서도 통제 인자 명세, 문맥, 범위 문서의 변화는 반영한다
        # (CTX-05, CTX-08, SRF-15, SRF-18). 그 때문에 다시 평가하거나 확대하거나 범위를 다시
        # 판정할 체인이 생기면 이 단계로 되돌아온다. 없으면 한 일이 없다.
        spec = control.sync(project)
        remember_rejudged(project, spec)
        remember_lost(project)
        summary.control_problems = list(spec.problems or [])
        sync_policy(project)
        established = {chain.id for chain in store.list_chains(ChainStatus.ESTABLISHED)}
        seen = store.get_meta(META_POLICY_SEEN)
        reopen = (
            bool(store.list_chains(ChainStatus.NEEDS_REEVALUATION))
            or bool(established & set(store.get_meta(META_REJUDGED, [])))
            or (seen is not None and seen != policy_digest(project) and bool(store.list_chains()))
        )
        if not reopen:
            if spec.changed_chains:
                _back_to_report(project)  # 상태나 공격자 구분이 바뀐 체인의 보고서를 다시 쓴다
                store.set_meta(stages.META_REPORTS_DONE, False)
            store.set_meta(META_REJUDGED, [])
            summary.status = "해당 없음"
            summary.message = f"현재 단계는 {snapshot.stage}이다"
            if spec.changed_chains:
                summary.message += (
                    f". 명세의 변화로 체인 {len(spec.changed_chains)}개의 상태나 공격자 구분을 "
                    "다시 정했다"
                )
            summary.stage = stages.read_snapshot(store).stage
            return summary
        _back_to_escalation(project)
        snapshot = stages.read_snapshot(store)
        summary.stage = snapshot.stage

    project.queue.recover()  # OPS-09
    # 선별 평가는 같은 단계 안에서 추론 강도만 따로 쓴다 (WRK-09).
    triage_worker = stage_worker(worker, TRIAGE_STAGE)
    worker = stage_worker(worker, STAGE)
    run_id = start_run(project, codex_cli_version, codex_config, prompt_version(), STAGE)
    error = preflight(project, worker)
    if error is not None:
        _preflight_request(project, error)
        summary.status = "도구 문제"
        summary.message = error
        return summary

    # CTX-05, CTX-08, SRF-18: 통제 인자 명세, 호출자 문맥, 보고할 만한 공격자의 목록이 바뀐 것을
    # 체인의 가정, 상태, 공격자 구분에 먼저 반영한다. SRF-15: 범위 문서도 다시 맞춘다.
    spec = control.sync(project)
    remember_rejudged(project, spec)
    remember_lost(project)
    summary.control_problems = list(spec.problems or [])
    sync_policy(project)

    state = load_state(project)
    if state["finished"] and not snapshot.exploration_finished:
        # 분모가 늘어 앞 단계로 되돌아갔다가 다시 온 것이다 (OPS-03). 탐색을 처음부터 한다.
        state = _fresh_state()
    planned = _restore_failed(project)
    planned += plan_policy(project)
    if not snapshot.exploration_finished:
        if triage_enabled(project):
            # ESC-22: 묶음은 선별의 결과를 보고 만든다. 선별이 끝나지 않았으면 여기서 멈춘다.
            if not _run_triage(project, worker, triage_worker, run_id, should_stop, summary):
                refresh_gate_meta(project)
                summary.status = "한도 도달" if over_budget(project) else "일시 정지"
                summary.message = "선별 평가가 끝나지 않았다. 다시 실행하면 이어서 한다"
                summary.round = state["round"]
                return summary
        if triage_only:
            refresh_gate_meta(project)
            summary.status = "선별 완료"
            summary.message = (
                "선별 평가까지만 했다. 체인 구성은 시작하지 않았다"
                if triage_enabled(project)
                else "이 프로젝트는 선별 평가를 쓰지 않는다. 한 일이 없다"
            )
            summary.round = state["round"]
            return summary
        planned += plan_base(project)
    planned += plan_reeval(project)
    planned += plan_rejudged(project, max(state["round"], 1))
    state["current"] += planned
    summary.planned = len(planned)
    store.set_meta(META_STATE, state)
    max_rounds = project.config.escalate.max_rounds
    summary.bundle_plan = store.get_meta(META_BUNDLE_PLAN)
    if not snapshot.exploration_finished and bundle_plan_blocked(project) is not None:
        # ESC-28: 응답 전에는 워커를 돌리지 않는다.
        refresh_gate_meta(project)
        answered = _decision(project, BUNDLE_PLAN_KEY) is not None
        summary.status = "중단됨" if answered else "사용자 확인 대기"
        summary.message = (
            "사용자가 이 묶음 계획으로 시작하지 않기로 했다"
            if answered
            else "묶음 계획에 대한 응답을 기다리고 있다. 발견 하나가 실린 평균 횟수가 기준을 넘는다"
        )
        summary.round = state["round"]
        return summary

    while True:
        drained = _drain(project, worker, run_id, should_stop, summary, state, triage_worker)
        store.set_meta(META_STATE, state)
        counts = refresh_gate_meta(project)
        if not drained or over_budget(project):
            summary.status = "일시 정지"
            break
        if stages.read_snapshot(store).exploration_finished:
            break  # 다시 평가할 체인만 처리했다.
        if summary.given_up or _held_units(project) or counts["pending_solo"]:
            summary.status = "사용자 확인 대기"
            summary.message = "실패한 작업에 대한 응답을 기다리고 있다"
            break

        records = _records(project, state["current"])
        outcome = {
            "round": state["round"],
            "work_units": len(state["current"]),
            "new_findings": sum(len(r.new_finding_ids) for r in records),
            "new_chains": sum(len(r.chain_ids) for r in records),
            "changed": any(r.changed for r in records),
        }
        state["history"].append(outcome)
        if state["round"] > 1 and not outcome["changed"]:
            _finish(project, state, REASON_NOTHING_NEW)
            break
        if state["round"] - 1 >= max_rounds:
            _finish(project, state, REASON_ROUND_LIMIT)
            break
        following = plan_next_round(project, state["current"], state["round"])
        if not following:
            _finish(project, state, REASON_NOTHING_LEFT)
            break
        summary.planned += len(following)
        state.update(round=state["round"] + 1, current=following)
        store.set_meta(META_STATE, state)

    if over_budget(project) and not state["finished"]:
        base_left = [
            wu
            for wu in project.queue.list(STAGE, PENDING)
            if wu.payload["kind"] in (KIND_BUNDLE, KIND_REEVAL)
        ]
        if not base_left and not refresh_gate_meta(project)["pending_solo"]:
            # ESC-09: 탐색 도중에 한도에 닿으면 남은 탐색을 접고 끝낸다.
            for wu in project.queue.list(STAGE, PENDING):
                project.queue.retire(wu.id, "사용량 한도에 닿아 하지 않음")
            _finish(project, state, REASON_BUDGET)
            summary.status = "완료"
        else:
            project.requests.create(
                type=RequestType.DECISION,
                reason=(
                    "누적 토큰 사용량이 설정한 한도(limits.token_budget)에 도달해 "
                    "취약점 키우기를 멈추었다."
                ),
                todo=f"한도를 올린 뒤 `{OPTION_PROCEED}`을 고르고 다시 실행한다.",
                options=[OPTION_PROCEED, OPTION_STOP],
                dedupe_key=BUDGET_KEY,
            )
            summary.status = "한도 도달"

    refresh_gate_meta(project)
    summary.round = state["round"]
    summary.finish_reason = state["reason"]
    summary.stage = stages.try_advance(store)
    return summary


# ---------------------------------------------------------------- 사용자 판정 (ESC-17)


# ---------------------------------------------------------------- 지정한 체인 (ESC-23)


def _grades(chain: Chain) -> str:
    """상태와 등급, 고리의 수. 등급이 같아도 고리나 빠진 고리가 바뀐 것이 보이게 한다."""
    verified = sum(1 for link in chain.links if link.verified)
    open_assumptions = sum(1 for a in chain.caller_assumptions if not a.resolved)
    return (
        f"{chain.status} | 발생 가능성 {chain.likelihood.grade} | 영향 {chain.impact.grade} | "
        f"고리 {len(chain.links)}개(확인 {verified}개), 빠진 고리 {len(chain.missing_links)}개, "
        f"풀리지 않은 호출자 가정 {open_assumptions}개"
    )


def check_focus(project: Project, chain_ids: list[str]) -> list[Chain]:
    """지정한 ID가 모두 더 파 볼 수 있는 체인인지 본다. 하나라도 아니면 아무것도 하지 않는다."""
    store = project.store
    if not chain_ids:
        raise EscalateError("체인의 ID를 하나 이상 주어야 한다")
    chains: list[Chain] = []
    problems: list[str] = []
    for chain_id in dict.fromkeys(chain_ids):
        chain = store.get_chain(chain_id)
        if chain is None:
            problems.append(f"{chain_id}: 없는 체인이다")
        elif (
            chain.likelihood.grade is Likelihood.CONFIRMED
            and chain.status is not ChainStatus.CONDITIONAL
        ):
            # 조건부 체인은 확정이어도 호출자 가정을 풀어 볼 일이 남아 있다 (ESC-23).
            problems.append(f"{chain_id}: 발생 가능성이 이미 `확정(정적)`이다")
        elif chain.status is ChainStatus.NEEDS_REEVALUATION:
            problems.append(
                f"{chain_id}: 재평가를 기다리는 체인이다. 옵션 없이 `sat escalate`를 먼저 실행한다"
            )
        elif not _registered(project, [link.finding_id for link in chain.links])[0]:
            problems.append(f"{chain_id}: 고리가 모두 조합에서 빠졌다")
        else:
            chains.append(chain)
    if problems:
        raise EscalateError("\n".join(problems))
    return chains


def plan_focus(project: Project, chain_ids: list[str]) -> dict[str, str]:
    """ESC-23: 지정한 체인마다 확정과 영향 확대를 시도하는 작업을 만든다.

    돌려주는 것은 체인 ID → 작업 단위 ID이다. 같은 체인의 작업이 이미 대기 중이면 그것을 쓴다.
    """
    store = project.store
    chains = check_focus(project, chain_ids)
    waiting = {
        wu.payload["chain_id"]: wu.id
        for state in (PENDING, RUNNING)
        for wu in project.queue.list(STAGE, state)
        if wu.payload["kind"] == KIND_FOCUS
    }
    top, _ = overlap.split_covered(store.list_chains(ChainStatus.ESTABLISHED))
    ranked = sorted(top, key=overlap.rank)
    limit = project.config.escalate.missing_units_max
    units: dict[str, str] = {}
    payloads = []
    for chain in chains:
        if chain.id in waiting:
            units[chain.id] = waiting[chain.id]
            continue
        links = overlap.link_set(chain)
        kept, _ = _registered(project, [link.finding_id for link in chain.links])
        look: list[str] = []
        for missing in chain.missing_links:
            look += [unit for unit in missing.next_unit_ids if unit not in look]
        look = look[:limit]
        others = [
            other.id
            for other in ranked
            if other.id != chain.id and not overlap.related(links, overlap.link_set(other))
        ]
        payloads.append(
            {
                "kind": KIND_FOCUS,
                "chain_id": chain.id,
                "chain_version": chain_version(chain),
                "label": f"체인 {chain.id}의 지정 탐색",
                "finding_ids": kept,
                "assess_ids": [],
                "candidates": [],
                "other_chain_ids": others[:OTHER_CHAINS_MAX],
                "unit_ids": look,
                "context_unit_ids": sorted({*_context_units(project, kept), *look}),
            }
        )
    created = _plan(project, payloads, ROUND_FOCUS)
    for payload, unit_id in zip(payloads, created, strict=True):
        units[payload["chain_id"]] = unit_id
    return units


def run_focus(
    project: Project,
    worker: Worker,
    chain_ids: list[str],
    *,
    codex_cli_version: str | None = None,
    codex_config: str | None = None,
    should_stop: Callable[[], bool] = lambda: False,
) -> EscalateSummary:
    """ESC-23: 사용자가 ID로 지정한, 확정에 이르지 못한 체인만 더 파 본다.

    탐색의 라운드와 종료 조건은 건드리지 않는다. 멈춘 뒤 같은 ID로 다시 부르면 이어서 한다.
    """
    store = project.store
    queue = project.queue
    summary = EscalateSummary()
    snapshot = stages.read_snapshot(store)
    summary.stage = snapshot.stage
    summary.round = load_state(project)["round"]
    if snapshot.stage in (stages.Stage.S1, stages.Stage.S2):
        gate = stages.current_gate(snapshot)
        summary.status = "시작할 수 없음"
        summary.message = "앞 단계가 끝나지 않았다: " + "; ".join(gate.reasons)
        return summary
    before = {chain.id: chain for chain in check_focus(project, chain_ids)}

    queue.recover()  # OPS-09
    worker = stage_worker(worker, STAGE)
    run_id = start_run(project, codex_cli_version, codex_config, prompt_version(), STAGE)
    error = preflight(project, worker)
    if error is not None:
        _preflight_request(project, error)
        summary.status = "도구 문제"
        summary.message = error
        return summary

    spec = control.sync(project)
    remember_rejudged(project, spec)
    summary.control_problems = list(spec.problems or [])
    units = plan_focus(project, chain_ids)
    summary.planned = len(units)
    for _ in range(MAX_PASSES):
        if ROUND_FOCUS not in queue.pending_rounds(STAGE):
            break
        if should_stop() or over_budget(project):
            break
        stats = _process(project, worker, run_id=run_id, should_stop=should_stop, round=ROUND_FOCUS)
        summary.completed += stats.completed
        summary.failed_attempts += stats.failed_attempts
        created = _handle_failures(project, summary)
        if created:
            # 앞선 실행이 남긴 실패한 묶음을 나눈 것이다. 탐색의 현재 라운드에 넣어 둔다.
            state = load_state(project)
            state["current"] += created
            store.set_meta(META_STATE, state)
    refresh_gate_meta(project)

    changed = False
    for chain_id, unit_id in units.items():
        wu = queue.get(unit_id)
        after = store.get_chain(chain_id)
        done = wu.state == DONE
        waiting = wu.state in (PENDING, RUNNING)
        record = _records(project, [unit_id])[0] if done else None
        moved = done and _signature_of(before[chain_id]) != _signature_of(after)
        changed = changed or moved or bool(record and record.chain_ids)
        summary.focus.append(
            {
                "chain_id": chain_id,
                "work_unit": unit_id,
                "before": _grades(before[chain_id]),
                "after": _grades(after),
                "state": "완료" if done else "남음" if waiting else "실패",
                "changed": moved,
                "new_chains": list(record.chain_ids) if record else [],
                "new_findings": list(record.new_finding_ids) if record else [],
                "error": None if done or waiting else wu.last_error,
            }
        )
    left = sum(1 for item in summary.focus if item["state"] == "남음")
    if left:
        summary.status = "한도 도달" if over_budget(project) else "일시 정지"
        summary.message = f"끝나지 않은 체인이 {left}건 있다. 같은 명령을 다시 실행하면 이어서 한다"
    if changed or spec.changed_chains or spec.reevaluate:
        # 체인이 바뀌었으면 보고서를 다시 쓴다. 끝난 프로젝트는 보고서 단계로 되돌린다. 지정하지
        # 않은 체인이 명세나 문맥 때문에 바뀐 것도 같다. 그 체인의 재평가와 확대는
        # `sat escalate`가 이 단계로 되돌아와 한다.
        _back_to_report(project)
    summary.stage = stages.read_snapshot(store).stage
    return summary


def check_again(project: Project, unit_ids: list[str]) -> list[WorkUnit]:
    """지정한 ID가 모두 한 번 더 돌릴 수 있는 묶음 작업인지 본다. 하나라도 아니면 하지 않는다."""
    if not unit_ids:
        raise EscalateError("작업 단위의 ID를 하나 이상 주어야 한다")
    units: list[WorkUnit] = []
    problems: list[str] = []
    known = {wu.id: wu for wu in project.queue.list(STAGE)}
    for unit_id in dict.fromkeys(unit_ids):
        wu = known.get(unit_id)
        if wu is None:
            problems.append(f"{unit_id}: 취약점 키우기의 작업 단위가 아니다")
        elif wu.payload["kind"] != KIND_BUNDLE:
            problems.append(
                f"{unit_id}: 묶음 작업이 아니다 ({wu.payload['kind']}). 체인에 걸린 작업은 "
                "`--chain`으로 그 체인을 지정한다"
            )
        elif wu.state not in (DONE, RETIRED):
            problems.append(f"{unit_id}: 아직 끝나지 않은 작업이다 ({wu.state})")
        elif not _registered(project, wu.payload["finding_ids"])[0]:
            problems.append(f"{unit_id}: 실린 발견이 모두 조합에서 빠졌다")
        else:
            units.append(wu)
    if problems:
        raise EscalateError("\n".join(problems))
    return units


def plan_again(project: Project, unit_ids: list[str]) -> dict[str, str]:
    """지정한 묶음 작업을 같은 내용으로 한 번 더 계획한다. 본래 작업의 ID → 새 작업의 ID.

    반복 실패로 둘로 나뉘어 끝난 묶음을 나누지 않은 꼴로 다시 맡기려는 것이다. 본래 작업과 그
    결과는 그대로 둔다. 같은 작업을 다시 돌리는 것이 이미 대기 중이면 그것을 쓴다. 그 사이
    조합에서 빠진 발견은 싣지 않는다.
    """
    waiting = {
        wu.payload["again_of"]: wu.id
        for state in (PENDING, RUNNING)
        for wu in project.queue.list(STAGE, state)
        if wu.payload.get("again_of")
    }
    units: dict[str, str] = {}
    payloads = []
    for wu in check_again(project, unit_ids):
        if wu.id in waiting:
            units[wu.id] = waiting[wu.id]
            continue
        kept, _ = _registered(project, wu.payload["finding_ids"])
        members = set(kept)
        payloads.append(
            {
                **wu.payload,
                "finding_ids": kept,
                "assess_ids": [fid for fid in wu.payload.get("assess_ids", []) if fid in members],
                "candidates": [
                    c
                    for c in wu.payload.get("candidates", [])
                    if c["from"] in members and c["to"] in members
                ],
                "again_of": wu.id,
            }
        )
    created = _plan(project, payloads, ROUND_AGAIN)
    for payload, unit_id in zip(payloads, created, strict=True):
        units[payload["again_of"]] = unit_id
    return units


def run_again(
    project: Project,
    worker: Worker,
    unit_ids: list[str],
    *,
    codex_cli_version: str | None = None,
    codex_config: str | None = None,
    should_stop: Callable[[], bool] = lambda: False,
) -> EscalateSummary:
    """사용자가 ID로 지정한, 끝났거나 닫힌 묶음 작업을 같은 내용으로 한 번 더 돌린다.

    탐색의 라운드와 종료 조건은 건드리지 않는다. 멈춘 뒤 같은 ID로 다시 부르면 이어서 한다.
    시도를 다 쓰면 나누지 않고 닫는다. 그 뒤 같은 ID로 부르면 처음부터 새로 돌린다.
    새로 성립한 체인의 영향 확대는 하지 않고 적어만 둔다. 옵션 없는 `sat escalate`가 한다.
    """
    store = project.store
    queue = project.queue
    summary = EscalateSummary()
    snapshot = stages.read_snapshot(store)
    summary.stage = snapshot.stage
    summary.round = load_state(project)["round"]
    if snapshot.stage in (stages.Stage.S1, stages.Stage.S2):
        gate = stages.current_gate(snapshot)
        summary.status = "시작할 수 없음"
        summary.message = "앞 단계가 끝나지 않았다: " + "; ".join(gate.reasons)
        return summary
    check_again(project, unit_ids)

    queue.recover()  # OPS-09
    worker = stage_worker(worker, STAGE)
    run_id = start_run(project, codex_cli_version, codex_config, prompt_version(), STAGE)
    error = preflight(project, worker)
    if error is not None:
        _preflight_request(project, error)
        summary.status = "도구 문제"
        summary.message = error
        return summary

    spec = control.sync(project)
    remember_rejudged(project, spec)
    summary.control_problems = list(spec.problems or [])
    units = plan_again(project, unit_ids)
    summary.planned = len(units)
    if ROUND_AGAIN in queue.pending_rounds(STAGE) and not (should_stop() or over_budget(project)):
        stats = _process(project, worker, run_id=run_id, should_stop=should_stop, round=ROUND_AGAIN)
        summary.completed += stats.completed
        summary.failed_attempts += stats.failed_attempts
    # 시도를 다 쓴 작업은 나누지 않고 닫는다. 나눈 꼴은 본래 작업이 실패했을 때 이미 돌았다.
    for wu in queue.list(STAGE, FAILED):
        if wu.payload.get("again_of") in units:
            queue.retire(wu.id, f"다시 돌렸으나 거듭 실패. 마지막 오류: {wu.last_error}")
            store.log_event(
                "escalate_skipped",
                {"work_unit": wu.id, "kind": wu.payload["kind"], "error": wu.last_error},
            )
    refresh_gate_meta(project)

    changed = False
    established: set[str] = set()
    for origin, unit_id in units.items():
        wu = queue.get(unit_id)
        done = wu.state == DONE
        waiting = wu.state in (PENDING, RUNNING)
        record = _records(project, [unit_id])[0] if done else None
        if record is not None:
            changed = changed or record.changed
            for chain_id in [*record.chain_ids, *record.replaced_chain_ids]:
                chain = store.get_chain(chain_id)
                if chain is not None and chain.status is ChainStatus.ESTABLISHED:
                    established.add(chain_id)
        summary.again.append(
            {
                "origin": origin,
                "work_unit": unit_id,
                "state": "완료" if done else "남음" if waiting else "실패",
                "new_chains": list(record.chain_ids) if record else [],
                "replaced_chains": list(record.replaced_chain_ids) if record else [],
                "merged_chains": list(record.merged_chain_ids) if record else [],
                "new_findings": list(record.new_finding_ids) if record else [],
                "error": None if done or waiting else wu.last_error,
            }
        )
    left = sum(1 for item in summary.again if item["state"] == "남음")
    if left:
        summary.status = "한도 도달" if over_budget(project) else "일시 정지"
        summary.message = f"끝나지 않은 작업이 {left}건 있다. 같은 명령을 다시 실행하면 이어서 한다"
    if established:
        # 뒤늦게 성립한 체인으로 적어 둔다. 옵션 없는 `sat escalate`가 영향 확대를 한다 (ESC-08).
        store.set_meta(META_REJUDGED, sorted(established | set(store.get_meta(META_REJUDGED, []))))
    if changed or spec.changed_chains or spec.reevaluate:
        _back_to_report(project)
    summary.stage = stages.read_snapshot(store).stage
    return summary


def _signature_of(chain: Chain) -> tuple:
    links = tuple((link.finding_id, link.verified) for link in chain.links)
    return (
        chain.status,
        chain.attacker_standing,
        sum(1 for a in chain.caller_assumptions if not a.resolved),
        chain.likelihood.grade,
        chain.impact.grade,
        links,
        len(chain.missing_links),
    )


def _back_to_report(project: Project) -> None:
    """완료 단계에 있었으면 보고서 단계로 되돌린다. 바뀐 체인의 보고서만 다시 쓰게 된다."""
    store = project.store
    stage = stages.Stage(store.get_meta(stages.META_STAGE, stages.Stage.S1))
    if stage is stages.Stage.DONE:
        with store.transaction():
            store.set_meta(stages.META_STAGE, stages.Stage.S4)
            store.set_meta(stages.META_REPORTS_DONE, False)
            store.log_event("stage_changed", {"from": stage, "to": stages.Stage.S4})


def reject_finding(project: Project, finding_id: str, reason: str) -> list[str]:
    """발견을 오탐으로 표시한다. 그 발견을 고리로 쓴 체인의 ID를 돌려준다.

    발견은 조합에서 빠지고, 그 발견을 쓴 체인만 `재평가 필요`가 된다 (AC-19).
    """
    store = project.store
    if not reason.strip():
        raise EscalateError("오탐으로 표시하는 사유를 적어야 한다")
    finding = store.get_finding(finding_id)
    if finding is None:
        raise EscalateError(f"없는 발견이다: {finding_id}")
    if finding.status is not FindingStatus.REGISTERED:
        raise EscalateError(f"이미 조합에서 빠진 발견이다: {finding_id} ({finding.status})")
    affected: list[str] = []
    with store.transaction():
        store.save_finding(
            finding.model_copy(
                update={
                    "status": FindingStatus.USER_REJECTED,
                    "status_reason": reason.strip(),
                    "status_at": store.now(),
                }
            )
        )
        for chain in store.list_chains():
            if all(link.finding_id != finding_id for link in chain.links):
                continue
            affected.append(chain.id)
            store.save_chain(
                chain.model_copy(
                    update={
                        "status": ChainStatus.NEEDS_REEVALUATION,
                        "status_reason": f"{finding_id}이 오탐으로 표시되었다",
                        "updated_at": store.now(),
                    }
                )
            )
        if affected:
            # 영향받는 체인을 다시 평가한 뒤 보고서를 다시 쓴다.
            _back_to_escalation(project)
        store.log_event(
            "finding_rejected", {"finding": finding_id, "reason": reason, "chains": affected}
        )
    refresh_gate_meta(project)
    return affected


def _back_to_escalation(project: Project) -> None:
    """보고서 단계나 완료 단계에 있었으면 취약점 키우기로 되돌린다. 보고서는 다시 쓴다."""
    store = project.store
    stage = stages.Stage(store.get_meta(stages.META_STAGE, stages.Stage.S1))
    if stage in (stages.Stage.S4, stages.Stage.DONE):
        store.set_meta(stages.META_STAGE, stages.Stage.S3)
        store.set_meta(stages.META_REPORTS_DONE, False)
        store.log_event("stage_changed", {"from": stage, "to": stages.Stage.S3})


def restore_finding(project: Project, finding_id: str, reason: str) -> list[str]:
    """DSH-13: 오탐 표시를 되돌린다. 다시 평가하게 되는 체인의 ID를 돌려준다.

    발견은 조합에 돌아오고, 그 발견을 빼느라 다시 평가했던 체인만 `재평가 필요`가 된다.
    """
    store = project.store
    finding = store.get_finding(finding_id)
    if finding is None:
        raise EscalateError(f"없는 발견이다: {finding_id}")
    if finding.status is not FindingStatus.USER_REJECTED:
        raise EscalateError(f"오탐으로 표시된 발견이 아니다: {finding_id} ({finding.status})")
    # 표시할 때 영향을 받았던 체인을 이력에서 찾는다.
    affected: list[str] = []
    rows = store.query("SELECT data FROM events WHERE kind = 'finding_rejected' ORDER BY id")
    for row in rows:
        data = json.loads(row["data"])
        if data.get("finding") == finding_id:
            affected = [c for c in data.get("chains", []) if store.get_chain(c) is not None]
    with store.transaction():
        store.save_finding(
            finding.model_copy(
                update={
                    "status": FindingStatus.REGISTERED,
                    "status_reason": None,
                    "status_at": store.now(),
                }
            )
        )
        restored = store.get_meta(META_RESTORED, {})
        for chain_id in affected:
            chain = store.get_chain(chain_id)
            restored.setdefault(chain_id, [])
            if finding_id not in restored[chain_id]:
                restored[chain_id].append(finding_id)
            store.save_chain(
                chain.model_copy(
                    update={
                        "status": ChainStatus.NEEDS_REEVALUATION,
                        "status_reason": f"{finding_id}의 오탐 표시가 되돌려졌다",
                        "updated_at": store.now(),
                    }
                )
            )
        store.set_meta(META_RESTORED, restored)
        if affected:
            _back_to_escalation(project)
        store.log_event(
            "finding_restored", {"finding": finding_id, "reason": reason, "chains": affected}
        )
    refresh_gate_meta(project)
    return affected
