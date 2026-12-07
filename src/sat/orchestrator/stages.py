"""단계와 게이트 (요구 명세서 4장).

게이트 판정은 상태의 스냅샷만 받는 순수 함수이다. LLM을 호출하지 않으며,
같은 스냅샷에서는 항상 같은 결과를 낸다 (ORC-01, ORC-02).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from sat.models.records import ChainStatus
from sat.store import Store


class Stage(StrEnum):
    S1 = "S1"
    S2 = "S2"
    S3 = "S3"
    S4 = "S4"
    DONE = "DONE"


STAGE_NAMES = {
    Stage.S1: "코드 추출",
    Stage.S2: "코드 검토",
    Stage.S3: "취약점 키우기",
    Stage.S4: "보고서 작성",
    Stage.DONE: "완료",
}

_ORDER = [Stage.S1, Stage.S2, Stage.S3, Stage.S4, Stage.DONE]


@dataclass(frozen=True)
class Snapshot:
    """게이트 판정에 필요한 상태."""

    stage: Stage
    blocking_requests: int = 0
    # G1
    unclassified_files: int = 0
    review_start_confirmed: bool = False
    # G2
    total_units: int = 0
    done_units: int = 0
    total_lines: int = 0
    done_lines: int = 0
    recheck_done: bool = False
    crosscheck_done: bool = False
    # G3
    pending_solo_assessments: int = 0
    pending_chain_candidates: int = 0
    exploration_finished: bool = False
    # S4
    reports_done: bool = False


@dataclass(frozen=True)
class GateResult:
    name: str
    open: bool
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class Coverage:
    """COV-02, COV-03."""

    percent: float
    done_units: int
    total_units: int

    @property
    def remaining_units(self) -> int:
        return self.total_units - self.done_units

    @property
    def complete(self) -> bool:
        # 100% 판정은 백분율이 아니라 "미완료 단위 수가 0"이라는 정수 조건이다.
        return self.remaining_units == 0


def coverage(snapshot: Snapshot) -> Coverage:
    if snapshot.total_lines == 0:
        percent = 100.0 if snapshot.total_units == snapshot.done_units else 0.0
    else:
        percent = snapshot.done_lines / snapshot.total_lines * 100
    return Coverage(percent, snapshot.done_units, snapshot.total_units)


def _gate(name: str, reasons: list[str]) -> GateResult:
    return GateResult(name, not reasons, tuple(reasons))


REASON_EXTRACT_AGAIN = (
    "응답을 기다리는 요청은 없다. 코드 추출을 다시 실행해야 응답이 반영되고 남은 추출이 이어진다 "
    "(`sat extract`)"
)


def _blocking(snapshot: Snapshot) -> list[str]:
    if snapshot.blocking_requests:
        return [f"응답을 기다리는 차단 요청이 {snapshot.blocking_requests}건 있다"]
    return []


def gate_g1(snapshot: Snapshot) -> GateResult:
    reasons = []
    if snapshot.unclassified_files:
        reasons.append(f"분류되지 않은 파일이 {snapshot.unclassified_files}개 있다")
        if not snapshot.blocking_requests:
            # 요청에 대한 응답은 추출을 다시 실행할 때 반영된다.
            reasons.append(REASON_EXTRACT_AGAIN)
    reasons += _blocking(snapshot)
    if not snapshot.review_start_confirmed:
        reasons.append("사용자가 검토 시작을 확인하지 않았다")
    return _gate("G1", reasons)


def gate_g2(snapshot: Snapshot) -> GateResult:
    reasons = []
    remaining = coverage(snapshot).remaining_units
    if remaining:
        reasons.append(f"검토가 끝나지 않은 단위가 {remaining}개 있다")
    reasons += _blocking(snapshot)
    if not snapshot.recheck_done:
        reasons.append("표본 재검토가 끝나지 않았다")
    if not snapshot.crosscheck_done:
        reasons.append("교차 확인이 끝나지 않았다")
    return _gate("G2", reasons)


def gate_g3(snapshot: Snapshot) -> GateResult:
    reasons = []
    if snapshot.pending_solo_assessments:
        pending = snapshot.pending_solo_assessments
        reasons.append(f"단독 평가가 끝나지 않은 부실 코드가 {pending}건 있다")
    if snapshot.pending_chain_candidates:
        reasons.append(f"판정되지 않은 체인 후보가 {snapshot.pending_chain_candidates}건 있다")
    reasons += _blocking(snapshot)
    if not snapshot.exploration_finished:
        reasons.append("빠진 고리 탐색과 영향 확대가 종료 조건에 도달하지 않았다")
    return _gate("G3", reasons)


def gate_s4(snapshot: Snapshot) -> GateResult:
    reasons = [] if snapshot.reports_done else ["보고서 작성이 끝나지 않았다"]
    return _gate("완료", reasons)


_GATES = {Stage.S1: gate_g1, Stage.S2: gate_g2, Stage.S3: gate_g3, Stage.S4: gate_s4}


def current_gate(snapshot: Snapshot) -> GateResult | None:
    """현재 단계에서 다음 단계로 넘어가는 게이트. 완료 단계에는 게이트가 없다."""
    gate = _GATES.get(snapshot.stage)
    return None if gate is None else gate(snapshot)


def all_gates(snapshot: Snapshot) -> list[GateResult]:
    return [gate_g1(snapshot), gate_g2(snapshot), gate_g3(snapshot)]


def next_stage(snapshot: Snapshot) -> Stage:
    """게이트가 열려 있으면 다음 단계, 아니면 현재 단계."""
    gate = current_gate(snapshot)
    if gate is None or not gate.open:
        return snapshot.stage
    return _ORDER[_ORDER.index(snapshot.stage) + 1]


def stage_after_denominator_growth(stage: Stage) -> Stage:
    """OPS-03: 분모가 늘어나면 코드 검토 이후의 단계는 코드 검토로 되돌아간다."""
    return Stage.S2 if _ORDER.index(stage) > _ORDER.index(Stage.S2) else stage


# ---------------------------------------------------------------- 저장소와 연결

META_STAGE = "stage"
META_REVIEW_CONFIRMED = "review_start_confirmed"
META_RECHECK_DONE = "recheck_done"
META_CROSSCHECK_DONE = "crosscheck_done"
META_PENDING_SOLO = "pending_solo_assessments"
META_PENDING_CANDIDATES = "pending_chain_candidates"
META_EXPLORATION_FINISHED = "exploration_finished"
META_REPORTS_DONE = "reports_done"


def read_snapshot(store: Store) -> Snapshot:
    counts = store.coverage_counts()
    blocking = store.scalar(
        "SELECT COUNT(*) FROM requests WHERE blocking = 1 AND state = 'pending'"
    )
    return Snapshot(
        stage=Stage(store.get_meta(META_STAGE, Stage.S1)),
        blocking_requests=blocking,
        unclassified_files=store.count_unclassified_files(),
        review_start_confirmed=store.get_meta(META_REVIEW_CONFIRMED, False),
        total_units=counts["total_units"],
        done_units=counts["done_units"],
        total_lines=counts["total_lines"],
        done_lines=counts["done_lines"],
        recheck_done=store.get_meta(META_RECHECK_DONE, False),
        crosscheck_done=store.get_meta(META_CROSSCHECK_DONE, False),
        pending_solo_assessments=store.get_meta(META_PENDING_SOLO, 0),
        pending_chain_candidates=store.get_meta(META_PENDING_CANDIDATES, 0),
        exploration_finished=store.get_meta(META_EXPLORATION_FINISHED, False),
        reports_done=store.get_meta(META_REPORTS_DONE, False),
    )


def try_advance(store: Store) -> Stage:
    """게이트가 열려 있으면 한 단계 나아간다. 바뀐 뒤의 단계를 돌려준다."""
    with store.transaction():
        snapshot = read_snapshot(store)
        target = next_stage(snapshot)
        if target is not snapshot.stage:
            store.set_meta(META_STAGE, target)
            store.log_event("stage_changed", {"from": snapshot.stage, "to": target})
        return target


def on_denominator_grew(store: Store, added_units: int) -> Stage:
    """OPS-03, COV-08: 분모가 늘어난 뒤의 재진입 처리."""
    with store.transaction():
        stage = Stage(store.get_meta(META_STAGE, Stage.S1))
        target = stage_after_denominator_growth(stage)
        # 새 단위가 표본 재검토와 교차 확인의 대상에 들어가야 하므로 둘 다 다시 한다.
        store.set_meta(META_RECHECK_DONE, False)
        store.set_meta(META_CROSSCHECK_DONE, False)
        if target is not stage:
            store.set_meta(META_STAGE, target)
            store.set_meta(META_EXPLORATION_FINISHED, False)
            store.set_meta(META_REPORTS_DONE, False)
            store.execute(
                "UPDATE chains SET status = ?, data = json_set(data, '$.status', ?)",
                [ChainStatus.NEEDS_REEVALUATION, ChainStatus.NEEDS_REEVALUATION],
            )
        store.log_event(
            "denominator_grew", {"added_units": added_units, "from": stage, "to": target}
        )
        return target
