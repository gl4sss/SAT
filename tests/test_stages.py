"""T0-06 단계와 게이트 (요구 명세서 4장, OPS-03, ORC-01)."""

from __future__ import annotations

from dataclasses import replace

from helpers import make_unit
from sat.models.records import Chain
from sat.orchestrator import stages
from sat.orchestrator.stages import Snapshot, Stage


def s2(**overrides) -> Snapshot:
    fields = dict(
        stage=Stage.S2,
        total_units=10,
        done_units=10,
        total_lines=1000,
        done_lines=1000,
        recheck_done=True,
        crosscheck_done=True,
    )
    fields.update(overrides)
    return Snapshot(**fields)


# ---------------------------------------------------------------- G2와 커버리지


def test_one_unfinished_unit_keeps_g2_closed():
    """AC-01: 미완료 검토 단위가 하나라도 있으면 S3을 시작할 수 없다."""
    snapshot = s2(done_units=9, done_lines=990)
    gate = stages.gate_g2(snapshot)
    assert not gate.open
    assert stages.next_stage(snapshot) is Stage.S2


def test_g2_opens_when_nothing_is_left():
    assert stages.gate_g2(s2()).open
    assert stages.next_stage(s2()) is Stage.S3


def test_completion_is_an_integer_condition_not_a_percentage():
    """COV-03: 백분율이 100.0으로 보여도 단위가 남아 있으면 완료가 아니다."""
    snapshot = s2(
        total_units=100_000, done_units=99_999, total_lines=10_000_000, done_lines=9_999_999
    )
    cov = stages.coverage(snapshot)
    assert f"{cov.percent:.1f}" == "100.0"
    assert not cov.complete
    assert not stages.gate_g2(snapshot).open


def test_coverage_is_weighted_by_lines():
    """COV-02."""
    cov = stages.coverage(s2(total_units=2, done_units=1, total_lines=100, done_lines=25))
    assert cov.percent == 25.0
    assert (cov.done_units, cov.total_units, cov.remaining_units) == (1, 2, 1)


def test_g2_waits_for_the_sample_recheck():
    assert not stages.gate_g2(s2(recheck_done=False)).open


def test_blocking_request_keeps_the_gate_closed():
    """REQ-09."""
    assert not stages.gate_g2(s2(blocking_requests=1)).open


# ---------------------------------------------------------------- G1, G3


def test_g1_lists_every_unmet_condition():
    gate = stages.gate_g1(Snapshot(stage=Stage.S1, unclassified_files=2, blocking_requests=1))
    assert not gate.open
    assert len(gate.reasons) == 3  # 미분류 파일, 차단 요청, 사용자 확인


def test_g1_opens_after_classification_and_confirmation():
    snapshot = Snapshot(stage=Stage.S1, review_start_confirmed=True)
    assert stages.gate_g1(snapshot).open
    assert stages.next_stage(snapshot) is Stage.S2


def test_g3_needs_every_assessment_and_a_finished_exploration():
    base = Snapshot(stage=Stage.S3, exploration_finished=True)
    assert stages.gate_g3(base).open
    assert not stages.gate_g3(replace(base, pending_solo_assessments=1)).open
    assert not stages.gate_g3(replace(base, pending_chain_candidates=1)).open
    assert not stages.gate_g3(replace(base, exploration_finished=False)).open


def test_same_snapshot_always_gives_the_same_result():
    """ORC-01."""
    snapshot = s2(done_units=3, done_lines=10, blocking_requests=2)
    assert stages.gate_g2(snapshot) == stages.gate_g2(snapshot)
    assert stages.next_stage(snapshot) == stages.next_stage(snapshot)


def test_stages_advance_one_at_a_time_to_the_end():
    assert stages.next_stage(Snapshot(stage=Stage.S4, reports_done=True)) is Stage.DONE
    assert stages.next_stage(Snapshot(stage=Stage.S4)) is Stage.S4
    assert stages.next_stage(Snapshot(stage=Stage.DONE)) is Stage.DONE


# ---------------------------------------------------------------- 저장소와 연결


def test_try_advance_moves_only_when_the_gate_is_open(store):
    store.upsert_file("classes.dex", "ab" * 32)  # 분류되지 않은 파일
    assert stages.try_advance(store) is Stage.S1
    store.upsert_file("classes.dex", "ab" * 32, "dex", "검토 대상")
    assert stages.try_advance(store) is Stage.S1  # 아직 사용자 확인이 없다
    store.set_meta(stages.META_REVIEW_CONFIRMED, True)
    assert stages.try_advance(store) is Stage.S2
    assert stages.read_snapshot(store).stage is Stage.S2


def test_snapshot_counts_come_from_the_store(store):
    store.add_units([make_unit(1, lines=10), make_unit(2, lines=30)])
    store.mark_unit_reviewed("U-000001")
    snapshot = stages.read_snapshot(store)
    assert (snapshot.total_units, snapshot.done_units) == (2, 1)
    assert (snapshot.total_lines, snapshot.done_lines) == (40, 10)


def _add_chain(store) -> None:
    chain = Chain(
        id="C-000001",
        hypothesis="h",
        attacker_model=["같은 기기의 낮은 권한 프로세스"],
        links=[dict(finding_id="F-000001", satisfies="a", gains="b", verified=False)],
        likelihood=dict(grade="가능", rationale="r"),
        impact=dict(grade="중간", rationale="r"),
        status="성립",
    )
    store.execute(
        "INSERT INTO chains (chain_id, status, likelihood, impact, data, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        [chain.id, chain.status, "가능", "중간", chain.model_dump_json(), store.now()],
    )


def test_new_code_during_s3_goes_back_to_s2_and_flags_chains(store):
    """AC-06, OPS-03."""
    store.set_meta(stages.META_STAGE, Stage.S3)
    store.set_meta(stages.META_RECHECK_DONE, True)
    _add_chain(store)

    store.add_units([make_unit(7)])
    assert stages.on_denominator_grew(store, added_units=1) is Stage.S2

    snapshot = stages.read_snapshot(store)
    assert snapshot.stage is Stage.S2
    assert not stages.gate_g2(snapshot).open
    row = store.query("SELECT status, data FROM chains")[0]
    assert row["status"] == "재평가 필요"
    assert Chain.model_validate_json(row["data"]).status == "재평가 필요"


def test_new_code_during_s2_stays_in_s2(store):
    store.set_meta(stages.META_STAGE, Stage.S2)
    assert stages.on_denominator_grew(store, added_units=1) is Stage.S2
