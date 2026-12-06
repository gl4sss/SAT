"""T0-07 작업 큐와 스케줄러 (WRK-02, WRK-05, REV-06, OPS-01, OPS-02, OPS-09, ORC-03)."""

from __future__ import annotations

import threading
import time

import pytest

from helpers import work_units
from sat.orchestrator.queue import (
    BLOCKED,
    DONE,
    FAILED,
    PENDING,
    RUNNING,
    QueueError,
    Validation,
    WorkerUnavailable,
    WorkQueue,
    WorkUnit,
    run_stage,
)
from sat.store import Store


def ok(_wu, _output) -> Validation:
    return Validation(True)


def record(store):
    """결과를 저장소에 남기는 apply 함수. 작업 단위마다 한 줄을 쓴다."""

    def apply(wu, output) -> None:
        store.log_event("applied", {"id": wu.id, "output": output})

    return apply


def applied_ids(store) -> list[str]:
    import json

    rows = store.query("SELECT data FROM events WHERE kind = 'applied' ORDER BY id")
    return [json.loads(row["data"])["id"] for row in rows]


# ---------------------------------------------------------------- 계획과 할당


def test_plan_is_idempotent(queue):
    assert queue.plan(work_units(3)) == 3
    assert queue.plan(work_units(5)) == 2
    assert queue.counts()[PENDING] == 5


def test_claim_order_is_deterministic(queue):
    """ORC-01: 같은 상태에서는 같은 순서로 할당한다."""
    queue.plan(reversed(work_units(3)))
    assert [queue.claim("S2").id for _ in range(3)] == ["S2-000001", "S2-000002", "S2-000003"]
    assert queue.claim("S2") is None


def test_claim_only_takes_the_requested_stage(queue):
    queue.plan(work_units(1, stage="S3"))
    assert queue.claim("S2") is None
    assert queue.claim("S3").id == "S3-000001"


# ---------------------------------------------------------------- 완료 판정


def test_processing_the_same_unit_twice_applies_it_once(store, queue):
    """OPS-02."""
    queue.plan(work_units(1))
    wu = queue.claim("S2")
    assert queue.complete(wu.id, lambda: record(store)(wu, "첫 번째"))
    assert not queue.complete(wu.id, lambda: record(store)(wu, "두 번째"))
    assert applied_ids(store) == ["S2-000001"]


def test_result_and_state_change_are_one_transaction(store, queue):
    queue.plan(work_units(1))
    wu = queue.claim("S2")

    def apply() -> None:
        store.log_event("applied", {"id": wu.id})
        raise RuntimeError("반영 도중 실패")

    with pytest.raises(RuntimeError):
        queue.complete(wu.id, apply)
    assert applied_ids(store) == []
    assert queue.get(wu.id).state == RUNNING


def test_completing_a_unit_that_is_not_running_is_an_error(queue):
    queue.plan(work_units(1))
    with pytest.raises(QueueError):
        queue.complete("S2-000001", lambda: None)


def test_worker_saying_done_is_not_enough(store, queue):
    """WRK-05, AC-12: 검증에 실패하면 워커가 완료를 보고해도 완료가 아니다."""
    queue.plan(work_units(1))

    stats = run_stage(
        queue,
        "S2",
        worker=lambda wu: {"status": "완료했습니다"},
        validate=lambda wu, output: Validation(False, "인용한 코드가 원문에 없다"),
        apply=record(store),
        concurrency=1,
    )

    wu = queue.get("S2-000001")
    assert wu.state == FAILED
    assert wu.attempts == 3  # 최대 시도 횟수까지 다시 할당된다
    assert wu.last_error == "인용한 코드가 원문에 없다"
    assert stats.completed == 0
    assert stats.given_up == ["S2-000001"]
    assert applied_ids(store) == []


def test_failed_attempt_is_retried_and_then_succeeds(store, queue):
    queue.plan(work_units(1))
    calls = []

    def flaky(wu):
        calls.append(wu.attempts)
        if len(calls) == 1:
            raise TimeoutError("시간 초과")
        return "ok"

    stats = run_stage(queue, "S2", worker=flaky, validate=ok, apply=record(store), concurrency=1)
    assert calls == [1, 2]
    assert stats.completed == 1 and stats.failed_attempts == 1
    assert queue.get("S2-000001").state == DONE


# ---------------------------------------------------------------- 중단과 재개


def test_restart_does_not_redo_finished_work(tmp_path):
    """OPS-01, OPS-09, AC-08의 큐 부분."""
    path = tmp_path / "state.sqlite"
    with Store(path) as store:
        queue = WorkQueue(store, max_attempts=3)
        queue.plan(work_units(3))
        first = queue.claim("S2")
        queue.complete(first.id, lambda: record(store)(first, "ok"))
        queue.claim("S2")  # 두 번째는 진행 중인 채로 프로세스가 죽는다

    with Store(path) as store:
        queue = WorkQueue(store, max_attempts=3)
        assert queue.recover() == 1
        assert queue.get("S2-000002").state == PENDING
        assert queue.get("S2-000002").attempts == 0  # 중단된 시도는 세지 않는다
        processed = []

        def worker(wu):
            processed.append(wu.id)
            return "ok"

        run_stage(queue, "S2", worker=worker, validate=ok, apply=record(store), concurrency=2)
        assert sorted(processed) == ["S2-000002", "S2-000003"]
        assert applied_ids(store).count("S2-000001") == 1
        assert queue.counts()[DONE] == 3


def test_stop_request_finishes_running_work_and_assigns_nothing_new(store, queue):
    """OPS-11."""
    queue.plan(work_units(5))
    stop = threading.Event()

    def worker(wu):
        stop.set()  # 첫 작업이 시작되면 정지를 요청한다
        return "ok"

    stats = run_stage(
        queue,
        "S2",
        worker=worker,
        validate=ok,
        apply=record(store),
        concurrency=1,
        should_stop=stop.is_set,
    )
    assert stats.completed == 1
    assert queue.counts() == {PENDING: 4, RUNNING: 0, DONE: 1, FAILED: 0, BLOCKED: 0}


# ---------------------------------------------------------------- 병렬 처리


def test_concurrency_limit_is_respected(store, queue):
    """REV-06, WRK-10."""
    queue.plan(work_units(12))
    lock = threading.Lock()
    active = 0
    peak = 0

    def worker(wu):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.02)
        with lock:
            active -= 1
        return "ok"

    stats = run_stage(queue, "S2", worker=worker, validate=ok, apply=record(store), concurrency=3)
    assert stats.completed == 12
    assert 1 < peak <= 3


def test_blocked_unit_is_skipped_until_unblocked(store, queue):
    queue.plan(work_units(2))
    queue.block("S2-000001")
    run_stage(queue, "S2", worker=lambda wu: "ok", validate=ok, apply=record(store), concurrency=1)
    assert applied_ids(store) == ["S2-000002"]
    queue.unblock("S2-000001")
    assert queue.get("S2-000001").state == PENDING


def test_failure_while_stopping_is_not_counted_as_an_attempt(store, queue):
    """OPS-11: 멈추는 도중에 끝나지 못한 시도는 실패가 아니다."""
    queue.plan(work_units(1))
    stopping = []

    def worker(wu):
        stopping.append(True)  # 일하는 동안 중단 요청이 들어온다
        return None

    stats = run_stage(
        queue,
        "S2",
        worker=worker,
        validate=lambda wu, output: Validation(False, "중단되어 응답이 없다"),
        apply=lambda wu, output: None,
        concurrency=1,
        should_stop=lambda: bool(stopping),
    )
    (wu,) = queue.list("S2")
    assert (wu.state, wu.attempts) == ("pending", 0)
    assert stats.failed_attempts == 0 and stats.given_up == []


def test_attempt_limit_can_differ_by_stage(store):
    """코드 검토는 한 번만 다시 시키고, 뒤 단계는 사유를 알려 더 시킨다."""
    queue = WorkQueue(store, max_attempts=3, per_stage={"S2": 2, "S4": 3})
    assert queue.attempts_for("S2-pilot") == 2 and queue.attempts_for("S2-recheck") == 2
    assert queue.attempts_for("S4") == 3 and queue.attempts_for("S3") == 3
    queue.plan([WorkUnit(id="S2-000001", stage="S2", kind="review", payload={})])
    queue.plan([WorkUnit(id="S4-000001", stage="S4", kind="vuln", payload={})])
    for stage, expected in (
        ("S2", ["pending", "failed"]),
        ("S4", ["pending", "pending", "failed"]),
    ):
        states = []
        while not states or states[-1] == "pending":
            states.append(queue.fail(queue.claim(stage).id, "불합격"))
        assert states == expected


def test_a_server_limit_stops_the_stage_without_counting_attempts(store, queue):
    """OPS-05: 사용량 한도로 실패한 것은 작업 단위의 탓이 아니다. 세지 않고 멈춘다."""
    queue.plan(work_units(3))
    calls = []
    limit = Validation(False, "You've hit your usage limit.", halt=True)
    stats = run_stage(
        queue,
        "S2",
        worker=lambda wu: calls.append(wu.id),
        validate=lambda wu, output: limit,
        apply=lambda wu, output: None,
        concurrency=1,
    )
    assert calls == ["S2-000001"]  # 남은 것은 부르지 않는다
    assert {(wu.state, wu.attempts) for wu in queue.list("S2")} == {("pending", 0)}
    assert stats.halted == limit.error and stats.failed_attempts == 0 and stats.given_up == []
    assert queue.halt_reason() == limit.error
    # 표시를 지우지 않고 다시 돌리면, 같은 호출을 되풀이하지 않고 알린다.
    with pytest.raises(WorkerUnavailable):
        run_stage(queue, "S2", worker=calls.append, validate=ok, apply=record(store), concurrency=1)
    queue.clear_halt()
    stats = run_stage(
        queue, "S2", worker=lambda wu: "ok", validate=ok, apply=record(store), concurrency=1
    )
    assert stats.completed == 3 and stats.halted is None


def test_work_in_flight_is_released_when_the_server_stops_answering(store, queue):
    """한도에 닿은 뒤에 끝난 다른 작업의 실패도 세지 않는다. 성공한 것은 그대로 반영한다."""
    queue.plan(work_units(3))
    gate = threading.Barrier(3)

    def worker(wu):
        gate.wait(timeout=5)  # 셋이 함께 돌고 있다
        return wu.id

    def validate(wu, output):
        if output == "S2-000001":
            return Validation(True)
        return Validation(False, "usage limit", halt=output == "S2-000002")

    stats = run_stage(
        queue, "S2", worker=worker, validate=validate, apply=record(store), concurrency=3
    )
    states = {wu.id: (wu.state, wu.attempts) for wu in queue.list("S2")}
    assert states["S2-000001"] == ("done", 1)
    assert states["S2-000002"] == ("pending", 0)
    # 셋째는 한도 표시보다 먼저 끝났으면 실패한 시도로, 뒤에 끝났으면 세지 않고 돌아간다.
    assert states["S2-000003"] in {("pending", 0), ("pending", 1)}
    assert stats.halted == "usage limit"
