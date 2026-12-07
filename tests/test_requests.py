"""T0-08 사용자 요청 (REQ-01, 02, 05 ~ 11, COV-07)."""

from __future__ import annotations

import pytest

from helpers import make_unit, work_units
from sat.models.records import RequestType
from sat.orchestrator import stages
from sat.orchestrator.queue import BLOCKED, PENDING, Validation, run_stage
from sat.userreq.requests import (
    OPTION_EXEMPT,
    OPTION_FALLBACK,
    OPTION_RETRY,
    OPTION_SKIP,
    OPTION_SUPPLIED,
    STANDING_PREFERENCE_NOTE,
    RequestError,
)


def tool_request(requests, **overrides):
    fields = dict(
        type=RequestType.TOOL,
        reason="네이티브 추출에 ida-mcp가 필요한데 연결에 실패했다.",
        todo="IDA를 연결한 뒤 재시도를 고른다.",
        options=[OPTION_RETRY, OPTION_FALLBACK, OPTION_EXEMPT],
        error_text="ECONNREFUSED",
    )
    fields.update(overrides)
    return requests.create(**fields)


def test_request_says_what_why_scope_and_options(requests):
    """REQ-05."""
    request = tool_request(requests, affected_units=["U-000002", "U-000001"])
    assert request.id == "R-000001"
    assert request.reason and request.todo
    assert request.affected_units == ["U-000001", "U-000002"]
    assert request.options == [OPTION_RETRY, OPTION_FALLBACK, OPTION_EXEMPT]
    assert request.error_text == "ECONNREFUSED"
    assert request.response is None


def test_blocking_follows_the_request_type(requests):
    """REQ-08."""
    assert tool_request(requests).blocking
    assert requests.create(
        type=RequestType.DECISION, reason="r", todo="t", options=["진행", "중단"]
    ).blocking
    assert not requests.create(
        type=RequestType.MATERIAL,
        reason="패커로 암호화된 본체가 있다.",
        todo="언패킹 덤프를 input에 넣는다.",
        options=[OPTION_SUPPLIED, OPTION_SKIP],
    ).blocking


def test_only_the_affected_work_is_stopped(store, queue, requests):
    """REQ-09: 차단 요청이 대기 중이어도 다른 작업은 계속 진행한다."""
    queue.plan(work_units(3))
    tool_request(requests, affected_work_units=["S2-000002"])
    done = []

    def apply(wu, output) -> None:
        done.append(wu.id)

    run_stage(
        queue,
        "S2",
        worker=lambda wu: "ok",
        validate=lambda wu, output: Validation(True),
        apply=apply,
        concurrency=2,
    )
    assert sorted(done) == ["S2-000001", "S2-000003"]
    assert queue.get("S2-000002").state == BLOCKED


def test_pending_blocking_request_keeps_the_gate_closed(store, requests):
    """REQ-09: 차단된 단위가 해소되기 전에는 게이트를 열지 않는다."""
    store.set_meta(stages.META_STAGE, "S2")
    store.set_meta(stages.META_RECHECK_DONE, True)
    store.set_meta(stages.META_CROSSCHECK_DONE, True)
    assert stages.gate_g2(stages.read_snapshot(store)).open

    request = tool_request(requests)
    assert not stages.gate_g2(stages.read_snapshot(store)).open

    requests.respond(request.id, OPTION_RETRY)
    assert stages.gate_g2(stages.read_snapshot(store)).open


def test_response_puts_the_work_back_in_the_queue(queue, requests):
    """REQ-10."""
    queue.plan(work_units(1))
    request = tool_request(requests, affected_work_units=["S2-000001"])
    assert queue.get("S2-000001").state == BLOCKED

    responded = requests.respond(request.id, OPTION_RETRY)
    assert responded.response == OPTION_RETRY and responded.responded_at
    assert queue.get("S2-000001").state == PENDING
    assert requests.pending() == []


def test_work_stays_blocked_while_another_request_still_holds_it(queue, requests):
    queue.plan(work_units(1))
    first = tool_request(requests, affected_work_units=["S2-000001"], dedupe_key="tool:ida")
    second = tool_request(requests, affected_work_units=["S2-000001"], dedupe_key="tool:codex")
    requests.respond(first.id, OPTION_RETRY)
    assert queue.get("S2-000001").state == BLOCKED
    requests.respond(second.id, OPTION_RETRY)
    assert queue.get("S2-000001").state == PENDING


def test_exemption_happens_only_through_a_user_response(store, requests):
    """COV-07, REQ-07: 시스템이 스스로 면제할 수 없다."""
    store.add_units([make_unit(1), make_unit(2, scope="검토 불가")])
    store.mark_unit_reviewed("U-000001")
    request = tool_request(requests, affected_units=["U-000002"])

    # 응답 전: 검토 불가 단위가 분모에 남아 게이트를 막는다.
    assert store.coverage_counts()["total_units"] == 2
    assert store.get_unit("U-000002").scope == "검토 불가"

    requests.respond(request.id, OPTION_EXEMPT)
    unit = store.get_unit("U-000002")
    assert unit.scope == "제외"
    assert unit.exclusion_reason == "검토 불가(면제 승인됨)"
    assert request.id in unit.scope_evidence
    assert store.coverage_counts()["total_units"] == 1


def test_answer_must_be_one_of_the_options(requests):
    request = tool_request(requests, options=[OPTION_RETRY, OPTION_EXEMPT])
    with pytest.raises(RequestError):
        requests.respond(request.id, OPTION_FALLBACK)  # 대체 도구가 없는 요청이다
    with pytest.raises(RequestError):
        requests.respond("R-999999", OPTION_RETRY)


def test_a_request_is_answered_once(requests):
    request = tool_request(requests)
    requests.respond(request.id, OPTION_RETRY)
    with pytest.raises(RequestError):
        requests.respond(request.id, OPTION_EXEMPT)


def test_same_need_is_one_request_with_a_growing_scope(queue, requests):
    queue.plan(work_units(2))
    first = tool_request(requests, affected_work_units=["S2-000001"], dedupe_key="tool:ida")
    again = tool_request(requests, affected_work_units=["S2-000002"], dedupe_key="tool:ida")
    assert again.id == first.id
    assert again.affected_work_units == ["S2-000001", "S2-000002"]
    assert len(requests.pending()) == 1
    assert queue.get("S2-000002").state == BLOCKED


def test_standing_preference_is_recorded_as_an_answer(queue, requests):
    """REQ-07: 상시 선호가 있으면 묻지 않되, 그 사실을 이력에 남긴다."""
    queue.plan(work_units(1))
    request = tool_request(
        requests, affected_work_units=["S2-000001"], standing_choice=OPTION_FALLBACK
    )
    assert request.response == OPTION_FALLBACK
    assert request.response_note == STANDING_PREFERENCE_NOTE
    assert requests.pending() == []
    assert queue.get("S2-000001").state == PENDING


def test_history_keeps_every_request_and_answer_with_times(store, requests):
    """REQ-11."""
    first = tool_request(requests)
    requests.respond(first.id, OPTION_RETRY, note="IDA를 다시 켰다")
    tool_request(requests, dedupe_key="tool:codex")

    history = requests.history()
    assert [r.id for r in history] == ["R-000001", "R-000002"]
    assert history[0].created_at and history[0].responded_at
    assert history[0].response_note == "IDA를 다시 켰다"
    assert history[1].response is None
    kinds = [row["kind"] for row in store.query("SELECT kind FROM events ORDER BY id")]
    assert kinds == ["request_created", "request_responded", "request_created"]
