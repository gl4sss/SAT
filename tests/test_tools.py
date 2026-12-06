"""T0-09 도구 점검기 (REQ-03, REQ-04, REQ-06, AC-05)."""

from __future__ import annotations

import pytest

from helpers import work_units
from sat.config import Config, ToolsConfig
from sat.orchestrator.queue import BLOCKED
from sat.userreq.requests import OPTION_EXEMPT, OPTION_FALLBACK, OPTION_RETRY
from sat.userreq.tools import (
    TOOL_GHIDRA,
    TOOL_IDA,
    TOOL_JADX,
    CommandResult,
    ToolChecker,
    ToolState,
    request_tool,
)


def checker(config=None, *, which=None, run=None, connect=None) -> ToolChecker:
    return ToolChecker(
        config or Config(),
        which=which or (lambda name: f"/usr/bin/{name}"),
        run=run or (lambda args: CommandResult(0, "1.5.6")),
        connect=connect or (lambda host, port: None),
    )


def test_available_command_reports_its_version():
    status = checker().check(TOOL_JADX)
    assert status.available and status.detail == "1.5.6"


def test_missing_command_is_not_configured():
    """REQ-04: 설정되지 않은 경우."""
    status = checker(which=lambda name: None).check(TOOL_JADX)
    assert status.state is ToolState.NOT_CONFIGURED


def test_failing_command_is_a_connection_failure_with_the_output_as_is():
    """REQ-04: 연결 실패 시 오류 내용을 그대로 보여야 한다."""
    message = "Error: JAVA_HOME is not set and no 'java' command could be found"
    status = checker(run=lambda args: CommandResult(1, message)).check(TOOL_JADX)
    assert status.state is ToolState.CONNECTION_FAILED
    assert status.detail == message


def test_ida_without_an_address_is_not_configured():
    assert checker().check(TOOL_IDA).state is ToolState.NOT_CONFIGURED


def test_ida_refusing_the_connection_is_a_connection_failure():
    config = Config(tools=ToolsConfig(ida_mcp_url="http://127.0.0.1:13337/mcp"))
    seen = []

    def refuse(host, port):
        seen.append((host, port))
        raise ConnectionRefusedError(61, "Connection refused")

    status = checker(config, connect=refuse).check(TOOL_IDA)
    assert seen == [("127.0.0.1", 13337)]
    assert status.state is ToolState.CONNECTION_FAILED
    assert "Connection refused" in status.detail


def test_ida_accepting_the_connection_is_available():
    config = Config(tools=ToolsConfig(ida_mcp_url="http://127.0.0.1:13337/mcp"))
    assert checker(config).check(TOOL_IDA).available


def test_ghidra_needs_a_path_or_a_command_on_path(tmp_path):
    assert checker(which=lambda name: None).check(TOOL_GHIDRA).state is ToolState.NOT_CONFIGURED
    missing = Config(tools=ToolsConfig(ghidra_headless=str(tmp_path / "analyzeHeadless")))
    assert checker(missing).check(TOOL_GHIDRA).state is ToolState.CONNECTION_FAILED
    (tmp_path / "analyzeHeadless").write_text("#!/bin/sh\n")
    assert checker(missing).check(TOOL_GHIDRA).available


def test_unavailable_tool_becomes_a_request_and_nothing_else_changes(queue, requests):
    """AC-05: 요청이 생성되고, 응답 전에는 대체 도구로 전환되거나 면제되지 않는다."""
    queue.plan(work_units(1))
    status = checker().check(TOOL_IDA)

    request = request_tool(
        requests,
        status,
        purpose="네이티브 라이브러리 추출",
        affected_units=["U-000001"],
        affected_work_units=["S2-000001"],
        fallback="ghidra",
    )

    assert request.blocking and request.response is None
    assert request.options == [OPTION_RETRY, OPTION_FALLBACK, OPTION_EXEMPT]  # REQ-06
    assert "ida-mcp" in request.reason and "ghidra" in request.todo
    assert request.error_text == status.detail
    assert queue.get("S2-000001").state == BLOCKED
    assert [r.id for r in requests.pending(blocking_only=True)] == [request.id]


def test_fallback_is_offered_only_when_there_is_one(requests):
    status = checker(which=lambda name: None).check(TOOL_JADX)
    request = request_tool(requests, status, purpose="DEX 디컴파일")
    assert request.options == [OPTION_RETRY, OPTION_EXEMPT]


def test_repeated_checks_do_not_pile_up_requests(requests):
    status = checker().check(TOOL_IDA)
    first = request_tool(requests, status, purpose="추출", affected_units=["U-000001"])
    second = request_tool(requests, status, purpose="추출", affected_units=["U-000002"])
    assert first.id == second.id
    assert second.affected_units == ["U-000001", "U-000002"]


def test_no_request_for_an_available_tool(requests):
    with pytest.raises(ValueError):
        request_tool(requests, checker().check(TOOL_JADX), purpose="DEX 디컴파일")
