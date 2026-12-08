"""T2-01 워커 실행기 (WRK-01, WRK-04, WRK-06, WRK-08 ~ WRK-10, OPS-05)."""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from sat.config import Config, EscalateConfig, WorkerConfig
from sat.worker.codex import (
    CodexRunner,
    CompletedCommand,
    build_command,
    codex_config_sha256,
    inherited_mcp_servers,
    is_blocked,
    is_transient,
    parse_events,
    parse_transcript,
)

SCHEMA = {"type": "object", "properties": {"ok": {"type": "boolean"}}}
OK_EVENTS = "\n".join(
    [
        '{"type":"thread.started","thread_id":"thread-1"}',
        '{"type":"turn.started"}',
        '{"type":"item.completed","item":{"type":"agent_message","text":"{}"}}',
        '{"type":"turn.completed","usage":{"input_tokens":1600,"cached_input_tokens":10,'
        '"output_tokens":90,"reasoning_output_tokens":30}}',
    ]
)


def failed_events(message: str) -> str:
    return "\n".join(
        [
            '{"type":"thread.started","thread_id":"thread-2"}',
            json.dumps({"type": "error", "message": message}),
            json.dumps({"type": "turn.failed", "error": {"message": message}}),
        ]
    )


class FakeCodex:
    """명령과 프롬프트를 기록하고, 정해 둔 결과를 차례로 낸다."""

    def __init__(self, results) -> None:
        self.results = list(results)
        self.commands: list[list[str]] = []
        self.prompts: list[str] = []
        self.cwds = []

    def __call__(self, command, prompt, cwd, timeout) -> CompletedCommand:
        self.commands.append(command)
        self.prompts.append(prompt)
        self.cwds.append((cwd, sorted(p.name for p in cwd.iterdir())))
        result = self.results.pop(0)
        if result.returncode == 0 and not result.timed_out:
            output = command[command.index("-o") + 1]
            with open(output, "w", encoding="utf-8") as handle:
                handle.write('{"ok": true}')
        return result


def runner(results, **worker) -> tuple[CodexRunner, FakeCodex, list[float]]:
    fake = FakeCodex(results)
    sleeps: list[float] = []
    config = Config(worker=WorkerConfig(**worker))
    return (
        CodexRunner(config, run=fake, sleep=sleeps.append, mcp_servers=["ida-pro-mcp"]),
        fake,
        sleeps,
    )


def test_command_follows_the_verified_form(tmp_path):
    """WRK-06, WRK-09: 쓰기와 네트워크를 막고, 웹 검색과 외부 커넥터와 MCP 서버를 끈다."""
    servers = ["burp", "node_repl"]
    command = build_command(Config(), tmp_path / "s.json", tmp_path / "o.json", servers)
    assert command[:3] == ["codex", "exec", "-"]  # 비대화형, 프롬프트는 표준 입력
    assert command[command.index("-m") + 1] == "gpt-6-sol"
    assert 'model_reasoning_effort="high"' in command
    assert "--cyber-access-program" not in command  # 설정에 적었을 때만 넘긴다
    joined = Config(worker={"cyber_access_program": "example_program"})
    command = build_command(joined, tmp_path / "s.json", tmp_path / "o.json", servers)
    assert command[command.index("--cyber-access-program") + 1] == "example_program"
    command = build_command(Config(), tmp_path / "s.json", tmp_path / "o.json", servers)
    assert command[command.index("-s") + 1] == "read-only"
    assert 'web_search="disabled"' in command
    for feature in ("plugins", "apps", "image_generation"):
        assert command[command.index(feature) - 1] == "--disable"
    assert "mcp_servers.burp.enabled=false" in command
    assert "mcp_servers.node_repl.enabled=false" in command
    assert command[command.index("--output-schema") + 1] == str(tmp_path / "s.json")
    assert "--json" in command
    assert not any("dangerously" in part for part in command)


def test_web_search_is_on_only_when_asked_and_never_reaches_outside(tmp_path):
    """WRK-06 (명세 v1.2): 취약점 키우기 단계만 색인 검색을 켠다. 바깥 접속 방식은 받지 않는다."""
    args = (Config(), tmp_path / "s.json", tmp_path / "o.json", [])
    assert 'web_search="disabled"' in build_command(*args)
    command = build_command(*args, web_search=Config().escalate.web_search)
    assert 'web_search="cached"' in command and 'web_search="disabled"' not in command
    assert command[command.index("-s") + 1] == "read-only"
    for mode in ("live", "indexed"):
        with pytest.raises(ValueError):
            build_command(*args, web_search=mode)
        with pytest.raises(ValidationError):
            EscalateConfig(web_search=mode)


def test_runner_passes_the_web_search_mode():
    codex, fake, _ = runner([CompletedCommand(0, OK_EVENTS, "")] * 2)
    codex.call("p", SCHEMA)
    codex.call("p", SCHEMA, web_search="cached")
    assert 'web_search="disabled"' in fake.commands[0]
    assert 'web_search="cached"' in fake.commands[1]


def test_each_stage_uses_its_own_reasoning_effort():
    """WRK-09: 코드 검토는 낮게, 취약점 키우기는 높게 쓴다. 정하지 않은 단계는 기본값이다."""
    codex, fake, _ = runner([CompletedCommand(0, OK_EVENTS, "")] * 4)
    codex.call("p", SCHEMA)
    for stage in ("S2", "S3", "S4"):
        codex.for_stage(stage).call("p", SCHEMA)
    efforts = [
        next(part for part in command if part.startswith("model_reasoning_effort="))
        for command in fake.commands
    ]
    assert efforts == [
        'model_reasoning_effort="high"',
        'model_reasoning_effort="medium"',
        'model_reasoning_effort="xhigh"',
        'model_reasoning_effort="high"',
    ]


def test_stage_effort_can_be_changed_or_left_to_the_default():
    config = Config(
        worker={"reasoning_effort": "low"},
        review={"reasoning_effort": None},
        escalate={"reasoning_effort": "high"},
    )
    assert config.reasoning_efforts() == {"S2": "low", "S3": "high", "S4": "low"}


def test_model_settings_come_from_the_config(tmp_path):
    """AC-13."""
    config = Config(worker=WorkerConfig(model="other", reasoning_effort="low"))
    command = build_command(config, tmp_path / "s", tmp_path / "o", [])
    assert command[command.index("-m") + 1] == "other"
    assert 'model_reasoning_effort="low"' in command


def test_inherited_mcp_servers_are_read_from_the_codex_config(tmp_path):
    (tmp_path / "config.toml").write_text(
        'model = "x"\n[mcp_servers.burp]\nurl = "http://x"\n[mcp_servers.ida-pro-mcp]\nurl = "y"\n'
    )
    assert inherited_mcp_servers(tmp_path) == ["burp", "ida-pro-mcp", "node_repl"]
    assert inherited_mcp_servers(tmp_path / "missing") == ["node_repl"]
    assert len(codex_config_sha256(tmp_path)) == 64  # OPS-04
    assert codex_config_sha256(tmp_path / "missing") is None


def test_events_give_session_usage_and_tool_use():
    session, usage, tools, failure = parse_events(
        OK_EVENTS + '\n{"type":"item.completed","item":{"type":"command_execution"}}\nnot json'
    )
    assert session == "thread-1"
    assert (usage.input_tokens, usage.output_tokens) == (1600, 90)
    assert usage.reasoning_output_tokens == 30
    assert tools == 1 and failure is None


def test_successful_call_returns_the_structured_answer():
    codex, fake, _ = runner([CompletedCommand(0, OK_EVENTS, "MCP 연결 오류 같은 잡음")])
    result = codex.call("프롬프트", SCHEMA)
    assert result.ok and result.output == {"ok": True}
    assert result.session_id == "thread-1" and result.usage.input_tokens == 1600
    assert fake.prompts == ["프롬프트"]
    cwd, entries = fake.cwds[0]
    assert entries == []  # 빈 작업 디렉터리에서 실행한다 (WRK-06)
    assert not cwd.exists()  # 호출이 끝나면 남기지 않는다


def test_failure_is_read_from_the_events_not_from_stderr():
    message = "The 'x' model is not supported when using Codex with a ChatGPT account."
    codex, fake, sleeps = runner([CompletedCommand(1, failed_events(message), "")])
    result = codex.call("p", SCHEMA)
    assert not result.ok and result.error == message
    assert not result.transient and sleeps == [] and len(fake.commands) == 1


def test_transient_failure_is_retried_with_growing_delays():
    """OPS-05."""
    limit = CompletedCommand(1, failed_events("You've hit your usage limit. Try again later."), "")
    codex, fake, sleeps = runner(
        [limit, limit, CompletedCommand(0, OK_EVENTS, "")],
        retry_delay_seconds=10,
        retry_delay_max_seconds=15,
    )
    result = codex.call("p", SCHEMA)
    assert result.ok and result.attempts == 3
    assert sleeps == [10, 15]
    assert len(fake.commands) == 3


def test_retries_stop_after_the_configured_number():
    limit = CompletedCommand(1, failed_events("rate limit exceeded"), "")
    codex, fake, sleeps = runner([limit] * 3, transient_retries=2, retry_delay_seconds=1)
    result = codex.call("p", SCHEMA)
    assert not result.ok and result.transient and result.attempts == 3
    assert len(sleeps) == 2


def test_a_usage_limit_is_told_apart_from_other_transient_failures():
    """OPS-05: 다시 시도해도 풀리지 않는 한도는 단계를 멈출 사유로 따로 알린다."""
    limit = CompletedCommand(1, failed_events("You've hit your usage limit. Try again later."), "")
    codex, _, _ = runner([limit] * 2, transient_retries=1, retry_delay_seconds=1)
    result = codex.call("p", SCHEMA)
    assert not result.ok and result.transient and result.limited and result.attempts == 2
    cut = CompletedCommand(1, failed_events("stream disconnected before completion"), "")
    codex, _, _ = runner([cut], transient_retries=0)
    result = codex.call("p", SCHEMA)
    assert result.transient and not result.limited
    codex, _, _ = runner([CompletedCommand(-1, "", "", timed_out=True)], transient_retries=0)
    assert not codex.call("p", SCHEMA).limited  # 시간 제한은 그 작업의 실패로 센다


def test_a_worker_that_never_starts_is_told_apart_from_a_failed_task():
    """워커가 세션을 열기도 전에 죽으면 작업의 실패가 아니라 도구의 문제로 알린다.

    nexon의 본 검토 도중 Homebrew가 라이브러리를 바꾸어 `codex`(node)가 뜨지 못했다. 그 실패가
    청크마다 시도 횟수를 다 쓰게 해, 청크가 쪼개지고 단위가 검토 불가로 넘어갔다.
    """
    from sat.orchestrator.queue import TOOL_FAILED

    dead = CompletedCommand(-6, "", "dyld[1]: Library not loaded: libllhttp.9.4.dylib\n  more\n")
    codex, fake, sleeps = runner([dead], transient_retries=3)
    result = codex.call("p", SCHEMA)
    assert not result.ok and result.unavailable and not result.transient and not result.limited
    assert result.error == (
        f"{TOOL_FAILED}: 종료 코드 -6 (dyld[1]: Library not loaded: libllhttp.9.4.dylib)"
    )
    assert len(fake.commands) == 1 and sleeps == []  # 기다렸다 다시 하지 않는다

    # 세션을 연 뒤의 실패와 서버가 알린 실패는 그 작업의 실패이다.
    told = CompletedCommand(1, failed_events("invalid schema"), "")
    codex, _, _ = runner([told], transient_retries=0)
    assert not codex.call("p", SCHEMA).unavailable

    def missing(command, prompt, cwd, timeout):
        raise FileNotFoundError(2, "No such file or directory", "codex")

    from sat.worker.codex import CodexRunner

    gone = CodexRunner(codex.config, run=missing, sleep=lambda _s: None, mcp_servers=[])
    result = gone.call("p", SCHEMA)
    assert result.unavailable and result.error.startswith(TOOL_FAILED)


def test_timeout_counts_as_transient():
    codex, _, sleeps = runner(
        [CompletedCommand(-1, "", "", timed_out=True), CompletedCommand(0, OK_EVENTS, "")],
        retry_delay_seconds=1,
    )
    assert codex.call("p", SCHEMA).ok and sleeps == [1]


def test_transient_messages_are_recognized():
    assert is_transient("Rate limit reached")
    assert is_transient("stream disconnected before completion")
    assert not is_transient("invalid_access_program")


def write_rollout(home, name: str, lines: list[dict], mtime: int) -> None:
    import os

    path = home / "sessions" / "2026" / "11" / "27" / f"rollout-{name}.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(line) for line in lines) + "\n", encoding="utf-8")
    os.utime(path, (mtime, mtime))


def limits_event(stamp: str, primary: dict | None, secondary: dict | None = None) -> dict:
    limits = {"primary": primary, "secondary": secondary, "plan_type": "pro"}
    return {
        "timestamp": stamp,
        "type": "event_msg",
        "payload": {"type": "token_count", "info": {}, "rate_limits": limits},
    }


def test_rate_limits_are_read_from_the_latest_session_record(tmp_path):
    """Codex에는 한도를 묻는 명령이 없다. 마지막 호출 때 세션 기록에 남은 값을 읽는다."""
    from sat.worker.codex import codex_rate_limits

    assert codex_rate_limits(tmp_path) is None  # 기록이 없다
    week = {"used_percent": 8.0, "window_minutes": 10080, "resets_at": 1796272740}
    five = {"used_percent": 41.5, "window_minutes": 300, "resets_at": None}
    write_rollout(
        tmp_path, "old", [limits_event("2026-11-26T01:00:00Z", {**week, "used_percent": 2.0})], 100
    )
    write_rollout(
        tmp_path,
        "new",
        [
            {"type": "session_meta", "payload": {}},
            limits_event("2026-11-26T15:00:00Z", {**week, "used_percent": 7.0}),
            limits_event("2026-11-26T15:08:35Z", five, week),
            {"type": "event_msg", "payload": {"type": "task_complete"}},
        ],
        200,
    )
    write_rollout(tmp_path, "newest-without-limits", [{"type": "session_meta", "payload": {}}], 300)
    limits = codex_rate_limits(tmp_path)
    assert limits.observed_at == "2026-11-26T15:08:35Z" and limits.plan == "pro"
    assert [(w.label, w.used_percent) for w in limits.windows] == [
        ("5시간 창", 41.5),
        ("7일 창", 8.0),
    ]


def test_quota_command_shows_what_is_left(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from sat.cli import app

    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    runner = CliRunner()
    assert "찾지 못했다" in runner.invoke(app, ["quota"]).output
    week = {"used_percent": 8.0, "window_minutes": 10080, "resets_at": 1796272740}
    write_rollout(tmp_path, "a", [limits_event("2026-11-26T15:08:35Z", week)], 100)
    output = runner.invoke(app, ["quota"]).output
    assert (
        "7일 창: 8% 사용, 92% 남음" in output and "요금제 pro" in output and "에 초기화" in output
    )


# ---------------------------------------------------------------- 제공자의 안전 필터에 막힌 호출

FLAGGED = (
    "This content was flagged for possible cybersecurity risk. If this seems wrong, try "
    "rephrasing your request."
)


def blocked_events() -> str:
    """명령 둘과 글 하나를 끝낸 뒤에 막힌 호출의 이벤트."""
    items = [
        {"type": "reasoning", "text": "copy_body의 길이 검사를 본다"},
        {
            "type": "command_execution",
            "command": "sed -n 1,20p extracted/native/demo/pseudo/body.c",
            "aggregated_output": "memcpy(body, buf + 8, len);\n",
            "exit_code": 0,
        },
        {"type": "agent_message", "text": "len이 그대로 memcpy에 들어간다"},
        {"type": "web_search", "query": "memcpy overlap"},
        {"type": "todo_list", "items": []},
    ]
    lines = ['{"type":"thread.started","thread_id":"thread-9"}', "not json"]
    lines += [json.dumps({"type": "item.completed", "item": item}) for item in items]
    lines.append(json.dumps({"type": "item.started", "item": {"type": "command_execution"}}))
    lines.append(json.dumps({"type": "turn.failed", "error": {"message": FLAGGED}}))
    return "\n".join(lines)


def test_safety_block_is_told_apart_from_other_failures():
    assert is_blocked(FLAGGED) and not is_transient(FLAGGED)
    assert not is_blocked("stream disconnected before completion")
    assert not is_blocked("시간 제한을 넘었다")


def test_blocked_call_returns_what_the_worker_did_before_it(tmp_path):
    codex = FakeCodex([CompletedCommand(1, blocked_events(), "")])
    result = CodexRunner(Config(), run=codex, mcp_servers=[]).call("prompt", SCHEMA)
    assert not result.ok and result.blocked and result.attempts == 1  # 다시 시도하지 않는다
    assert [item["type"] for item in result.transcript] == [
        "reasoning",
        "command_execution",
        "agent_message",
        "web_search",
        "todo_list",
    ]
    command = result.transcript[1]
    assert command["command"].startswith("sed -n") and command["exit_code"] == 0
    assert "memcpy(body" in command["output"]
    assert result.transcript[2]["text"] == "len이 그대로 memcpy에 들어간다"
    assert result.transcript[3]["query"] == "memcpy overlap"
    assert result.transcript[4] == {"type": "todo_list"}  # 모르는 종류는 종류만 남긴다


def test_other_failures_carry_no_transcript():
    codex = FakeCodex([CompletedCommand(1, failed_events("응답이 잘렸다"), "")])
    result = CodexRunner(Config(), run=codex, mcp_servers=[]).call("prompt", SCHEMA)
    assert not result.ok and not result.blocked and result.transcript == ()


def test_long_output_and_many_items_are_cut_and_said_so():
    long_item = {"type": "command_execution", "command": "cat big", "aggregated_output": "x" * 9000}
    many = [{"type": "agent_message", "text": f"글 {n}"} for n in range(450)]
    stdout = "\n".join(
        json.dumps({"type": "item.completed", "item": item}) for item in [long_item, *many]
    )
    transcript = parse_transcript(stdout)
    assert len(transcript) == 401 and transcript[0]["type"] == "omitted"
    assert "51개 항목을 줄였다" in transcript[0]["text"]
    (cut,) = parse_transcript(json.dumps({"type": "item.completed", "item": long_item}))
    assert len(cut["output"]) < 9000 and "3,000자를 줄임" in cut["output"]
