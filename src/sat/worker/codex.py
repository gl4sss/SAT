"""Codex CLI 워커 실행기 (요구 명세서 5.12절).

LLM 호출은 이 모듈만 한다. 오케스트레이터 쪽 코드는 이 모듈을 직접 부르지 않고,
작업 큐의 워커 함수로 주입받는다 (ORC-01, ORC-02).

호출 형태는 Codex CLI로 직접 돌려 보며 확인한 것이다.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from sat.config import WEB_SEARCH_CACHED, WEB_SEARCH_OFF, Config
from sat.ops import children
from sat.orchestrator.queue import TOOL_FAILED, is_blocked

CODEX_HOME_ENV = "CODEX_HOME"
# 설정에 없어도 Codex가 기본으로 띄우는 MCP 서버.
BUILTIN_MCP_SERVERS = ("node_repl",)

# 사용량 한도나 일시적 오류로 보이는 메시지의 조각 (OPS-05).
_TRANSIENT_HINTS = (
    "rate limit",
    "usage limit",
    "too many requests",
    "overloaded",
    "timed out",
    "timeout",
    "connection",
    "temporarily",
    "stream disconnected",
    "429",
    "500",
    "502",
    "503",
)
# 그 가운데 계정의 사용량 한도로 보이는 것. 기다려도 풀리지 않으면 작업 단위의 실패로 세지
# 않고 단계를 멈춘다.
_LIMIT_HINTS = ("usage limit", "rate limit", "too many requests", "quota")
# 막힌 호출의 기록에 남기는 양의 한도. 명령의 출력은 원문의 줄이어서 길다.
TRANSCRIPT_ITEMS_MAX = 400
TRANSCRIPT_TEXT_MAX = 6000


@dataclass(frozen=True)
class Usage:
    """NFR-04: 호출 하나의 토큰 사용량."""

    input_tokens: int = 0
    cached_input_tokens: int = 0
    output_tokens: int = 0
    reasoning_output_tokens: int = 0


@dataclass(frozen=True)
class WorkerResult:
    ok: bool
    output: dict | None = None
    error: str | None = None
    transient: bool = False
    # 사용량 한도 때문에 실패했다. 다시 시도한 뒤에도 그러면 단계를 멈출 사유이다 (OPS-05).
    limited: bool = False
    # 워커 도구가 일을 시작하지 못했다(실행 파일을 띄우지 못했거나, 이벤트 하나 없이 죽었다).
    # 작업 단위의 탓이 아니다. 시도로 세지 않고 단계를 멈출 사유이다.
    unavailable: bool = False
    # 모델 제공자의 안전 필터가 응답을 막았다.
    blocked: bool = False
    # 막힌 호출에서 워커가 막히기 전까지 끝낸 일 (`parse_transcript`). 그 밖에는 비어 있다.
    transcript: tuple[dict, ...] = ()
    session_id: str | None = None
    usage: Usage = field(default_factory=Usage)
    tool_calls: int = 0
    seconds: float = 0.0
    attempts: int = 1


@dataclass(frozen=True)
class CompletedCommand:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def codex_home() -> Path:
    return Path(os.environ.get(CODEX_HOME_ENV) or Path.home() / ".codex")


def inherited_mcp_servers(home: Path | None = None) -> list[str]:
    """사용자의 Codex 설정에 등록된 MCP 서버 이름. 워커에서는 모두 끈다 (WRK-06)."""
    names = set(BUILTIN_MCP_SERVERS)
    path = (home or codex_home()) / "config.toml"
    if path.is_file():
        try:
            config = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            config = {}
        names |= set(config.get("mcp_servers", {}))
    return sorted(names)


def codex_config_sha256(home: Path | None = None) -> str | None:
    """OPS-04: 물려받는 로컬 Codex 설정의 해시."""
    path = (home or codex_home()) / "config.toml"
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


@dataclass(frozen=True)
class LimitWindow:
    """사용량 한도의 창 하나."""

    minutes: int | None
    used_percent: float
    resets_at: int | None  # 초기화되는 시각 (유닉스 시각)

    @property
    def label(self) -> str:
        if not self.minutes:
            return "한도"
        if self.minutes % 1440 == 0:
            return f"{self.minutes // 1440}일 창"
        if self.minutes % 60 == 0:
            return f"{self.minutes // 60}시간 창"
        return f"{self.minutes}분 창"


@dataclass(frozen=True)
class CodexLimits:
    """Codex 계정의 사용량 한도. 마지막 호출 때 서버가 알려 준 값이다."""

    observed_at: str
    plan: str | None
    windows: tuple[LimitWindow, ...]


ROLLOUT_GLOB = "sessions/*/*/*/rollout-*.jsonl"
ROLLOUTS_TO_CHECK = 8


def codex_rate_limits(home: Path | None = None) -> CodexLimits | None:
    """가장 최근의 Codex 세션 기록에 남은 사용량 한도. 없으면 None이다.

    Codex CLI에는 한도를 묻는 명령이 따로 없다. 호출할 때마다 서버가 알려 주는 값이 세션
    기록에 남으므로 그것을 읽는다. 토큰의 수가 아니라 요금제의 창마다 쓴 비율로 나온다.
    """
    root = home or codex_home()
    try:
        files = sorted(root.glob(ROLLOUT_GLOB), key=lambda f: f.stat().st_mtime, reverse=True)
    except OSError:
        return None
    for path in files[:ROLLOUTS_TO_CHECK]:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in reversed(lines):
            if '"rate_limits"' not in line:
                continue
            try:
                event = json.loads(line)
            except ValueError:
                continue
            payload = event.get("payload") if isinstance(event, dict) else None
            limits = payload.get("rate_limits") if isinstance(payload, dict) else None
            if not isinstance(limits, dict):
                continue
            windows = []
            for key in ("primary", "secondary"):
                window = limits.get(key)
                if isinstance(window, dict) and "used_percent" in window:
                    windows.append(
                        LimitWindow(
                            minutes=window.get("window_minutes"),
                            used_percent=float(window["used_percent"]),
                            resets_at=window.get("resets_at"),
                        )
                    )
            if windows:
                return CodexLimits(
                    observed_at=str(event.get("timestamp") or ""),
                    plan=limits.get("plan_type"),
                    windows=tuple(windows),
                )
    return None


def codex_version() -> str | None:
    if shutil.which("codex") is None:
        return None
    proc = subprocess.run(["codex", "--version"], capture_output=True, text=True, check=False)
    return proc.stdout.strip() or None if proc.returncode == 0 else None


def _toml_string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


# `cached`는 OpenAI가 관리하는 색인만 보고 바깥의 웹에 접속하지 않는다. 바깥에 접속하는
# `indexed`, `live`는 앱에서 나온 주소로 요청이 나갈 수 있어 받지 않는다 (P-8, NFR-07).
WEB_SEARCH_MODES = (WEB_SEARCH_OFF, WEB_SEARCH_CACHED)


def build_command(
    config: Config,
    schema_path: Path,
    output_path: Path,
    mcp_servers: list[str],
    *,
    web_search: str = WEB_SEARCH_OFF,
    reasoning_effort: str | None = None,
) -> list[str]:
    """워커 하나를 띄우는 명령. 프롬프트는 표준 입력으로 넣는다.

    `web_search`는 취약점 키우기 단계의 워커만 켠다 (WRK-06, 명세 v1.2).
    """
    if web_search not in WEB_SEARCH_MODES:
        raise ValueError(f"허용하지 않은 웹 검색 방식이다: {web_search}")
    worker = config.worker
    command = [
        "codex",
        "exec",
        "-",
        "-m",
        worker.model,
        "-c",
        f"model_reasoning_effort={_toml_string(reasoning_effort or worker.reasoning_effort)}",
        *(
            ["--cyber-access-program", worker.cyber_access_program]
            if worker.cyber_access_program
            else []
        ),
        # 쓰기와 네트워크를 막는다. 읽기 범위는 프롬프트의 지시로 정한다 (WRK-06, 명세 v1.1).
        "-s",
        "read-only",
        # 웹 검색은 단계에 따라 정하고, 외부 서비스 커넥터는 끈다 (WRK-06, NFR-02, NFR-07).
        "-c",
        f"web_search={_toml_string(web_search)}",
        "--disable",
        "plugins",
        "--disable",
        "apps",
        "--disable",
        "image_generation",
    ]
    for name in mcp_servers:
        command += ["-c", f"mcp_servers.{name}.enabled=false"]
    command += [
        "--skip-git-repo-check",
        "--output-schema",
        str(schema_path),
        "-o",
        str(output_path),
        "--json",
    ]
    return command


def parse_events(stdout: str) -> tuple[str | None, Usage, int, str | None]:
    """이벤트에서 세션 식별자, 사용량, 도구 사용 횟수, 실패 메시지를 읽는다."""
    session_id = None
    usage = Usage()
    tool_calls = 0
    failure = None
    for line in stdout.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        kind = event.get("type")
        if kind == "thread.started":
            session_id = event.get("thread_id")
        elif kind == "turn.completed":
            data = event.get("usage") or {}
            usage = Usage(
                input_tokens=data.get("input_tokens", 0),
                cached_input_tokens=data.get("cached_input_tokens", 0),
                output_tokens=data.get("output_tokens", 0),
                reasoning_output_tokens=data.get("reasoning_output_tokens", 0),
            )
        elif kind == "turn.failed":
            failure = (event.get("error") or {}).get("message") or "turn.failed"
        elif kind == "error" and failure is None:
            failure = event.get("message")
        elif kind == "item.completed":
            item = event.get("item") or {}
            if item.get("type") in ("command_execution", "mcp_tool_call"):
                tool_calls += 1
    return session_id, usage, tool_calls, failure


def _clip(value) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    if len(text) <= TRANSCRIPT_TEXT_MAX:
        return text
    return text[:TRANSCRIPT_TEXT_MAX] + f"\n… (뒤의 {len(text) - TRANSCRIPT_TEXT_MAX:,}자를 줄임)"


def parse_transcript(stdout: str) -> tuple[dict, ...]:
    """이벤트에서 워커가 끝낸 일을 차례대로 읽는다. 호출이 막혔을 때 기록으로 남기려고 쓴다.

    항목은 `{"type": 종류, ...}`이다. 글(`agent_message`, `reasoning`)에는 `text`, 명령
    (`command_execution`)에는 `command`, `output`, `exit_code`, 웹 검색에는 `query`가 든다. 모르는
    종류는 종류만 남긴다. 긴 글과 출력은 줄이고, 줄였음을 적는다.
    """
    items: list[dict] = []
    for line in stdout.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict) or event.get("type") != "item.completed":
            continue
        item = event.get("item")
        if not isinstance(item, dict):
            continue
        kind = str(item.get("type") or "unknown")
        entry: dict = {"type": kind}
        if kind == "command_execution":
            entry["command"] = _clip(item.get("command") or "")
            entry["output"] = _clip(item.get("aggregated_output") or "")
            entry["exit_code"] = item.get("exit_code")
        elif kind == "web_search":
            entry["query"] = _clip(item.get("query") or "")
        elif isinstance(item.get("text"), str):
            entry["text"] = _clip(item["text"])
        items.append(entry)
    if len(items) > TRANSCRIPT_ITEMS_MAX:
        dropped = len(items) - TRANSCRIPT_ITEMS_MAX
        note = {"type": "omitted", "text": f"앞의 {dropped:,}개 항목을 줄였다"}
        items = [note, *items[-TRANSCRIPT_ITEMS_MAX:]]
    return tuple(items)


def is_transient(message: str) -> bool:
    lowered = message.lower()
    return any(hint in lowered for hint in _TRANSIENT_HINTS)


def is_limited(message: str) -> bool:
    lowered = message.lower()
    return any(hint in lowered for hint in _LIMIT_HINTS)


def _run(command: list[str], prompt: str, cwd: Path, timeout: int) -> CompletedCommand:
    # 워커를 따로 떼어 띄운다. 터미널의 Ctrl+C가 워커까지 죽이면, 진행 중인 작업 단위를 끝내고
    # 멈출 수 없고 중단이 실패한 시도로 세어진다 (OPS-11).
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=cwd,
        process_group=0,
    )
    children.register(proc)
    try:
        stdout, stderr = proc.communicate(prompt, timeout=timeout)
    except subprocess.TimeoutExpired:
        children.kill(proc)
        stdout, _ = proc.communicate()
        return CompletedCommand(-1, stdout or "", "", timed_out=True)
    except BaseException:
        children.kill(proc)
        raise
    finally:
        children.unregister(proc)
    return CompletedCommand(proc.returncode, stdout, stderr)


class CodexRunner:
    """Codex CLI를 비대화형으로 실행한다. 호출마다 새 세션을 쓴다 (WRK-01, WRK-04)."""

    def __init__(
        self,
        config: Config,
        *,
        run: Callable[[list[str], str, Path, int], CompletedCommand] = _run,
        sleep: Callable[[float], None] = time.sleep,
        mcp_servers: list[str] | None = None,
        stage: str | None = None,
    ) -> None:
        self.config = config
        # WRK-09: 단계마다 추론 강도가 다를 수 있다.
        self.stage = stage
        self.reasoning_effort = config.reasoning_effort_for(stage)
        self._run = run
        self._sleep = sleep
        self.mcp_servers = inherited_mcp_servers() if mcp_servers is None else mcp_servers

    def for_stage(self, stage: str) -> CodexRunner:
        """그 단계의 추론 강도로 호출하는 실행기. 나머지는 이 실행기와 같다."""
        return CodexRunner(
            self.config,
            run=self._run,
            sleep=self._sleep,
            mcp_servers=self.mcp_servers,
            stage=stage,
        )

    def call(
        self,
        prompt: str,
        schema: dict,
        *,
        web_search: str = WEB_SEARCH_OFF,
        cwd: Path | None = None,
    ) -> WorkerResult:
        """프롬프트 하나를 보내고 스키마에 맞춘 응답을 받는다.

        `cwd`를 주면 그 디렉터리에서 실행한다. 취약점 키우기와 보고서 작성 단계가 증적 묶음을
        읽기 전용으로 열 때 쓴다 (WRK-06). 주지 않으면 빈 디렉터리에서 실행한다.

        사용량 한도나 일시적 오류로 보이면 간격을 두고 다시 시도한다 (OPS-05).
        그 밖의 실패는 그대로 돌려주어, 작업 큐가 실패로 처리하게 한다.
        """
        worker = self.config.worker
        delay = worker.retry_delay_seconds
        attempts = 0
        started = time.monotonic()
        while True:
            attempts += 1
            result = self._call_once(prompt, schema, web_search, cwd)
            if result.ok or not result.transient or attempts > worker.transient_retries:
                seconds = time.monotonic() - started
                return WorkerResult(
                    ok=result.ok,
                    output=result.output,
                    error=result.error,
                    transient=result.transient,
                    limited=result.limited,
                    unavailable=result.unavailable,
                    blocked=result.blocked,
                    transcript=result.transcript,
                    session_id=result.session_id,
                    usage=result.usage,
                    tool_calls=result.tool_calls,
                    seconds=seconds,
                    attempts=attempts,
                )
            self._sleep(delay)
            delay = min(delay * 2, worker.retry_delay_max_seconds)

    def _call_once(
        self, prompt: str, schema: dict, web_search: str, cwd: Path | None
    ) -> WorkerResult:
        # 코드 검토 워커는 빈 작업 디렉터리에서 실행한다 (WRK-06).
        with tempfile.TemporaryDirectory(prefix="sat-worker-") as temp:
            work = Path(temp) / "work"
            work.mkdir()
            if cwd is not None:
                work = Path(cwd)
            schema_path = Path(temp) / "schema.json"
            output_path = Path(temp) / "output.json"
            schema_path.write_text(json.dumps(schema, ensure_ascii=False), encoding="utf-8")
            command = build_command(
                self.config,
                schema_path,
                output_path,
                self.mcp_servers,
                web_search=web_search,
                reasoning_effort=self.reasoning_effort,
            )
            try:
                done = self._run(command, prompt, work, self.config.worker.timeout_seconds)
            except OSError as exc:
                return WorkerResult(ok=False, error=f"{TOOL_FAILED}: {exc}", unavailable=True)
            session_id, usage, tool_calls, failure = parse_events(done.stdout)
            base = dict(session_id=session_id, usage=usage, tool_calls=tool_calls)
            if done.timed_out:
                return WorkerResult(ok=False, error="시간 제한을 넘었다", transient=True, **base)
            # 표준 오류는 근거로 쓰지 않는다. 종료 코드와 이벤트로 판단한다.
            if done.returncode != 0 and failure is None and session_id is None:
                # 세션을 열기도 전에 죽었다. 프롬프트가 아니라 도구나 실행 환경의 문제이다.
                # 표준 오류의 첫 줄은 사용자가 원인을 찾을 수 있게 덧붙일 뿐이다.
                hint = next((line.strip() for line in done.stderr.splitlines() if line.strip()), "")
                message = f"{TOOL_FAILED}: 종료 코드 {done.returncode}"
                if hint:
                    message += f" ({hint[:200]})"
                return WorkerResult(ok=False, error=message, unavailable=True, **base)
            if done.returncode != 0 or failure is not None:
                message = failure or f"종료 코드 {done.returncode}"
                blocked = is_blocked(message)
                return WorkerResult(
                    ok=False,
                    error=message,
                    transient=is_transient(message),
                    limited=is_limited(message),
                    blocked=blocked,
                    transcript=parse_transcript(done.stdout) if blocked else (),
                    **base,
                )
            try:
                output = json.loads(output_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                return WorkerResult(ok=False, error=f"응답을 읽을 수 없다: {exc}", **base)
            return WorkerResult(ok=True, output=output, **base)
