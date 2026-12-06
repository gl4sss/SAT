"""외부 도구의 가용성 점검 (REQ-03, REQ-04).

설정되지 않은 경우와, 설정되었으나 연결에 실패한 경우를 구분한다.
연결에 실패하면 오류 내용을 고치지 않고 그대로 요청에 담는다.
"""

from __future__ import annotations

import shutil
import socket
import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from urllib.parse import urlsplit

from sat.config import Config
from sat.models.records import RequestType, UserRequest
from sat.userreq.requests import (
    OPTION_EXEMPT,
    OPTION_FALLBACK,
    OPTION_RETRY,
    RequestService,
)


class ToolState(StrEnum):
    AVAILABLE = "사용 가능"
    NOT_CONFIGURED = "설정되지 않음"
    CONNECTION_FAILED = "연결 실패"


@dataclass(frozen=True)
class ToolStatus:
    name: str
    state: ToolState
    detail: str = ""

    @property
    def available(self) -> bool:
        return self.state is ToolState.AVAILABLE


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    output: str


def _run_command(args: list[str]) -> CommandResult:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=60, check=False)
    return CommandResult(proc.returncode, (proc.stdout + proc.stderr).strip())


def _connect(host: str, port: int) -> None:
    with socket.create_connection((host, port), timeout=5):
        pass


TOOL_JADX = "jadx"
TOOL_APKTOOL = "apktool"
TOOL_CODEX = "codex"
TOOL_IDA = "ida-mcp"
TOOL_GHIDRA = "ghidra"

_VERSION_COMMANDS = {
    TOOL_JADX: ["jadx", "--version"],
    TOOL_APKTOOL: ["apktool", "--version"],
    TOOL_CODEX: ["codex", "--version"],
}


class ToolChecker:
    """`which`, `run`, `connect`는 시험에서 바꿔 끼울 수 있다."""

    def __init__(
        self,
        config: Config,
        *,
        which: Callable[[str], str | None] = shutil.which,
        run: Callable[[list[str]], CommandResult] = _run_command,
        connect: Callable[[str, int], None] = _connect,
    ) -> None:
        self.config = config
        self._which = which
        self._run = run
        self._connect = connect

    def check(self, name: str) -> ToolStatus:
        if name in _VERSION_COMMANDS:
            return self._check_command(name)
        if name == TOOL_IDA:
            return self._check_ida()
        if name == TOOL_GHIDRA:
            return self._check_ghidra()
        raise ValueError(f"알 수 없는 도구이다: {name}")

    def check_all(self, names: Iterable[str] | None = None) -> list[ToolStatus]:
        names = names or [TOOL_JADX, TOOL_APKTOOL, TOOL_CODEX, TOOL_IDA, TOOL_GHIDRA]
        return [self.check(name) for name in names]

    def _check_command(self, name: str) -> ToolStatus:
        command = _VERSION_COMMANDS[name]
        if self._which(command[0]) is None:
            return ToolStatus(name, ToolState.NOT_CONFIGURED, f"`{command[0]}` 명령을 찾을 수 없다")
        try:
            result = self._run(command)
        except (OSError, subprocess.SubprocessError) as exc:
            return ToolStatus(name, ToolState.CONNECTION_FAILED, f"{type(exc).__name__}: {exc}")
        if result.returncode != 0:
            return ToolStatus(name, ToolState.CONNECTION_FAILED, result.output)
        first_line = result.output.splitlines()[0] if result.output else ""
        return ToolStatus(name, ToolState.AVAILABLE, first_line)

    def _check_ida(self) -> ToolStatus:
        url = self.config.tools.ida_mcp_url
        if not url:
            return ToolStatus(
                TOOL_IDA, ToolState.NOT_CONFIGURED, "설정의 tools.ida_mcp_url이 비어 있다"
            )
        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if not parts.hostname:
            return ToolStatus(TOOL_IDA, ToolState.NOT_CONFIGURED, f"주소를 해석할 수 없다: {url}")
        try:
            self._connect(parts.hostname, port)
        except OSError as exc:
            return ToolStatus(TOOL_IDA, ToolState.CONNECTION_FAILED, f"{type(exc).__name__}: {exc}")
        return ToolStatus(TOOL_IDA, ToolState.AVAILABLE, url)

    def _check_ghidra(self) -> ToolStatus:
        path = self.config.tools.ghidra_headless
        if not path:
            found = self._which("analyzeHeadless")
            if found is None:
                return ToolStatus(
                    TOOL_GHIDRA,
                    ToolState.NOT_CONFIGURED,
                    "설정의 tools.ghidra_headless가 비어 있고 PATH에도 analyzeHeadless가 없다",
                )
            path = found
        if not Path(path).is_file():
            return ToolStatus(TOOL_GHIDRA, ToolState.CONNECTION_FAILED, f"파일이 없다: {path}")
        return ToolStatus(TOOL_GHIDRA, ToolState.AVAILABLE, path)


def request_tool(
    requests: RequestService,
    status: ToolStatus,
    *,
    purpose: str,
    affected_units: Iterable[str] = (),
    affected_work_units: Iterable[str] = (),
    fallback: str | None = None,
    standing_choice: str | None = None,
) -> UserRequest:
    """사용할 수 없는 도구에 대해 도구 연결 요청을 만든다 (REQ-05, REQ-06).

    `fallback`은 대체 도구의 이름이다. 대체 도구가 있을 때만 그 선택지를 낸다.
    대체 도구로의 전환은 여기서 일어나지 않는다. 호출한 쪽이 응답을 보고 결정한다.
    """
    if status.available:
        raise ValueError(f"사용할 수 있는 도구에는 요청을 만들지 않는다: {status.name}")
    affected_units = list(affected_units)
    affected_work_units = list(affected_work_units)
    options = [OPTION_RETRY]
    if fallback is not None:
        options.append(OPTION_FALLBACK)
    options.append(OPTION_EXEMPT)

    if status.state is ToolState.NOT_CONFIGURED:
        todo = f"{status.name}를 설치하거나 설정한 뒤 `{OPTION_RETRY}`를 고른다."
    else:
        todo = f"{status.name}의 연결 상태를 확인한 뒤 `{OPTION_RETRY}`를 고른다."
    if fallback is not None:
        todo += f" 대체 도구는 {fallback}이다."

    scope = (
        f"검토 단위 {len(affected_units)}개, 작업 단위 {len(affected_work_units)}개가 막혀 있다."
    )
    return requests.create(
        type=RequestType.TOOL,
        reason=f"{purpose}에 {status.name}가 필요한데 상태가 `{status.state}`이다. {scope}",
        todo=todo,
        options=options,
        affected_units=affected_units,
        affected_work_units=affected_work_units,
        error_text=status.detail or None,
        dedupe_key=f"tool:{status.name}",
        standing_choice=standing_choice,
    )
