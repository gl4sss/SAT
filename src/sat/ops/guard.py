"""실행 보호 (OPS-10, OPS-11, OPS-13).

단계를 실행하는 명령을 감싼다. 일시 정지 요청과 Ctrl+C를 받아 진행 중인 작업 단위가 끝나면
멈추게 하고, 실행하는 동안 절전을 막고, 연결의 상대를 기록하고, 시작과 멈춤을 이력에 남긴다.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from sat.ops import children
from sat.ops.keepawake import keep_awake
from sat.ops.netmon import ConnectionMonitor
from sat.orchestrator.queue import TOOL_FAILED
from sat.project import Project

META_PAUSE = "pause_requested"
LOCK_FILENAME = ".run.lock"
REASON_FINISHED = "실행이 끝났다"
REASON_PAUSED = "사용자가 일시 정지했다"
REASON_INTERRUPTED = "사용자가 중단했다 (Ctrl+C)"
REASON_UNAVAILABLE = "LLM 서버가 호출을 받지 않아 멈추었다"


class AlreadyRunning(RuntimeError):
    """이 프로젝트에서 단계를 실행하는 명령이 이미 돌고 있다."""


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def acquire(project: Project, command: str) -> Path:
    """실행 표지를 남긴다. 다른 명령이 돌고 있으면 예외를 낸다.

    두 명령이 같은 작업 큐를 함께 돌리면 서로의 작업 단위를 되돌리고 같은 일을 두 번 한다.
    """
    path = project.directory / LOCK_FILENAME
    if path.is_file():
        try:
            held = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            held = {}
        pid = held.get("pid")
        if isinstance(pid, int) and pid != os.getpid() and _alive(pid):
            raise AlreadyRunning(
                f"이 프로젝트에서 `sat {held.get('command')}`이 이미 실행 중이다 (PID {pid}). "
                f"끝나기를 기다리거나 `sat pause {project.name}`으로 멈춘 뒤 다시 실행한다."
            )
    path.write_text(json.dumps({"pid": os.getpid(), "command": command}), encoding="utf-8")
    return path


@dataclass
class Guard:
    should_stop: Callable[[], bool]
    awake: bool = False


def request_pause(project: Project) -> None:
    """OPS-11: 실행 중인 명령에 일시 정지를 알린다. 새 할당을 멈추고 진행 중인 것만 끝낸다."""
    project.store.set_meta(META_PAUSE, True)
    project.store.log_event("pause_requested", {})


@contextmanager
def run_guard(
    project: Project,
    command: str,
    *,
    awake: bool = True,
    monitor: ConnectionMonitor | None = None,
) -> Iterator[Guard]:
    store = project.store
    lock = acquire(project, command)
    # 새로 실행한다는 것은 진행하겠다는 뜻이므로, 남아 있던 정지 요청은 지운다.
    store.set_meta(META_PAUSE, False)
    project.queue.clear_halt()
    store.log_event("run_started", {"command": command})
    interrupts = 0

    def on_interrupt(_signum, _frame) -> None:
        nonlocal interrupts
        interrupts += 1
        if interrupts >= 2:
            # 바로 끊는다. 따로 떼어 띄운 워커가 남지 않게 직접 끝낸다.
            children.kill_all()
            raise KeyboardInterrupt
        print(
            "\n멈추는 중이다. 진행 중인 작업 단위가 끝나면 멈춘다. 바로 끊으려면 한 번 더 누른다.",
            file=sys.stderr,
        )

    def paused() -> bool:
        return bool(store.get_meta(META_PAUSE, False))

    def halted() -> str | None:
        return project.queue.halt_reason()

    def should_stop() -> bool:
        return interrupts > 0 or paused() or halted() is not None

    in_main = threading.current_thread() is threading.main_thread()
    previous = signal.signal(signal.SIGINT, on_interrupt) if in_main else None
    monitor = ConnectionMonitor() if monitor is None else monitor
    reason = REASON_FINISHED
    try:
        with keep_awake(awake) as is_awake, monitor:
            yield Guard(should_stop, is_awake)
        if interrupts:
            reason = REASON_INTERRUPTED
        elif paused():
            reason = REASON_PAUSED
        elif halted():
            # OPS-05: 사용량 한도는 기다려도 풀리지 않았다. 실패한 시도로 세지 않고 멈춘 것이다.
            reason = f"{REASON_UNAVAILABLE}: {halted()}"
            if str(halted()).startswith(TOOL_FAILED):
                reason = str(halted())
                print(
                    f"\n{halted()}\n"
                    "  진행 중이던 작업은 실패로 세지 않았다. `codex --version`이 도는지 확인하고 "
                    "고친 뒤 같은 명령을 다시 실행하면 이어서 한다.",
                    file=sys.stderr,
                )
            else:
                print(
                    f"\n{REASON_UNAVAILABLE} (사용량 한도). 진행 중이던 작업은 실패로 세지 "
                    f"않았다.\n  서버의 응답: {halted()}\n"
                    "  한도가 풀린 뒤 같은 명령을 다시 실행하면 이어서 한다. "
                    "남은 한도는 `sat quota`로 본다.",
                    file=sys.stderr,
                )
    except KeyboardInterrupt:
        reason = REASON_INTERRUPTED
        raise
    except Exception as exc:
        reason = f"오류로 멈추었다: {type(exc).__name__}: {exc}"
        raise
    finally:
        if previous is not None:
            signal.signal(signal.SIGINT, previous)
        lock.unlink(missing_ok=True)
        monitor.flush(project)
        store.set_meta(META_PAUSE, False)
        project.queue.clear_halt()
        store.log_event("run_stopped", {"command": command, "reason": reason})
