"""실행 중인 워커 프로세스의 장부.

워커는 터미널의 Ctrl+C가 닿지 않게 따로 떼어 띄운다. 그래야 "진행 중인 작업 단위는 끝내고
멈춘다"가 성립한다 (OPS-11). 대신 바로 끊어야 할 때는 여기 적어 둔 프로세스를 직접 끝낸다.
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading

_lock = threading.Lock()
_running: set[subprocess.Popen] = set()


def register(process: subprocess.Popen) -> None:
    with _lock:
        _running.add(process)


def unregister(process: subprocess.Popen) -> None:
    with _lock:
        _running.discard(process)


def kill(process: subprocess.Popen) -> None:
    """프로세스와, 그것이 띄운 것들을 함께 끝낸다."""
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            process.kill()
        except ProcessLookupError:
            pass


def kill_all() -> int:
    """적어 둔 프로세스를 모두 끝낸다. 끝낸 수를 돌려준다."""
    with _lock:
        targets = list(_running)
    for process in targets:
        kill(process)
    return len(targets)
