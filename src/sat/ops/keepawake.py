"""절전 방지 (OPS-13, AC-23).

실행하는 동안 기기가 절전 상태로 들어가지 않게 한다. macOS의 `caffeinate`를 쓰며, 이
프로세스가 어떻게 끝나든(정상 종료, 오류, 강제 종료) 절전 방지가 함께 풀리게 한다.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager

TOOL = "caffeinate"


def command(pid: int) -> list[str]:
    # -i: 유휴 절전을 막는다. -s: 전원에 연결되어 있을 때 시스템 절전을 막는다.
    # -w: 지켜보는 프로세스가 끝나면 스스로 끝난다.
    return [TOOL, "-i", "-s", "-w", str(pid)]


@contextmanager
def keep_awake(
    enabled: bool = True,
    *,
    popen=subprocess.Popen,
    which=shutil.which,
    platform: str = sys.platform,
) -> Iterator[bool]:
    """블록 안에서 절전을 막는다. 막고 있으면 참을 넘겨 준다."""
    if not enabled or platform != "darwin" or which(TOOL) is None:
        yield False
        return
    process = popen(command(os.getpid()), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        yield True
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
