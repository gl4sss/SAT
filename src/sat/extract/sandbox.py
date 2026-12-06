"""외부 도구를 네트워크가 차단된 상태로 실행한다 (EXT-11, NFR-07).

디컴파일 도구에는 서버와 정보를 주고받는 기능이 있을 수 있다(IDA의 Lumina 등).
도구의 설정을 믿는 대신, 운영체제 수준에서 네트워크를 막고 실행한다.
"""

from __future__ import annotations

import platform
from pathlib import Path

SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")
NO_NETWORK_PROFILE = "(version 1)(allow default)(deny network*)"


def network_block_available() -> bool:
    return platform.system() == "Darwin" and SANDBOX_EXEC.is_file()


def no_network(command: list[str]) -> list[str]:
    """명령을 네트워크 차단 샌드박스로 감싼다. 감쌀 수 없는 환경이면 예외를 낸다."""
    if not network_block_available():
        raise RuntimeError(
            "이 환경에서는 외부 도구의 네트워크를 막을 방법이 없다 (macOS의 sandbox-exec 필요)"
        )
    return [str(SANDBOX_EXEC), "-p", NO_NETWORK_PROFILE, *command]
