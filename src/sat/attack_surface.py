"""공격 표면의 선택지와 워커용 설명 (SRF-10, SRF-11).

선택은 조사의 우선순위이며 검토 범위와 기록 기준을 바꾸지 않는다. 코드 검토는 선택과
관계없이 검토 대상 전체를 읽는다. 경로의 이름은 진입점 후보의 경로(SRF-01)와 같다.
"""

from __future__ import annotations

from enum import StrEnum


class EntrySurface(StrEnum):
    """체인의 출발 값이 대상 바이너리로 들어오는 경로."""

    EXPORTED_API = "exported-api"
    JNI = "jni"
    FILE_PARSE = "file-parse"
    NETWORK = "network"
    IPC = "ipc"
    DEVICE = "device"
    CLI_ENV = "cli-env"


ALL = "all"
ATTACK_SURFACES = {
    ALL: "모든 공격 표면",
    EntrySurface.EXPORTED_API: "대상 바이너리가 내보낸 함수의 인자 (호출자가 정한다)",
    EntrySurface.JNI: "JNI 함수의 인자 (앱 계층이 넘긴다)",
    EntrySurface.FILE_PARSE: "대상이 읽어 해석하는 파일과 스트림의 내용",
    EntrySurface.NETWORK: "네트워크로 받는 데이터",
    EntrySurface.IPC: (
        "프로세스 간 통신으로 받는 데이터 (바인더, 유닉스 소켓, 파이프, 공유 메모리, 넷링크)"
    ),
    EntrySurface.DEVICE: "장치 제어 호출과 커널 모듈이 사용자 공간에 여는 연산 표로 받는 값",
    EntrySurface.CLI_ENV: "명령줄 인자, 환경 변수, 표준 입력",
}

# 값을 정하는 쪽이 누구인지에 대한 규칙 (SRF-06). 워커용 지침 여러 곳에 같은 말로 넣는다.
VENDOR_RULE = (
    "값을 정하는 쪽이 신뢰 주체(제작사의 서버, 서명이 검증된 구성요소, 관리자 권한의 프로세스, "
    "계약대로 부르는 호출자)뿐이면 외부 입력으로 보지 않는다. 외부인이 그 값을 정할 수 있다는 "
    "근거가 원문에 있을 때만 외부 입력으로 다룬다. 같은 제품의 다른 데몬과 낮은 권한의 "
    "프로세스가 넘기는 값은 신뢰 주체의 값이 아니다."
)
STATIC_RULE = (
    "대상을 실행하지 않았다. 호출자가 실제로 무엇을 넘기는지, 서버가 무엇을 보내는지는 대상 "
    "바이너리만으로 확정하지 않는다. 확인하지 못한 것으로 적는다."
)


def expand(selected: tuple[str, ...]) -> frozenset[EntrySurface]:
    """선택값이 가리키는 경로들. `all`은 모든 경로이다."""
    if ALL in selected:
        return frozenset(EntrySurface)
    return frozenset(EntrySurface(key) for key in selected)


def labels(selected: tuple[str, ...]) -> str:
    return ", ".join(ATTACK_SURFACES[key] for key in selected)


def focus_text(selected: tuple[str, ...]) -> str:
    """선택값을 워커용 지침으로 바꾼다. 검토 범위를 축소하지 않는다."""
    if selected == (ALL,):
        return (
            "## 선택한 공격 표면\n\n모든 공격 표면. 값이 대상 바이너리로 들어오는 경로를 "
            "각각 실제 진입 경로와 함께 살핀다. 특정 경로를 우선하지 않는다. " + STATIC_RULE
        )
    chosen = ", ".join(f"`{key}`: {ATTACK_SURFACES[key]}" for key in selected)
    return (
        "## 선택한 공격 표면\n\n"
        f"{chosen}\n\n"
        "선택한 경로로 실제 들어오는 값을 출발점으로 한 체인에 조사 시간을 먼저 쓴다. "
        f"{VENDOR_RULE} "
        "진입점, 값 전달, 검증, 영향 지점을 구분해 추적하고, 원문 열람이 허용된 작업에서는 "
        "각 고리를 원문으로 확인한다. "
        "외부인이 해당 값을 정할 수 있다는 증거가 없으면 가능성으로만 적는다. "
        "선택은 조사 우선순위이며 범위 제외 규칙이 아니다. 할당된 코드와 발견은 "
        "모두 처리하고, 다른 공격 표면의 성립 가능한 체인도 버리지 않는다. "
        "선택한 경로와 무관한 부실 코드도 평소와 같은 기준으로 기록한다. "
        f"{STATIC_RULE}"
    )


def triage_focus_text(selected: tuple[str, ...]) -> str:
    """선별 평가용 지침. 선별은 발견을 걸러내므로, 선택이 등급을 낮추는 근거가 되면 안 된다.

    선택한 경로에 닿는 발견을 더 남기게만 한다. `all`이면 더할 말이 없다.
    """
    if selected == (ALL,):
        return ""
    chosen = ", ".join(f"`{key}`: {ATTACK_SURFACES[key]}" for key in selected)
    return (
        "## 선택한 공격 표면\n\n"
        f"{chosen}\n\n"
        "발생 가능성과 영향의 등급은 이 선택과 무관하게 위의 기준대로 매긴다. 선택한 경로가 "
        "아니라는 이유로 등급을 낮추거나 `chainable`을 false로 적지 않는다. 기록만으로 선택한 "
        "경로의 값이 이 코드에 닿는 것이 드러나면, 영향이 낮더라도 `chainable`을 true로 적는다. "
        f"{VENDOR_RULE}"
    )


def entry_guide() -> str:
    """체인마다 적는 `entry_surfaces`의 설명. 취약점 키우기의 판정 기준에 붙인다."""
    rows = "\n".join(
        f"| `{surface.value}` | {ATTACK_SURFACES[surface]} |" for surface in EntrySurface
    )
    return (
        "### 출발 값이 들어오는 경로 (`entry_surfaces`)\n\n"
        "체인마다, 출발점이 되는 값이 대상 바이너리로 들어오는 경로를 아래에서 골라 적는다. "
        "여럿이면 모두 적는다.\n\n"
        "| 값 | 뜻 |\n|---|---|\n"
        f"{rows}\n\n"
        f"{VENDOR_RULE} 신뢰 주체만이 값을 정하는 체인은 이 칸을 빈 목록으로 둔다."
    )
