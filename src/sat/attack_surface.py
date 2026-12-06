"""코드 검토와 체인 조사에 공통으로 쓰는 공격 표면 선택지.

선택은 조사의 우선순위이다. 검토 범위를 줄이지 않는다. 체인에는 값이 들어오는 외부 경로를 따로
적게 하고(`entry_surfaces`), 라운드의 상한 안에서 선택한 경로의 체인을 먼저 다시 추적한다.
"""

from __future__ import annotations

from enum import StrEnum


class EntrySurface(StrEnum):
    """체인의 출발점이 되는 값이 앱에 들어오는 외부 경로."""

    DEEP_LINK = "deep-link"
    WEB_CONTENT = "web-content"
    FILE_IMPORT = "file-import"
    PUSH = "push"
    SERVER_RESPONSE = "server-response"
    NETWORK = "network"


ALL = "all"
EXTERNAL = "external"
ATTACK_SURFACES = {
    ALL: "모든 공격 표면",
    EXTERNAL: (
        "외부에서 전달되는 입력 전반(링크, 웹 콘텐츠, 파일, 푸시, 제작사가 아닌 쪽이 정하는 "
        "서버 응답, 네트워크)"
    ),
    EntrySurface.DEEP_LINK: "외부 링크와 브라우저에서 앱으로 전달되는 URI",
    EntrySurface.WEB_CONTENT: "제작사가 아닌 쪽이 내용을 정할 수 있는 웹 페이지와 WebView 콘텐츠",
    EntrySurface.FILE_IMPORT: "공유·열기 등으로 앱에 전달되는 외부 파일",
    EntrySurface.PUSH: "외부에서 전달되는 푸시 메시지와 알림 데이터",
    EntrySurface.SERVER_RESPONSE: (
        "제작사가 아닌 쪽(다른 이용자, 제3자 서버)이 내용을 정하는 서버 응답과 내려받은 콘텐츠"
    ),
    EntrySurface.NETWORK: "네트워크 중간자가 바꿀 수 있는 통신 내용",
}

# 값을 정하는 쪽이 누구인지에 대한 규칙. 워커용 지침 여러 곳에 같은 말로 넣는다.
VENDOR_RULE = (
    "값을 정하는 쪽이 앱 제작사 자신뿐인 서버 응답이나 웹 페이지는 외부 입력으로 보지 않는다. "
    "제작사가 아닌 쪽(다른 이용자, 제3자 서버, 이동해 간 외부 페이지)이 그 값을 정할 수 있다는 "
    "근거가 원문에 있을 때만 외부 입력으로 다룬다."
)
SERVER_RULE = "서버 측 동작은 APK만으로 확정하지 않는다. 확인하지 못한 것으로 적는다."


def expand(selected: tuple[str, ...]) -> frozenset[EntrySurface]:
    """선택값이 가리키는 외부 경로들. `all`과 `external`은 모든 외부 경로이다."""
    if ALL in selected or EXTERNAL in selected:
        return frozenset(EntrySurface)
    return frozenset(EntrySurface(key) for key in selected)


def labels(selected: tuple[str, ...]) -> str:
    return ", ".join(ATTACK_SURFACES[key] for key in selected)


def focus_text(selected: tuple[str, ...]) -> str:
    """선택값을 워커용 지침으로 바꾼다. 검토 범위를 축소하지 않는다."""
    if selected == (ALL,):
        return (
            "## 선택한 공격 표면\n\n모든 공격 표면. 외부 입력과 같은 기기의 앱이 제공하는 입력을 "
            "각각 실제 진입 경로와 함께 살핀다. 특정 경로를 우선하지 않는다. " + SERVER_RULE
        )
    chosen = ", ".join(f"`{key}`: {ATTACK_SURFACES[key]}" for key in selected)
    return (
        "## 선택한 공격 표면\n\n"
        f"{chosen}\n\n"
        "공격자가 외부에서 통제할 수 있는 값이 앱에 들어오는 경로를 우선 추적한다. "
        "선택한 경로로 실제 전달되는 입력을 출발점으로 한 체인에 조사 시간을 먼저 쓴다. "
        "같은 기기에 악성 앱을 설치해야만 성립하는 경로는 그다음에 본다. "
        f"{VENDOR_RULE} "
        "진입점, 값 전달, 검증, 영향 지점을 구분해 추적하고, 원문 열람이 허용된 작업에서는 "
        "각 고리를 코드 원문으로 확인한다. "
        "외부에서 해당 값을 통제할 수 있다는 증거가 없으면 가능성으로만 적는다. "
        "선택은 조사 우선순위이며 범위 제외 규칙이 아니다. 할당된 코드와 발견은 "
        "모두 처리하고, 다른 공격 표면의 성립 가능한 체인도 버리지 않는다. "
        "앱에 고정된 비밀값이나 인증 요청의 결함처럼 선택한 경로와 무관한 부실 코드도 평소와 "
        f"같은 기준으로 기록한다. {SERVER_RULE}"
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
        "### 체인이 들어오는 외부 경로 (`entry_surfaces`)\n\n"
        "체인마다, 출발점이 되는 값이 앱에 들어오는 외부 경로를 아래에서 골라 적는다. 여럿이면 "
        "모두 적는다.\n\n"
        "| 값 | 뜻 |\n|---|---|\n"
        f"{rows}\n\n"
        "외부 경로가 아니면 빈 목록으로 둔다. 같은 기기의 앱이 보낸 인텐트로만 시작하는 체인, "
        f"기기를 직접 다뤄야 하는 체인이 그렇다. {VENDOR_RULE} 제작사의 서버만이 값을 정하는 "
        "체인도 빈 목록으로 둔다."
    )
