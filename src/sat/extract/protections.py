"""대상 바이너리의 보호 기법을 ELF에서 기계적으로 읽는다 (EXT-20).

항목마다 `켜짐`, `꺼짐`, `확인 못 함`, `해당 없음` 가운데 하나를 근거와 함께 적는다. 파일에
표시가 남지 않는 보호 기법은 `확인 못 함`이다. 표시가 없다는 것을 꺼졌다고 적지 않는다.
`해당 없음`은 그 형식이나 아키텍처에 그 보호 기법이 없다는 뜻이다.

여기서 읽는 것은 바이너리 전체에 걸친 표시이다. 함수마다의 적용 여부(스택 카나리, 포인터
인증의 명령)는 디컴파일러의 내보내기 기록에서 따로 읽는다.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import StrEnum

from sat.extract.elf import ElfInfo, ElfKind

_PT_LOAD, _PT_GNU_STACK, _PT_GNU_RELRO = 1, 0x6474E551, 0x6474E552
_PF_X, _PF_W = 1, 2
_SHF_WRITE, _SHF_EXECINSTR = 1, 4
_DT_NEEDED, _DT_TEXTREL, _DT_BIND_NOW, _DT_FLAGS, _DT_FLAGS_1 = 1, 22, 24, 30, 0x6FFFFFFB
_DF_TEXTREL, _DF_BIND_NOW, _DF_1_NOW = 4, 8, 1
_NT_GNU_PROPERTY_TYPE_0 = 5
_GNU_PROPERTY_AARCH64_FEATURE_1_AND = 0xC0000000  # 비트 0: BTI, 비트 1: PAC
_GNU_PROPERTY_X86_FEATURE_1_AND = 0xC0000002  # 비트 0: IBT, 비트 1: SHSTK

_OBJECTS = (ElfKind.RELOCATABLE, ElfKind.KERNEL_MODULE)
_CANARY_SYMBOLS = ("__stack_chk_fail", "__stack_chk_guard", "__stack_chk_fail_local")
_CFI_SYMBOLS = ("__cfi_slowpath", "__cfi_slowpath_diag", "__cfi_check", "__cfi_check_fail")
# FORTIFY가 꺼져 있을 때 그대로 가져오게 되는 함수들. 수를 세어 근거에 적는 데만 쓴다.
_FORTIFIABLE = frozenset(
    {
        "memcpy", "memmove", "memset", "strcpy", "strncpy", "strcat", "strncat", "stpcpy",
        "sprintf", "snprintf", "vsprintf", "vsnprintf", "read", "recv", "recvfrom", "fgets",
        "gets", "getcwd", "readlink", "pread", "fread", "strlen", "strlcpy", "strlcat",
    }
)  # fmt: skip


class State(StrEnum):
    ON = "켜짐"
    OFF = "꺼짐"
    UNKNOWN = "확인 못 함"
    NOT_APPLICABLE = "해당 없음"


@dataclass(frozen=True)
class Protection:
    key: str
    label: str
    state: State
    detail: str


def _gnu_properties(info: ElfInfo) -> dict[int, int] | None:
    """GNU 속성 노트의 (종류 → 비트 값). 노트가 없으면 None이다."""
    order = ">" if info.big_endian else "<"
    pad = 8 if info.is_64bit else 4
    found: dict[int, int] | None = None
    for note in info.notes:
        if note.owner != "GNU" or note.type != _NT_GNU_PROPERTY_TYPE_0:
            continue
        found = found or {}
        at = 0
        while at + 8 <= len(note.desc):
            pr_type, size = struct.unpack_from(order + "II", note.desc, at)
            if size >= 4 and at + 12 <= len(note.desc):
                found[pr_type] = struct.unpack_from(order + "I", note.desc, at + 8)[0]
            at += 8 + (size + pad - 1) // pad * pad
    return found


def _nx_stack(info: ElfInfo) -> tuple[State, str]:
    if info.kind is ElfKind.KERNEL_MODULE:
        return State.NOT_APPLICABLE, "커널 모듈의 스택은 커널이 정한다"
    if info.kind is ElfKind.RELOCATABLE:
        mark = next((s for s in info.sections if s.name == ".note.GNU-stack"), None)
        if mark is None:
            return State.UNKNOWN, "`.note.GNU-stack` 섹션이 없다. 링커의 기본값을 따른다"
        if mark.flags & _SHF_EXECINSTR:
            return State.OFF, "`.note.GNU-stack` 섹션이 실행 가능한 스택을 요구한다"
        return State.ON, "`.note.GNU-stack` 섹션이 실행 불가 스택을 요구한다"
    stack = next((s for s in info.segments if s.type == _PT_GNU_STACK), None)
    if stack is None:
        if not info.segments:
            return State.UNKNOWN, "세그먼트 표를 읽지 못했다"
        return (
            State.UNKNOWN,
            "`PT_GNU_STACK` 세그먼트가 없다. 운영 체제와 아키텍처의 기본값을 따른다",
        )
    if stack.flags & _PF_X:
        return State.OFF, "`PT_GNU_STACK` 세그먼트에 실행 권한이 있다"
    return State.ON, "`PT_GNU_STACK` 세그먼트에 실행 권한이 없다"


def _wx(info: ElfInfo) -> tuple[State, str]:
    if info.kind in _OBJECTS:
        if not info.sections:
            return State.UNKNOWN, "섹션 표를 읽지 못했다"
        both = [s.name for s in info.sections if s.flags & _SHF_WRITE and s.flags & _SHF_EXECINSTR]
        if both:
            return State.OFF, "쓰기와 실행이 함께 되는 섹션이 있다: " + ", ".join(both)
        return State.ON, "쓰기와 실행이 함께 되는 섹션이 없다"
    loads = [s for s in info.segments if s.type == _PT_LOAD]
    if not loads:
        return State.UNKNOWN, "올리는 세그먼트를 읽지 못했다"
    both = [s for s in loads if s.flags & _PF_W and s.flags & _PF_X]
    if both:
        where = ", ".join(f"{s.vaddr:#x} ~ {s.vaddr + s.memsz:#x}" for s in both)
        return State.OFF, "쓰기와 실행이 함께 되는 세그먼트가 있다: " + where
    return State.ON, "쓰기와 실행이 함께 되는 세그먼트가 없다"


def _pie(info: ElfInfo) -> tuple[State, str]:
    if info.kind in _OBJECTS:
        return (
            State.NOT_APPLICABLE,
            "링크 전의 오브젝트이다. 올라가는 주소는 링크하거나 올리는 쪽이 정한다",
        )
    dyn = dict(info.dynamic)
    textrel = _DT_TEXTREL in dyn or dyn.get(_DT_FLAGS, 0) & _DF_TEXTREL
    extra = ". 코드 영역을 고치는 재배치(TEXTREL)가 있다" if textrel else ""
    if info.kind is ElfKind.EXECUTABLE:
        return State.OFF, "고정 주소에 올라가는 실행 파일이다" + extra
    if info.kind in (ElfKind.SHARED, ElfKind.PIE):
        return State.ON, f"{info.kind.value}이다" + extra
    return State.UNKNOWN, "형식을 가리지 못했다"


def _relro(info: ElfInfo) -> tuple[State, str]:
    if info.kind in _OBJECTS:
        return State.NOT_APPLICABLE, "링크 전의 오브젝트이다"
    if not info.segments:
        return State.UNKNOWN, "세그먼트 표를 읽지 못했다"
    if not any(s.type == _PT_GNU_RELRO for s in info.segments):
        return State.OFF, "`PT_GNU_RELRO` 세그먼트가 없다"
    dyn = dict(info.dynamic)
    now = (
        _DT_BIND_NOW in dyn
        or dyn.get(_DT_FLAGS, 0) & _DF_BIND_NOW
        or dyn.get(_DT_FLAGS_1, 0) & _DF_1_NOW
    )
    if now:
        return State.ON, "전체. 올릴 때 모든 심볼을 풀고 GOT를 읽기 전용으로 바꾼다"
    if not info.dynamic:
        return State.ON, "전체. 동적 정보가 없어 올린 뒤에 풀 심볼이 없다"
    return State.ON, "부분. 함수 호출용 GOT 칸(`.got.plt`)은 쓸 수 있는 채로 남는다"


def _names(info: ElfInfo) -> set[str]:
    return {s.name for s in (*info.dynamic_symbols, *info.static_symbols) if s.name}


def _statically_linked(info: ElfInfo) -> bool:
    return info.kind not in _OBJECTS and not any(tag == _DT_NEEDED for tag, _ in info.dynamic)


def _canary(info: ElfInfo) -> tuple[State, str]:
    names = _names(info)
    found = [name for name in _CANARY_SYMBOLS if name in names]
    if found:
        return State.ON, f"`{found[0]}`을 쓴다. 어느 함수에 적용되었는지는 함수마다 따로 본다"
    if not info.dynamic_symbols and not info.static_symbols:
        return State.UNKNOWN, "심볼 표가 없어 가릴 수 없다"
    if _statically_linked(info) and info.stripped:
        return (
            State.UNKNOWN,
            "의존 라이브러리가 없고 심볼이 지워져 있다. 검사 함수가 안에 들어 있을 수 있다",
        )
    return State.OFF, "`__stack_chk_fail`을 가져오지도 정의하지도 않는다"


def _fortify(info: ElfInfo) -> tuple[State, str]:
    names = _names(info)
    checked = sorted(
        n for n in names if n.startswith("__") and n.endswith("_chk") and "stack_chk" not in n
    )
    if checked:
        shown = ", ".join(f"`{n}`" for n in checked[:5])
        more = f" 외 {len(checked) - 5}개" if len(checked) > 5 else ""
        return State.ON, f"검사 함수를 쓴다: {shown}{more}. 검사 없는 호출이 함께 있을 수 있다"
    if not names:
        return State.UNKNOWN, "심볼 표가 없어 가릴 수 없다"
    plain = sorted(names & _FORTIFIABLE)
    if plain:
        return State.UNKNOWN, (
            f"검사 함수(`__*_chk`)를 쓰지 않고, 강화할 수 있는 함수 {len(plain)}개를 그대로 "
            "가져온다. 꺼져 있거나, 켜져 있어도 컴파일러가 적용한 호출이 없는 것이다"
        )
    return State.UNKNOWN, "검사 함수도 강화할 수 있는 함수도 쓰지 않는다"


def _property_bit(info: ElfInfo, wanted: int, bit: int, name: str) -> tuple[State, str] | None:
    """GNU 속성의 비트 하나. 표시가 있으면 켜짐을 돌려주고, 없으면 None이다."""
    properties = _gnu_properties(info)
    if properties is not None and properties.get(wanted, 0) >> bit & 1:
        return State.ON, f"GNU 속성 노트에 {name} 표시가 있다"
    return None


def _branch_target(info: ElfInfo) -> tuple[State, str]:
    if info.machine == "arm64":
        feature, name = _GNU_PROPERTY_AARCH64_FEATURE_1_AND, "BTI"
    elif info.machine in ("x86", "x86_64"):
        feature, name = _GNU_PROPERTY_X86_FEATURE_1_AND, "IBT"
    else:
        return State.NOT_APPLICABLE, "이 아키텍처에는 분기 대상 식별이 없다"
    marked = _property_bit(info, feature, 0, name)
    if marked:
        return marked
    if info.kind is ElfKind.KERNEL_MODULE:
        return State.UNKNOWN, "커널 모듈은 표시 없이 커널의 설정을 따른다"
    if not info.notes and not info.has_section_table and not info.segments:
        return State.UNKNOWN, "노트를 읽지 못했다"
    return State.OFF, f"GNU 속성 노트에 {name} 표시가 없다. 표시가 없으면 올릴 때 켜지지 않는다"


def _pointer_auth(info: ElfInfo) -> tuple[State, str]:
    if info.machine != "arm64":
        return State.NOT_APPLICABLE, "ARM64의 보호 기법이다"
    marked = _property_bit(info, _GNU_PROPERTY_AARCH64_FEATURE_1_AND, 1, "PAC")
    if marked:
        return marked
    return State.UNKNOWN, "표시가 없다. 표시 없이도 쓰일 수 있어, 함수의 명령을 보아야 안다"


def _shadow_stack(info: ElfInfo) -> tuple[State, str]:
    if info.machine == "arm64":
        return (
            State.UNKNOWN,
            "그림자 호출 스택은 파일에 표시가 남지 않는다. 함수의 명령을 보아야 안다",
        )
    if info.machine in ("x86", "x86_64"):
        marked = _property_bit(info, _GNU_PROPERTY_X86_FEATURE_1_AND, 1, "SHSTK")
        if marked:
            return marked
        if info.kind is ElfKind.KERNEL_MODULE:
            return State.UNKNOWN, "커널 모듈은 표시 없이 커널의 설정을 따른다"
        return State.OFF, "GNU 속성 노트에 SHSTK 표시가 없다. 표시가 없으면 올릴 때 켜지지 않는다"
    return State.NOT_APPLICABLE, "이 아키텍처에는 그림자 스택이 없다"


def _cfi(info: ElfInfo) -> tuple[State, str]:
    names = _names(info)
    found = [name for name in _CFI_SYMBOLS if name in names]
    if found:
        return State.ON, f"`{found[0]}`을 쓴다 (모듈 사이의 CFI)"
    if any(name.startswith("__kcfi_typeid_") for name in names) or any(
        s.name == ".kcfi_traps" for s in info.sections
    ):
        return State.ON, "커널 CFI의 표시가 있다"
    return State.UNKNOWN, "표시가 없다. 한 모듈 안에서만 거는 CFI는 표시를 남기지 않는다"


def _search_path(info: ElfInfo) -> tuple[State, str]:
    if info.kind in _OBJECTS:
        return State.NOT_APPLICABLE, "링크 전의 오브젝트이다"
    entries = [entry for path in info.search_paths for entry in path.split(":")]
    if not entries:
        if not info.dynamic:
            return State.NOT_APPLICABLE, "동적 정보가 없다"
        return State.ON, "탐색 경로 설정(RPATH, RUNPATH)이 없다"
    shown = ", ".join(f"`{entry}`" for entry in entries)
    risky = [
        entry
        for entry in entries
        if not entry.startswith(("/", "$ORIGIN", "${ORIGIN}"))
        or entry.startswith(("/tmp", "/var/tmp", "/data/local/tmp"))
    ]
    if risky:
        return State.OFF, f"상대 경로나 누구나 쓸 수 있는 폴더가 탐색 경로에 있다: {shown}"
    return State.ON, f"탐색 경로가 절대 경로나 `$ORIGIN`뿐이다: {shown}"


def _stripped(info: ElfInfo) -> tuple[State, str]:
    debug = " 디버그 정보가 있다." if info.has_debug_info else ""
    if info.stripped:
        if not info.has_section_table:
            return State.ON, "섹션 표가 없어 정적 심볼을 읽을 수 없다"
        return State.ON, "정적 심볼 표가 없다." + debug
    return State.OFF, f"정적 심볼 {len(info.static_symbols):,}개가 남아 있다." + debug


# (키, 이름, 읽는 함수). 순서가 곧 기록과 화면의 순서이다.
_ITEMS = (
    ("nx_stack", "실행 불가 스택", _nx_stack),
    ("wx", "쓰기·실행 분리", _wx),
    ("pie", "위치 독립", _pie),
    ("relro", "RELRO", _relro),
    ("canary", "스택 카나리", _canary),
    ("fortify", "FORTIFY", _fortify),
    ("branch_target", "분기 대상 식별", _branch_target),
    ("pointer_auth", "포인터 인증", _pointer_auth),
    ("shadow_stack", "그림자 스택", _shadow_stack),
    ("cfi", "CFI", _cfi),
    ("search_path", "라이브러리 탐색 경로", _search_path),
    ("stripped", "심볼 제거", _stripped),
)


def read_protections(info: ElfInfo) -> tuple[Protection, ...]:
    """보호 기법의 목록. 항목과 순서는 언제나 같다."""
    result = []
    for key, label, read in _ITEMS:
        state, detail = read(info)
        result.append(Protection(key, label, state, detail))
    return tuple(result)
