"""보호 기법 읽기 (T1-02: EXT-20).

항목마다 켜짐, 꺼짐, 확인 못 함(또는 해당 없음)의 경우를 조립한 ELF로 본다. 읽지 못한 것이
꺼짐으로 적히지 않는지가 요점이다.
"""

from __future__ import annotations

import pytest

import elfbuild as eb
from elfbuild import ElfBuilder, shared_object
from sat.extract.elf import parse_elf
from sat.extract.protections import State, read_protections

PT_GNU_STACK, PT_GNU_RELRO = 0x6474E551, 0x6474E552
DT_BIND_NOW, DT_FLAGS, DT_TEXTREL = 24, 30, 22
KEYS = [
    "nx_stack", "wx", "pie", "relro", "canary", "fortify", "branch_target", "pointer_auth",
    "shadow_stack", "cfi", "search_path", "stripped",
]  # fmt: skip


def read(data: bytes) -> dict:
    return {p.key: p for p in read_protections(parse_elf(data))}


def so(**options) -> ElfBuilder:
    return shared_object(static_symbols=False, **options)


def built(b: ElfBuilder, **options) -> dict:
    b.dynamic(b.dyn)
    return read(b.build(**options))


def property_note(b: ElfBuilder, pr_type: int, bits: int) -> None:
    pad = b"\x00" * 4 if b.bits == 64 else b""
    b.note(".note.gnu.property", 5, b.pack("III", pr_type, 4, bits) + pad)


def test_items_and_their_order_are_always_the_same():
    for data in (built_bytes(so()), ElfBuilder(e_type=eb.ET_REL).build(), ElfBuilder().build()):
        protections = read_protections(parse_elf(data))
        assert [p.key for p in protections] == KEYS
        assert all(p.detail for p in protections)


def built_bytes(b: ElfBuilder) -> bytes:
    b.dynamic(b.dyn)
    return b.build()


# ------------------------------------------------------------ 스택과 세그먼트


@pytest.mark.parametrize(("flags", "state"), [(6, State.ON), (7, State.OFF), (None, State.UNKNOWN)])
def test_stack_execution_is_read_from_the_stack_segment(flags, state):
    b = so()
    if flags is not None:
        b.segment(PT_GNU_STACK, 0, 0, flags=flags)
    assert built(b)["nx_stack"].state is state


@pytest.mark.parametrize(
    ("flags", "state"), [(0, State.ON), (eb.SHF_EXEC, State.OFF), (None, State.UNKNOWN)]
)
def test_object_file_asks_for_its_stack_with_a_marker_section(flags, state):
    b = ElfBuilder(e_type=eb.ET_REL)
    b.add(".text", eb.SHT_PROGBITS, b"\x00" * 8, flags=eb.SHF_ALLOC | eb.SHF_EXEC)
    if flags is not None:
        b.add(".note.GNU-stack", eb.SHT_PROGBITS, b"", flags=flags)
    assert read(b.build())["nx_stack"].state is state


def test_writable_and_executable_segment_is_reported():
    assert built(so())["wx"].state is State.ON
    b = so()
    data = b.get(".data")
    b.segment(eb.PT_LOAD, data.offset, data.size, flags=7)
    result = built(b)["wx"]
    assert result.state is State.OFF
    assert f"{data.addr:#x}" in result.detail


def test_segments_that_could_not_be_read_are_not_called_safe():
    result = read(ElfBuilder(e_type=eb.ET_EXEC).build(load=False))
    assert result["wx"].state is State.UNKNOWN
    assert result["nx_stack"].state is State.UNKNOWN
    assert result["relro"].state is State.UNKNOWN


def test_object_file_with_a_writable_code_section():
    b = ElfBuilder(e_type=eb.ET_REL)
    b.add(".text", eb.SHT_PROGBITS, b"\x00" * 8, flags=eb.SHF_ALLOC | eb.SHF_EXEC)
    assert read(b.build())["wx"].state is State.ON
    b.add(".jit", eb.SHT_PROGBITS, b"\x00" * 8, flags=eb.SHF_ALLOC | eb.SHF_EXEC | eb.SHF_WRITE)
    result = read(b.build())["wx"]
    assert (result.state, ".jit" in result.detail) == (State.OFF, True)


# ------------------------------------------------------------ 위치 독립과 RELRO


def test_position_independence_follows_the_kind():
    assert built(so())["pie"].state is State.ON
    assert (
        built(so(soname=None, extra_dynamic=((eb.DT_FLAGS_1, eb.DF_1_PIE),)))["pie"].state
        is State.ON
    )
    b = ElfBuilder(e_type=eb.ET_EXEC)
    b.add(".text", eb.SHT_PROGBITS, b"\x00" * 8, flags=eb.SHF_ALLOC | eb.SHF_EXEC)
    assert read(b.build())["pie"].state is State.OFF
    assert read(ElfBuilder(e_type=eb.ET_REL).build())["pie"].state is State.NOT_APPLICABLE
    assert read(ElfBuilder(e_type=eb.ET_CORE).build())["pie"].state is State.UNKNOWN


def test_text_relocations_are_mentioned():
    assert "TEXTREL" in built(so(extra_dynamic=((DT_TEXTREL, 0),)))["pie"].detail
    assert "TEXTREL" in built(so(extra_dynamic=((DT_FLAGS, 4),)))["pie"].detail
    assert "TEXTREL" not in built(so())["pie"].detail


@pytest.mark.parametrize(
    ("relro", "dynamic", "state", "level"),
    [
        (False, (), State.OFF, ""),
        (True, (), State.ON, "부분"),
        (True, ((DT_BIND_NOW, 0),), State.ON, "전체"),
        (True, ((DT_FLAGS, 8),), State.ON, "전체"),
        (True, ((eb.DT_FLAGS_1, 1),), State.ON, "전체"),
    ],
)
def test_relro_level(relro, dynamic, state, level):
    b = so(extra_dynamic=dynamic)
    if relro:
        b.segment(PT_GNU_RELRO, b.get(".data").offset, 16)
    result = built(b)["relro"]
    assert result.state is state
    assert result.detail.startswith(level)


# ------------------------------------------------------------ 카나리와 FORTIFY


def test_canary_is_told_by_the_check_function():
    result = built(so(imports=("read", "__stack_chk_fail")))["canary"]
    assert result.state is State.ON
    assert "함수마다" in result.detail
    assert built(so(imports=("read",)))["canary"].state is State.OFF


def test_canary_of_a_stripped_static_executable_is_not_called_off():
    b = ElfBuilder(e_type=eb.ET_EXEC)
    b.add(".text", eb.SHT_PROGBITS, b"\x00" * 8, flags=eb.SHF_ALLOC | eb.SHF_EXEC)
    assert read(b.build())["canary"].state is State.UNKNOWN  # 심볼 표가 없다
    # 의존 라이브러리 없이 동적 심볼만 있는 것(정적 PIE): 검사 함수가 안에 들어 있을 수 있다.
    assert built(so(needed=(), imports=()))["canary"].state is State.UNKNOWN


def test_canary_defined_inside_a_static_executable_is_seen_in_its_symbols():
    b = ElfBuilder(e_type=eb.ET_EXEC)
    b.add(".text", eb.SHT_PROGBITS, b"\x00" * 8, flags=eb.SHF_ALLOC | eb.SHF_EXEC)
    at = b.strtab(".strtab", ["__stack_chk_fail"])
    syms = b.symbol(0, type=eb.STT_NOTYPE, bind=eb.STB_LOCAL, shndx=0) + b.symbol(
        at["__stack_chk_fail"]
    )
    b.add(".symtab", eb.SHT_SYMTAB, syms, link=".strtab", info=1, entsize=24)
    assert read(b.build())["canary"].state is State.ON


def test_fortify_is_on_only_with_evidence_and_never_off():
    result = built(so(imports=("__memcpy_chk", "__strcpy_chk", "__stack_chk_fail")))["fortify"]
    assert result.state is State.ON
    assert "`__memcpy_chk`" in result.detail
    assert "stack_chk" not in result.detail
    plain = built(so(imports=("memcpy", "strcpy", "open")))["fortify"]
    assert plain.state is State.UNKNOWN
    assert "2개" in plain.detail
    assert built(so(imports=("open",)))["fortify"].state is State.UNKNOWN
    assert built(so(imports=("__stack_chk_fail",)))["fortify"].state is State.UNKNOWN


# ------------------------------------------------------------ 제어 흐름 무결성


@pytest.mark.parametrize(
    ("bits", "branch", "auth"),
    [
        (0, State.OFF, State.UNKNOWN),
        (1, State.ON, State.UNKNOWN),
        (2, State.OFF, State.ON),
        (3, State.ON, State.ON),
        (None, State.OFF, State.UNKNOWN),
    ],
)
def test_arm64_branch_protection_is_read_from_the_property_note(bits, branch, auth):
    b = so()
    if bits is not None:
        property_note(b, 0xC0000000, bits)
    result = built(b)
    assert result["branch_target"].state is branch
    assert result["pointer_auth"].state is auth
    assert result["shadow_stack"].state is State.UNKNOWN  # 파일에 표시가 남지 않는다


@pytest.mark.parametrize(("machine", "word"), [(eb.EM_X86_64, 64), (eb.EM_386, 32)])
@pytest.mark.parametrize(
    ("bits", "branch", "shadow"),
    [(None, State.OFF, State.OFF), (1, State.ON, State.OFF), (3, State.ON, State.ON)],
)
def test_x86_cet_is_read_from_the_property_note(machine, word, bits, branch, shadow):
    b = so(machine=machine, bits=word)
    if bits is not None:
        property_note(b, 0xC0000002, bits)
    result = built(b)
    assert result["branch_target"].state is branch
    assert result["shadow_stack"].state is shadow
    assert result["pointer_auth"].state is State.NOT_APPLICABLE


def test_property_of_another_architecture_is_not_taken():
    b = so()  # ARM64 파일에 x86의 속성이 들어 있다
    property_note(b, 0xC0000002, 3)
    assert built(b)["branch_target"].state is State.OFF


@pytest.mark.parametrize(("machine", "word"), [(eb.EM_ARM, 32), (eb.EM_MIPS, 32), (eb.EM_MIPS, 64)])
def test_architectures_without_these_protections(machine, word):
    result = built(
        so(machine=machine, bits=word, hash_style="mips" if machine == eb.EM_MIPS else "sysv")
    )
    for key in ("branch_target", "pointer_auth", "shadow_stack"):
        assert result[key].state is State.NOT_APPLICABLE


def test_property_note_is_read_without_a_section_table():
    b = so()
    property_note(b, 0xC0000000, 3)
    note = b.get(".note.gnu.property")
    b.segment(eb.PT_NOTE, note.offset, note.size, align=8)
    assert built(b, section_table=False)["branch_target"].state is State.ON


def test_cfi_is_on_only_with_evidence_and_never_off():
    assert built(so(imports=("__cfi_slowpath",)))["cfi"].state is State.ON
    assert built(so(exports=("__cfi_check",)))["cfi"].state is State.ON
    assert built(so())["cfi"].state is State.UNKNOWN
    b = ElfBuilder(e_type=eb.ET_REL)
    b.add(".kcfi_traps", eb.SHT_PROGBITS, b"\x00" * 4, flags=eb.SHF_ALLOC)
    b.add(".modinfo", eb.SHT_PROGBITS, b"license=GPL\x00", flags=eb.SHF_ALLOC)
    result = read(b.build())
    assert result["cfi"].state is State.ON
    assert result["branch_target"].state is State.UNKNOWN  # 커널 모듈은 커널의 설정을 따른다


# ------------------------------------------------------------ 탐색 경로와 심볼


def with_runpath(path: str) -> dict:
    b = shared_object(static_symbols=False, needed=("libc.so", path))
    b.dyn = [entry for entry in b.dyn if entry != (eb.DT_NEEDED, b.strings[path])]
    b.dyn.append((eb.DT_RUNPATH, b.strings[path]))
    return built(b)


@pytest.mark.parametrize(
    ("path", "state"),
    [
        ("/system/lib64:/vendor/lib64", State.ON),
        ("$ORIGIN/../lib", State.ON),
        ("lib", State.OFF),
        ("/opt/app/lib:.", State.OFF),
        ("/opt/app/lib::/usr/lib", State.OFF),  # 빈 항목은 현재 폴더이다
        ("/data/local/tmp/lib", State.OFF),
    ],
)
def test_library_search_path(path, state):
    result = with_runpath(path)["search_path"]
    assert result.state is state
    assert path.split(":")[0] in result.detail


def test_no_search_path_and_no_dynamic_information():
    assert built(so())["search_path"].state is State.ON
    b = ElfBuilder(e_type=eb.ET_EXEC)
    b.add(".text", eb.SHT_PROGBITS, b"\x00" * 8, flags=eb.SHF_ALLOC | eb.SHF_EXEC)
    assert read(b.build())["search_path"].state is State.NOT_APPLICABLE


def test_symbol_removal():
    assert built(so())["stripped"].state is State.ON
    kept = built(shared_object(static_symbols=True))["stripped"]
    assert kept.state is State.OFF
    assert "2개" in kept.detail
    b = so()
    b.add(".debug_info", eb.SHT_PROGBITS, b"\x00" * 4)
    assert "디버그 정보" in built(b)["stripped"].detail
    assert "섹션 표가 없어" in built(so(), section_table=False)["stripped"].detail
