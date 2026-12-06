"""ELF 읽기 (T1-01: TGT-05, TGT-06, TGT-10, TGT-11, EXT-02).

시험 자료는 `elfbuild`가 바이트로 조립한다. 실제 툴체인이 만든 파일과의 대조는 저장소 밖의
확인 스크립트로 따로 했다(구현 계획 8장).
"""

from __future__ import annotations

import random

import pytest

import elfbuild as eb
from elfbuild import ElfBuilder, shared_object
from helpers import make_elf
from sat.extract.elf import ElfKind, parse_elf, read_elf

# (기계 종류, 워드 크기, 빅 엔디언, 기대하는 이름, 상대 재배치, 가져온 함수의 칸을 채우는 재배치)
VARIANTS = [
    pytest.param(eb.EM_AARCH64, 64, False, "arm64", 0x403, 0x402, id="arm64"),
    pytest.param(eb.EM_AARCH64, 64, True, "arm64", 0x403, 0x402, id="arm64-be"),
    pytest.param(eb.EM_ARM, 32, False, "arm32", 0x17, 0x16, id="arm32"),
    pytest.param(eb.EM_ARM, 32, True, "arm32", 0x17, 0x16, id="arm32-be"),
    pytest.param(eb.EM_386, 32, False, "x86", 8, 7, id="x86"),
    pytest.param(eb.EM_X86_64, 64, False, "x86_64", 8, 7, id="x86_64"),
    pytest.param(eb.EM_MIPS, 32, True, "mips", 3, 127, id="mips-be"),
    pytest.param(eb.EM_MIPS, 32, False, "mips", 3, 127, id="mips-le"),
    pytest.param(eb.EM_MIPS, 64, True, "mips", 3, 127, id="mips64-be"),
    pytest.param(eb.EM_MIPS, 64, False, "mips", 3, 127, id="mips64-le"),
]


def finish(b: ElfBuilder, **options) -> bytes:
    b.dynamic(b.dyn)
    return b.build(**options)


def test_non_elf_and_unknown_class_are_not_read(tmp_path):
    assert parse_elf(b"not an elf" * 10) is None
    assert parse_elf(b"\x7fELF") is None
    assert parse_elf(b"\x7fELF" + bytes([9, 1, 1, 0]) + b"\x00" * 60) is None
    path = tmp_path / "x.so"
    path.write_bytes(b"\x00" * 100)
    assert read_elf(path) is None


@pytest.mark.parametrize(("machine", "bits", "big", "name", "relative", "jump_slot"), VARIANTS)
def test_machine_word_size_and_byte_order_are_read(machine, bits, big, name, relative, jump_slot):
    info = parse_elf(finish(shared_object(machine=machine, bits=bits, big=big)))
    assert (info.machine, info.bits, info.big_endian, info.supported) == (name, bits, big, True)
    assert info.kind is ElfKind.SHARED
    assert info.exported_functions == ("run",)
    assert info.exported_symbols == ("run",)
    assert info.imported_symbols == ("read",)
    assert info.needed == ("libc.so",)
    assert info.soname == "libdemo.so"
    assert info.has_section_table
    assert not info.stripped
    assert info.problems == ()


def test_unsupported_machine_is_reported_not_guessed():
    info = parse_elf(finish(shared_object(machine=eb.EM_RISCV)))
    assert info.supported is False
    assert info.machine == "machine-243"
    assert info.exported_functions == ("run",)  # 머리와 심볼은 기계 종류와 무관하게 읽는다


def test_the_old_minimal_fixture_is_still_read():
    info = parse_elf(make_elf(["JNI_OnLoad", "Java_com_example_Native_run"]))
    assert info.machine == "arm64"
    assert info.jni_classes == ("com.example.Native",)
    assert info.registers_natives_dynamically


# ------------------------------------------------------------ 형식 (TGT-05)


def test_shared_object_with_no_executable_marks():
    info = parse_elf(finish(shared_object()))
    assert info.kind is ElfKind.SHARED


def test_position_independent_executable_is_told_by_the_pie_flag():
    b = shared_object(soname=None, extra_dynamic=((eb.DT_FLAGS_1, eb.DF_1_PIE),))
    info = parse_elf(finish(b))
    assert info.kind is ElfKind.PIE
    assert "DF_1_PIE" in info.kind_basis


def test_position_independent_executable_without_the_flag_is_told_by_the_interpreter():
    b = shared_object(soname=None)
    interp = b.add(".interp", eb.SHT_PROGBITS, b"/system/bin/linker64\x00", flags=eb.SHF_ALLOC)
    b.segment(eb.PT_INTERP, interp.offset, interp.size)
    info = parse_elf(finish(b))
    assert info.kind is ElfKind.PIE
    assert info.interpreter == "/system/bin/linker64"


def test_shared_object_with_an_interpreter_and_a_name_stays_a_shared_object():
    b = shared_object(soname="libc.so.6")
    interp = b.add(".interp", eb.SHT_PROGBITS, b"/lib/ld.so\x00", flags=eb.SHF_ALLOC)
    b.segment(eb.PT_INTERP, interp.offset, interp.size)
    assert parse_elf(finish(b)).kind is ElfKind.SHARED


@pytest.mark.parametrize(
    ("e_type", "kind"),
    [
        (eb.ET_EXEC, ElfKind.EXECUTABLE),
        (eb.ET_REL, ElfKind.RELOCATABLE),
        (eb.ET_CORE, ElfKind.OTHER),
    ],
)
def test_kind_follows_the_elf_type(e_type, kind):
    b = ElfBuilder(e_type=e_type)
    b.add(".text", eb.SHT_PROGBITS, b"\x00" * 16, flags=eb.SHF_ALLOC | eb.SHF_EXEC)
    assert parse_elf(b.build()).kind is kind


def test_kernel_module_is_a_relocatable_object_with_module_info():
    b = ElfBuilder(e_type=eb.ET_REL)
    b.add(".text", eb.SHT_PROGBITS, b"\x00" * 16, flags=eb.SHF_ALLOC | eb.SHF_EXEC)
    modinfo = (
        b"license=GPL\x00depends=usbcore,cfg80211\x00vermagic=5.10.0 SMP preempt mod_unload "
        b"aarch64\x00parm=debug:Debug level\x00parmtype=debug:int\x00name=demo\x00"
    )
    b.add(".modinfo", eb.SHT_PROGBITS, modinfo, flags=eb.SHF_ALLOC)
    info = parse_elf(b.build())
    assert info.kind is ElfKind.KERNEL_MODULE
    assert info.modinfo_values("vermagic") == ("5.10.0 SMP preempt mod_unload aarch64",)
    assert info.module_depends == ("usbcore", "cfg80211")
    assert info.modinfo_values("parm") == ("debug:Debug level",)
    assert info.modinfo_values("parmtype") == ("debug:int",)


def test_object_without_module_info_has_none():
    assert parse_elf(finish(shared_object())).modinfo is None


# ------------------------------------------------------------ 식별자, 의존, 심볼


def test_build_id_dependencies_and_search_paths():
    b = shared_object(needed=("libc.so", "libm.so"))
    b.note(".note.gnu.build-id", 3, bytes(range(20)))
    b.dyn.append((eb.DT_RUNPATH, b.strings["/opt/lib"]))
    info = parse_elf(finish(b))
    assert info.build_id == bytes(range(20)).hex()
    assert info.needed == ("libc.so", "libm.so")
    assert info.search_paths == ("/opt/lib",)


def test_other_notes_are_not_taken_for_the_build_id():
    b = shared_object()
    b.note(".note.android.ident", 1, b"\x1d\x00\x00\x00", owner=b"Android\x00")
    assert parse_elf(finish(b)).build_id is None


def test_build_id_is_found_without_a_section_table():
    b = shared_object()
    note = b.note(".note.gnu.build-id", 3, b"\xab" * 16)
    b.segment(eb.PT_NOTE, note.offset, note.size)
    info = parse_elf(finish(b, section_table=False))
    assert not info.has_section_table
    assert info.build_id == "ab" * 16


def test_hidden_and_local_symbols_are_not_exports():
    b = ElfBuilder(e_type=eb.ET_REL)
    b.add(".text", eb.SHT_PROGBITS, b"\x00" * 32, flags=eb.SHF_ALLOC | eb.SHF_EXEC)
    text = b.index(".text")
    at = b.strtab(".strtab", ["pub", "hid", "loc", "weak", "ext", "var"])
    syms = b.symbol(0, type=eb.STT_NOTYPE, bind=eb.STB_LOCAL, shndx=0)
    syms += b.symbol(at["loc"], 0, 4, bind=eb.STB_LOCAL, shndx=text)
    syms += b.symbol(at["pub"], 4, 4, shndx=text)
    syms += b.symbol(at["hid"], 8, 4, shndx=text, other=2)
    syms += b.symbol(at["weak"], 12, 4, bind=eb.STB_WEAK, shndx=text)
    syms += b.symbol(at["var"], 16, 4, type=eb.STT_OBJECT, shndx=text)
    syms += b.symbol(at["ext"], shndx=0, type=eb.STT_NOTYPE)
    b.add(".symtab", eb.SHT_SYMTAB, syms, link=".strtab", info=2, entsize=24)
    info = parse_elf(b.build())
    assert info.exported_symbols == ("pub", "var", "weak")
    assert info.imported_symbols == ("ext",)
    assert "var" not in info.exported_functions
    assert not info.stripped
    assert [s.visibility for s in info.static_symbols if s.name == "hid"] == ["hidden"]


def test_stripped_file_is_reported_as_stripped():
    info = parse_elf(finish(shared_object(static_symbols=False)))
    assert info.stripped
    assert info.static_symbols == ()
    assert info.exported_functions == ("run",)  # 동적 심볼은 지워지지 않는다


# ------------------------------------------------------------ 섹션 표가 지워진 파일


@pytest.mark.parametrize("style", ["sysv", "gnu", "mips"])
def test_dynamic_symbols_are_read_without_a_section_table(style):
    machine, bits = (eb.EM_MIPS, 32) if style == "mips" else (eb.EM_AARCH64, 64)
    make = lambda: shared_object(  # noqa: E731
        machine=machine, bits=bits, hash_style=style, exports=("run", "stop"), static_symbols=False
    )
    whole = parse_elf(finish(make()))
    bare = parse_elf(finish(make(), section_table=False))
    assert not bare.has_section_table
    assert bare.sections == ()
    assert bare.dynamic_symbols == whole.dynamic_symbols
    assert bare.exported_functions == ("run", "stop")
    assert bare.needed == whole.needed
    assert bare.soname == whole.soname
    assert bare.problems == ()


def test_symbols_are_not_guessed_when_their_number_is_unknown():
    info = parse_elf(finish(shared_object(hash_style="none"), section_table=False))
    assert info.dynamic_symbols == ()
    assert any("심볼의 수를 알 수 없다" in problem for problem in info.problems)


# ------------------------------------------------------------ 재배치와 포인터 칸


def relocated(machine, bits, big, relative, jump_slot, **options) -> tuple[ElfBuilder, bytes]:
    """`.data`의 칸 넷에 재배치를 건다: 코드, 데이터, 가져온 함수, 내보낸 함수."""
    b = shared_object(machine=machine, bits=bits, big=big, static_symbols=False)
    text, data = b.get(".text"), b.get(".data")
    rela = bits == 64 and machine != eb.EM_MIPS
    slots = [data.addr + i * b.word_size for i in range(4)]
    targets = [text.addr + 8, data.addr + 40]
    rows = b""
    for slot, target in zip(slots, targets, strict=False):
        rows += b.rel(slot, 0, relative, target if rela else None)
        if not rela:  # 더할 값을 칸에 적는다
            b.body[slot : slot + b.word_size] = b.words(target)
    rows += b.rel(slots[2], 1, jump_slot, 0 if rela else None)  # 심볼 1: 가져온 `read`
    rows += b.rel(slots[3], 2, jump_slot, 0 if rela else None)  # 심볼 2: 내보낸 `run`
    table = b.add(
        ".rela.dyn" if rela else ".rel.dyn",
        eb.SHT_RELA if rela else eb.SHT_REL,
        rows,
        flags=eb.SHF_ALLOC,
        link=".dynsym",
    )
    where, size = (eb.DT_RELA, eb.DT_RELASZ) if rela else (eb.DT_REL, eb.DT_RELSZ)
    b.dyn += [(where, table.addr), (size, len(rows))]
    return b, finish(b, **options)


@pytest.mark.parametrize(("machine", "bits", "big", "name", "relative", "jump_slot"), VARIANTS)
def test_pointer_relocations_are_read_per_architecture(
    machine, bits, big, name, relative, jump_slot
):
    b, data = relocated(machine, bits, big, relative, jump_slot)
    info = parse_elf(data)
    text, slot = b.get(".text").addr, b.get(".data").addr
    step = b.word_size
    assert info.problems == ()
    assert info.data_relocs == 1  # 데이터를 가리키는 상대 재배치는 수만 센다
    assert info.other_relocs == 0
    got = [(r.offset, r.kind, r.symbol, r.target, r.executable) for r in info.pointer_relocs]
    assert got == [
        (slot, "relative", None, text + 8, True),
        (slot + 2 * step, "symbol", "read", None, False),
        (slot + 3 * step, "symbol", "run", text, True),
    ]
    assert [r.section for r in info.pointer_relocs] == [".data"] * 3
    assert info.pointer_relocs[0].target_section == ".text"
    assert [r.offset for r in info.code_pointers] == [slot, slot + 3 * step]


@pytest.mark.parametrize(("machine", "bits", "big", "name", "relative", "jump_slot"), VARIANTS)
def test_pointer_relocations_are_read_without_a_section_table(
    machine, bits, big, name, relative, jump_slot
):
    whole = parse_elf(relocated(machine, bits, big, relative, jump_slot)[1])
    bare = parse_elf(relocated(machine, bits, big, relative, jump_slot, section_table=False)[1])
    strip = lambda info: [  # noqa: E731
        (r.offset, r.kind, r.symbol, r.target, r.executable) for r in info.pointer_relocs
    ]
    assert strip(bare) == strip(whole)
    assert bare.data_relocs == whole.data_relocs == 1
    assert {r.section for r in bare.pointer_relocs} == {None}


def test_plt_relocations_are_read_from_their_own_table():
    b = shared_object(static_symbols=False)
    slot = b.get(".data").addr
    rows = b.rel(slot, 1, 0x402, 0)
    table = b.add(".rela.plt", eb.SHT_RELA, rows, flags=eb.SHF_ALLOC, link=".dynsym")
    b.dyn += [(eb.DT_JMPREL, table.addr), (eb.DT_PLTRELSZ, len(rows)), (eb.DT_PLTREL, eb.DT_RELA)]
    info = parse_elf(finish(b))
    assert [(r.offset, r.symbol) for r in info.pointer_relocs] == [(slot, "read")]


def test_relocations_that_do_not_fill_a_pointer_are_only_counted():
    b = shared_object(static_symbols=False)
    rows = b.rel(b.get(".data").addr, 1, 0x404, 0)  # R_AARCH64_TLS_DTPMOD
    table = b.add(".rela.dyn", eb.SHT_RELA, rows, flags=eb.SHF_ALLOC, link=".dynsym")
    b.dyn += [(eb.DT_RELA, table.addr), (eb.DT_RELASZ, len(rows))]
    info = parse_elf(finish(b))
    assert info.pointer_relocs == ()
    assert info.other_relocs == 1


def test_relr_table_is_expanded():
    b = shared_object(static_symbols=False)
    text, data = b.get(".text"), b.get(".data")
    # 칸 0은 주소로, 칸 1과 3은 그 뒤의 비트맵으로 적는다 (비트 1은 칸 1, 비트 3은 칸 3).
    for number, target in ((0, text.addr), (1, data.addr + 48), (3, text.addr + 16)):
        at = data.addr + number * 8
        b.body[at : at + 8] = b.words(target)
    rows = b.words(data.addr, 1 | 1 << 1 | 1 << 3)
    table = b.add(".relr.dyn", 19, rows, flags=eb.SHF_ALLOC)
    b.dyn += [(eb.DT_RELR, table.addr), (eb.DT_RELRSZ, len(rows))]
    info = parse_elf(finish(b))
    assert info.problems == ()
    assert [(r.offset, r.target) for r in info.pointer_relocs] == [
        (data.addr, text.addr),
        (data.addr + 24, text.addr + 16),
    ]
    assert info.data_relocs == 1


def sleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        done = (value == 0 and not byte & 0x40) or (value == -1 and byte & 0x40)
        out.append(byte if done else byte | 0x80)
        if done:
            return bytes(out)


def test_android_packed_relocations_are_expanded():
    b = shared_object(static_symbols=False)
    text, data = b.get(".text"), b.get(".data")
    # 묶음 하나: 종류와 칸의 간격은 묶음에 한 번, 더할 값은 항목마다 앞 값과의 차이로 적는다.
    packed = b"APS2" + sleb(3) + sleb(data.addr - 8)
    packed += sleb(3) + sleb(1 | 2 | 8) + sleb(8) + sleb(0x403)
    packed += sleb(text.addr) + sleb(24) + sleb(data.addr + 40 - text.addr - 24)
    table = b.add(".rela.dyn", 0x60000002, packed, flags=eb.SHF_ALLOC)
    b.dyn += [(eb.DT_ANDROID_RELA, table.addr), (eb.DT_ANDROID_RELASZ, len(packed))]
    info = parse_elf(finish(b))
    assert info.problems == ()
    assert [(r.offset, r.target) for r in info.pointer_relocs] == [
        (data.addr, text.addr),
        (data.addr + 8, text.addr + 24),
    ]
    assert info.data_relocs == 1


def test_broken_packed_relocations_are_reported_and_the_rest_is_kept():
    b = shared_object(static_symbols=False)
    packed = b"APS2" + sleb(1000) + sleb(0) + sleb(1000) + sleb(0)
    table = b.add(".rela.dyn", 0x60000002, packed, flags=eb.SHF_ALLOC)
    b.dyn += [(eb.DT_ANDROID_RELA, table.addr), (eb.DT_ANDROID_RELASZ, len(packed))]
    info = parse_elf(finish(b))
    assert any(problem.startswith("재배치") for problem in info.problems)
    assert info.exported_functions == ("run",)


# ------------------------------------------------------------ 초기화·종료 배열


@pytest.mark.parametrize(
    ("bits", "machine", "relative"), [(64, eb.EM_AARCH64, 0x403), (32, eb.EM_ARM, 0x17)]
)
def test_init_and_fini_arrays_take_their_targets_from_relocations(bits, machine, relative):
    b = shared_object(machine=machine, bits=bits, static_symbols=False)
    text = b.get(".text")
    rela = bits == 64
    flags = eb.SHF_ALLOC | eb.SHF_WRITE
    # RELA에서는 칸이 비어 있고 대상이 재배치에 있다. REL에서는 대상이 칸에 있다.
    init = b.add(
        ".init_array",
        eb.SHT_INIT_ARRAY,
        b.words(*([0, 0] if rela else [text.addr, text.addr + 8])),
        flags=flags,
    )
    fini = b.add(
        ".fini_array", eb.SHT_FINI_ARRAY, b.words(0 if rela else text.addr + 16), flags=flags
    )
    step = b.word_size
    rows = b.rel(init.addr, 0, relative, text.addr if rela else None)
    rows += b.rel(init.addr + step, 0, relative, text.addr + 8 if rela else None)
    rows += b.rel(fini.addr, 0, relative, text.addr + 16 if rela else None)
    table = b.add(".rel.dyn", eb.SHT_RELA if rela else eb.SHT_REL, rows, flags=eb.SHF_ALLOC)
    where, size = (eb.DT_RELA, eb.DT_RELASZ) if rela else (eb.DT_REL, eb.DT_RELSZ)
    b.dyn += [
        (where, table.addr),
        (size, len(rows)),
        (eb.DT_INIT_ARRAY, init.addr),
        (eb.DT_INIT_ARRAYSZ, 2 * step),
        (eb.DT_FINI_ARRAY, fini.addr),
        (eb.DT_FINI_ARRAYSZ, step),
        (eb.DT_INIT, text.addr + 24),
    ]
    expected = [
        ("init", init.addr, text.addr),
        ("init", init.addr + step, text.addr + 8),
        ("fini", fini.addr, text.addr + 16),
    ]
    b.dynamic(b.dyn)
    for section_table in (True, False):
        info = parse_elf(b.build(section_table=section_table))
        assert [(a.array, a.address, a.target) for a in info.arrays] == expected
        assert info.init == text.addr + 24
        assert info.fini is None


def test_arrays_without_relocations_are_read_from_the_file():
    b = ElfBuilder(e_type=eb.ET_EXEC)
    text = b.add(".text", eb.SHT_PROGBITS, b"\x00" * 32, flags=eb.SHF_ALLOC | eb.SHF_EXEC)
    init = b.add(".init_array", eb.SHT_INIT_ARRAY, b.words(text.addr + 4), flags=eb.SHF_ALLOC)
    info = parse_elf(b.build())
    assert [(a.array, a.address, a.target) for a in info.arrays] == [
        ("init", init.addr, text.addr + 4)
    ]


# ------------------------------------------------------------ 재배치 가능 오브젝트


@pytest.mark.parametrize(
    ("machine", "bits", "absolute"),
    [
        (eb.EM_AARCH64, 64, 0x101),
        (eb.EM_X86_64, 64, 1),
        (eb.EM_ARM, 32, 2),
        (eb.EM_386, 32, 1),
        (eb.EM_MIPS, 32, 2),
        (eb.EM_MIPS, 64, 18),
    ],
)
def test_object_file_pointers_are_given_by_section_and_offset(machine, bits, absolute):
    b = ElfBuilder(machine=machine, bits=bits, e_type=eb.ET_REL)
    rela = bits == 64
    step = b.word_size
    b.add(".text", eb.SHT_PROGBITS, b"\x00" * 64, flags=eb.SHF_ALLOC | eb.SHF_EXEC)
    # 표의 칸 둘과 초기화 배열의 칸 하나. REL에서는 더할 값(16)이 칸에 들어 있다.
    table = b.words(0, 0) if rela else b.words(0, 16)
    b.add(".data.rel.ro", eb.SHT_PROGBITS, table, flags=eb.SHF_ALLOC | eb.SHF_WRITE)
    b.add(".init_array", eb.SHT_INIT_ARRAY, b.words(0), flags=eb.SHF_ALLOC | eb.SHF_WRITE)
    b.add(".debug_info", eb.SHT_PROGBITS, b.words(0))
    at = b.strtab(".strtab", ["run", "ext"])
    text = b.index(".text")
    syms = b.symbol(0, type=eb.STT_NOTYPE, bind=eb.STB_LOCAL, shndx=0)
    syms += b.symbol(0, type=eb.STT_SECTION, bind=eb.STB_LOCAL, shndx=text)  # 이름 없는 섹션 심볼
    syms += b.symbol(at["run"], 32, 8, shndx=text)
    syms += b.symbol(at["ext"], shndx=0, type=eb.STT_NOTYPE)
    entsize = 24 if bits == 64 else 16
    b.add(".symtab", eb.SHT_SYMTAB, syms, link=".strtab", info=2, entsize=entsize)
    kind, prefix = (eb.SHT_RELA, ".rela") if rela else (eb.SHT_REL, ".rel")
    rows = b.rel(0, 2, absolute, 0 if rela else None)  # `run`
    rows += b.rel(step, 1, absolute, 16 if rela else None)  # `.text` + 16
    b.add(prefix + ".data.rel.ro", kind, rows, link=".symtab", info=".data.rel.ro")
    b.add(
        prefix + ".init_array",
        kind,
        b.rel(0, 2, absolute, 0 if rela else None),
        link=".symtab",
        info=".init_array",
    )
    b.add(
        prefix + ".text",
        kind,
        b.rel(4, 3, absolute, 0 if rela else None),
        link=".symtab",
        info=".text",
    )
    b.add(
        prefix + ".debug_info",
        kind,
        b.rel(0, 2, absolute, 0 if rela else None),
        link=".symtab",
        info=".debug_info",
    )
    info = parse_elf(b.build())
    assert info.kind is ElfKind.RELOCATABLE
    assert info.problems == ()
    got = [
        (r.section, r.offset, r.symbol, r.target_section, r.target, r.executable)
        for r in info.pointer_relocs
    ]
    assert got == [
        (".data.rel.ro", 0, "run", ".text", 32, True),
        (".data.rel.ro", step, ".text", ".text", 16, True),
        (".init_array", 0, "run", ".text", 32, True),
    ]
    assert info.other_relocs == 2  # 코드 안의 것과 디버그 정보의 것은 세기만 한다
    assert [(a.array, a.address, a.target, a.symbol) for a in info.arrays] == [
        ("init", 0, 32, "run")
    ]


# ------------------------------------------------------------ 깨진 파일


def full_featured() -> bytes:
    """심볼, 재배치, 노트, 초기화 배열이 다 든 파일."""
    b = shared_object()
    text, data = b.get(".text"), b.get(".data")
    b.note(".note.gnu.build-id", 3, b"\x11" * 20)
    init = b.add(".init_array", eb.SHT_INIT_ARRAY, b.words(0), flags=eb.SHF_ALLOC | eb.SHF_WRITE)
    rows = b.rel(data.addr, 0, 0x403, text.addr + 8) + b.rel(init.addr, 0, 0x403, text.addr)
    rows += b.rel(data.addr + 8, 1, 0x402, 0)
    table = b.add(".rela.dyn", eb.SHT_RELA, rows, flags=eb.SHF_ALLOC, link=".dynsym")
    relr = b.add(".relr.dyn", 19, b.words(data.addr + 16, 3), flags=eb.SHF_ALLOC)
    b.dyn += [
        (eb.DT_RELA, table.addr),
        (eb.DT_RELASZ, len(rows)),
        (eb.DT_RELR, relr.addr),
        (eb.DT_RELRSZ, relr.size),
        (eb.DT_INIT_ARRAY, init.addr),
        (eb.DT_INIT_ARRAYSZ, 8),
    ]
    return finish(b)


def test_every_truncation_is_read_without_an_exception():
    data = full_featured()
    whole = parse_elf(data)
    assert whole.problems == ()
    assert whole.build_id and whole.arrays and whole.pointer_relocs and whole.static_symbols
    for length in range(len(data)):
        info = parse_elf(data[:length])
        assert info is None or info.machine in ("arm64", "machine-0")


def test_corrupted_bytes_never_raise():
    data = full_featured()
    rng = random.Random(20261206)
    for _ in range(1500):
        broken = bytearray(data)
        for _ in range(rng.randint(1, 4)):
            at = rng.randrange(len(broken))
            broken[at] = rng.choice((0, 1, 0x7F, 0x80, 0xFF, rng.randrange(256)))
        info = parse_elf(bytes(broken))
        assert info is None or isinstance(info.problems, tuple)


def test_section_sizes_beyond_the_file_are_reported():
    b = shared_object(static_symbols=False)
    b.get(".dynsym").size = 1 << 40
    info = parse_elf(finish(b))
    assert any("잘려" in problem for problem in info.problems)
    assert len(info.dynamic_symbols) >= 3  # 파일 안에 있는 것은 읽는다
    assert info.needed == ("libc.so",)
