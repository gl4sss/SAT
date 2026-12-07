"""ELF 파일을 도구 없이 순수 파이썬으로 읽는다 (TGT-05, TGT-06, TGT-10, TGT-11, EXT-02).

읽는 것은 머리, 세그먼트, 섹션, 동적 정보, 심볼, 포인터를 채우는 재배치, 초기화·종료 배열,
빌드 식별자, 커널 모듈의 모듈 정보이다. 분석 대상에서 나온 바이트이므로 무엇이 들어 있어도
예외로 죽지 않는다. 읽다가 막힌 곳은 `problems`에 적고 읽은 데까지 돌려준다.

디컴파일러(IDA)가 알려 주지 않거나 다르게 알려 주는 것을 여기서 정한다. 위치 독립 실행 파일과
공유 객체의 구분, 섹션 표가 지워진 파일의 심볼과 재배치가 그렇다.
"""

from __future__ import annotations

import struct
from bisect import bisect_right
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

# 지원하는 기계 종류 (TGT-06). 값은 명세의 아키텍처 이름이다. 워드 크기는 따로 읽는다.
MACHINES = {3: "x86", 8: "mips", 40: "arm32", 62: "x86_64", 183: "arm64"}

_ET_REL, _ET_EXEC, _ET_DYN = 1, 2, 3
_PT_LOAD, _PT_DYNAMIC, _PT_INTERP, _PT_NOTE = 1, 2, 3, 4
_PF_X = 1
_SHT_SYMTAB, _SHT_RELA, _SHT_NOTE, _SHT_NOBITS, _SHT_REL, _SHT_DYNSYM = 2, 4, 7, 8, 9, 11
_SHT_INIT_ARRAY, _SHT_FINI_ARRAY, _SHT_PREINIT_ARRAY = 14, 15, 16
_SHF_ALLOC, _SHF_EXECINSTR = 2, 4
_SHN_UNDEF, _SHN_LORESERVE, _SHN_XINDEX = 0, 0xFF00, 0xFFFF
_PN_XNUM = 0xFFFF
_NT_GNU_BUILD_ID = 3
_DF_1_PIE = 0x08000000

_DT_NEEDED, _DT_PLTRELSZ, _DT_HASH, _DT_STRTAB, _DT_SYMTAB = 1, 2, 4, 5, 6
_DT_RELA, _DT_RELASZ, _DT_STRSZ, _DT_INIT, _DT_FINI, _DT_SONAME, _DT_RPATH = (
    7,
    8,
    10,
    12,
    13,
    14,
    15,
)
_DT_REL, _DT_RELSZ, _DT_PLTREL, _DT_JMPREL = 17, 18, 20, 23
_DT_INIT_ARRAY, _DT_FINI_ARRAY, _DT_INIT_ARRAYSZ, _DT_FINI_ARRAYSZ = 25, 26, 27, 28
_DT_RUNPATH, _DT_PREINIT_ARRAY, _DT_PREINIT_ARRAYSZ = 29, 32, 33
_DT_RELRSZ, _DT_RELR = 35, 36
_DT_ANDROID_REL, _DT_ANDROID_RELSZ = 0x6000000F, 0x60000010
_DT_ANDROID_RELA, _DT_ANDROID_RELASZ = 0x60000011, 0x60000012
_DT_ANDROID_RELR, _DT_ANDROID_RELRSZ = 0x6FFFE000, 0x6FFFE001
_DT_GNU_HASH, _DT_FLAGS_1 = 0x6FFFFEF5, 0x6FFFFFFB
_DT_MIPS_SYMTABNO = 0x70000011

# 기계 종류마다 포인터 하나를 채우는 재배치의 종류. (상대, 간접 함수, 심볼을 가리키는 것들)
# 상대 재배치는 "이미지의 기준 주소 + 값"을 칸에 쓴다. 값이 곧 가리키는 가상 주소이다.
_POINTER_RELOCS = {
    183: (0x403, 0x408, frozenset({0x101, 0x401, 0x402})),
    # 38은 R_ARM_TARGET1이다. 초기화·종료 배열의 칸에 쓰이며 리눅스에서는 절대 주소로 푼다.
    40: (0x17, 0xA0, frozenset({0x02, 0x15, 0x16, 38})),
    3: (8, 42, frozenset({1, 6, 7})),
    62: (8, 37, frozenset({1, 6, 7})),
    # MIPS에는 상대 재배치가 따로 없다. 심볼 번호가 0인 R_MIPS_REL32가 그 구실을 한다.
    8: (None, None, frozenset({2, 3, 18, 51, 127})),
}
_R_MIPS_REL32 = 3

_SYMBOL_TYPES = {
    0: "notype",
    1: "object",
    2: "func",
    3: "section",
    4: "file",
    5: "common",
    6: "tls",
    10: "ifunc",
}
_SYMBOL_BINDS = {0: "local", 1: "global", 2: "weak", 10: "unique"}
_VISIBILITY = ("default", "internal", "hidden", "protected")

# 표 하나에서 읽는 항목의 상한. 크기를 속인 파일이 메모리를 다 쓰지 못하게 한다.
_MAX_ENTRIES = 4_000_000
_MAX_NOTES = 1_000


class ElfKind(StrEnum):
    """ELF의 형식 (TGT-05)."""

    SHARED = "공유 객체"
    EXECUTABLE = "실행 파일"
    PIE = "위치 독립 실행 파일"
    RELOCATABLE = "재배치 가능 오브젝트"
    KERNEL_MODULE = "커널 모듈"
    OTHER = "그 밖"


@dataclass(frozen=True, slots=True)
class Section:
    index: int
    name: str
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    info: int
    entsize: int
    align: int = 0

    @property
    def executable(self) -> bool:
        return bool(self.flags & _SHF_EXECINSTR)


@dataclass(frozen=True, slots=True)
class Segment:
    type: int
    flags: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int
    align: int

    @property
    def executable(self) -> bool:
        return bool(self.flags & _PF_X)


@dataclass(frozen=True, slots=True)
class Symbol:
    name: str
    value: int
    size: int
    type: str
    bind: str
    visibility: str
    shndx: int

    @property
    def defined(self) -> bool:
        return self.shndx != _SHN_UNDEF

    @property
    def is_function(self) -> bool:
        return self.type in ("func", "ifunc")

    @property
    def exported(self) -> bool:
        return (
            self.defined
            and bool(self.name)
            and self.bind in ("global", "weak", "unique")
            and self.visibility in ("default", "protected")
        )

    @property
    def imported(self) -> bool:
        return not self.defined and bool(self.name) and self.bind != "local"


@dataclass(frozen=True, slots=True)
class PointerReloc:
    """재배치가 채우는 포인터 칸 하나.

    상대 재배치는 실행 영역을 가리키는 것만 남긴다. 데이터를 가리키는 것은 큰 라이브러리에서
    수십만 개이고 쓰임이 없어 수만 센다(`ElfInfo.data_relocs`). 심볼을 가리키는 것은 모두 남긴다.

    링크된 파일에서 `offset`과 `target`은 가상 주소이다. 재배치 가능 오브젝트에서는 주소가
    정해지지 않았으므로 `offset`은 `section` 안의 오프셋이고 `target`은 `target_section` 안의
    오프셋이다. ARM32에서 Thumb 함수를 가리키는 값은 맨 아래 비트가 1이다. 그대로 둔다.
    """

    section: str | None
    offset: int
    kind: str  # relative, irelative, symbol
    symbol: str | None = None
    target: int | None = None
    target_section: str | None = None
    executable: bool = False  # 가리키는 곳이 실행 영역인지


@dataclass(frozen=True, slots=True)
class Note:
    owner: str
    type: int
    desc: bytes


@dataclass(frozen=True, slots=True)
class ArraySlot:
    """초기화·종료 배열의 칸 하나."""

    array: str  # init, fini, preinit
    address: int
    target: int | None
    symbol: str | None = None


@dataclass(frozen=True)
class ElfInfo:
    machine: str
    is_64bit: bool
    exported_functions: tuple[str, ...] = field(default=())
    big_endian: bool = False
    kind: ElfKind = ElfKind.OTHER
    kind_basis: str = ""
    supported: bool = True
    e_type: int = 0
    e_machine: int = 0
    e_flags: int = 0
    entry: int = 0
    build_id: str | None = None
    soname: str | None = None
    interpreter: str | None = None
    needed: tuple[str, ...] = ()
    search_paths: tuple[str, ...] = ()
    init: int | None = None
    fini: int | None = None
    sections: tuple[Section, ...] = ()
    segments: tuple[Segment, ...] = ()
    dynamic: tuple[tuple[int, int], ...] = ()
    dynamic_symbols: tuple[Symbol, ...] = ()
    static_symbols: tuple[Symbol, ...] = ()
    pointer_relocs: tuple[PointerReloc, ...] = ()
    data_relocs: int = 0
    other_relocs: int = 0
    arrays: tuple[ArraySlot, ...] = ()
    notes: tuple[Note, ...] = ()
    has_section_table: bool = False
    stripped: bool = True
    has_debug_info: bool = False
    modinfo: tuple[tuple[str, str], ...] | None = None
    problems: tuple[str, ...] = ()

    @property
    def bits(self) -> int:
        return 64 if self.is_64bit else 32

    @property
    def symbols(self) -> tuple[Symbol, ...]:
        """링크에 쓰이는 심볼 표. 재배치 가능 오브젝트에는 동적 심볼이 없어 정적 심볼을 쓴다."""
        return self.dynamic_symbols or self.static_symbols

    @property
    def imported_symbols(self) -> tuple[str, ...]:
        return tuple(sorted({s.name for s in self.symbols if s.imported}))

    @property
    def exported_symbols(self) -> tuple[str, ...]:
        return tuple(sorted({s.name for s in self.symbols if s.exported}))

    @property
    def code_pointers(self) -> tuple[PointerReloc, ...]:
        """실행 영역 밖에 있으면서 실행 영역을 가리키는 칸. 함수 포인터 표의 근거이다."""
        return tuple(r for r in self.pointer_relocs if r.executable)

    @property
    def jni_classes(self) -> tuple[str, ...]:
        """`Java_` 내보내기 이름에서 뽑은 Java 클래스 이름들."""
        return tuple(sorted({c for c in map(jni_class, self.exported_functions) if c}))

    @property
    def registers_natives_dynamically(self) -> bool:
        return "JNI_OnLoad" in self.exported_functions

    def modinfo_values(self, key: str) -> tuple[str, ...]:
        return tuple(value for name, value in self.modinfo or () if name == key)

    @property
    def module_depends(self) -> tuple[str, ...]:
        """커널 모듈이 의존하는 다른 모듈 (TGT-10)."""
        names: list[str] = []
        for value in self.modinfo_values("depends"):
            names += [name for name in value.split(",") if name]
        return tuple(names)


def jni_class(symbol: str) -> str | None:
    """`Java_com_a_B_run` → `com.a.B`. JNI 규칙의 이스케이프(`_1` 등)를 푼다."""
    if not symbol.startswith("Java_"):
        return None
    body = symbol[len("Java_") :].split("__", 1)[0]
    marker = "\x00"
    body = body.replace("_1", marker)
    parts = [part.replace(marker, "_") for part in body.split("_")]
    if len(parts) < 2:
        return None
    return ".".join(parts[:-1])


class _Short(Exception):
    """읽으려는 곳이 파일 밖이다."""


class _Data:
    """바이트 순서와 워드 크기를 아는 읽개. 범위를 벗어나면 `_Short`를 낸다."""

    def __init__(self, data: bytes, *, big: bool, is_64: bool) -> None:
        self.data = data
        self.order = ">" if big else "<"
        self.is_64 = is_64
        self.word_size = 8 if is_64 else 4
        self._word = self.order + ("Q" if is_64 else "I")
        self._sword = self.order + ("q" if is_64 else "i")

    def unpack(self, fmt: str, offset: int) -> tuple:
        try:
            if offset < 0:
                raise _Short
            return struct.unpack_from(self.order + fmt, self.data, offset)
        except struct.error as exc:
            raise _Short from exc

    def u32(self, offset: int) -> int:
        return self.unpack("I", offset)[0]

    def word(self, offset: int) -> int:
        try:
            if offset < 0:
                raise _Short
            return struct.unpack_from(self._word, self.data, offset)[0]
        except struct.error as exc:
            raise _Short from exc

    def sword(self, offset: int) -> int:
        try:
            if offset < 0:
                raise _Short
            return struct.unpack_from(self._sword, self.data, offset)[0]
        except struct.error as exc:
            raise _Short from exc

    def cstr(self, offset: int, limit: int | None = None) -> str:
        """`offset`에서 NUL까지. `limit`은 문자열 표의 끝이다."""
        end_of_table = len(self.data) if limit is None else min(limit, len(self.data))
        if offset < 0 or offset >= end_of_table:
            return ""
        end = self.data.find(b"\x00", offset, end_of_table)
        if end < 0:
            end = end_of_table
        return self.data[offset:end].decode("utf-8", errors="replace")

    def slice(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise _Short
        return self.data[offset : offset + size]


def _count(size: int, entsize: int) -> int:
    return min(size // entsize, _MAX_ENTRIES) if entsize > 0 else 0


class _Parser:
    def __init__(self, data: bytes) -> None:
        self.is_64 = data[4] == 2
        self.big = data[5] == 2
        self.d = _Data(data, big=self.big, is_64=self.is_64)
        self.problems: list[str] = []
        self.e_type = self.e_machine = self.e_flags = self.entry = 0
        self._phoff = self._shoff = 0
        self._phentsize = self._phnum = self._shentsize = self._shnum = self._shstrndx = 0
        self.sections: list[Section] = []
        self.segments: list[Segment] = []
        self.dynamic: list[tuple[int, int]] = []
        self.dynamic_symbols: list[Symbol] = []
        self.static_symbols: list[Symbol] = []
        self.pointer_relocs: list[PointerReloc] = []
        self.data_relocs = 0
        self.keep_data_pointers = False
        self.data_pointers: dict[int, int] = {}
        self.other_relocs = 0
        self._starts: list[int] = []
        self._ranges: list[Section] = []
        self.arrays: list[ArraySlot] = []
        self.build_id: str | None = None
        self.notes: dict[int, Note] = {}
        self.modinfo: list[tuple[str, str]] | None = None
        self.has_section_table = False

    # ------------------------------------------------------------ 흐름

    def run(self) -> ElfInfo:
        stages = (
            ("ELF 머리", self._header),
            ("세그먼트 표", self._segments),
            ("섹션 표", self._sections),
            ("동적 정보", self._dynamic),
            ("동적 심볼", self._dynamic_symbols),
            ("정적 심볼", self._static_symbols),
            ("재배치", self._relocations),
            ("초기화·종료 배열", self._arrays),
            ("노트", self._all_notes),
            ("모듈 정보", self._modinfo),
        )
        for label, stage in stages:
            try:
                stage()
            except _Short:
                self.problems.append(f"{label}: 파일이 잘려 있어 끝까지 읽지 못했다")
            except (ValueError, IndexError, OverflowError) as exc:
                self.problems.append(f"{label}: 읽을 수 없는 값이 있다 ({type(exc).__name__})")
        return self._result()

    def _result(self) -> ElfInfo:
        kind, basis = self._kind()
        names = {s.name for s in self.sections}
        dyn = dict(self.dynamic)
        strings = self._dynamic_strings()
        exported = {s.name for s in self._link_symbols() if s.is_function and s.defined and s.name}
        paths = [strings(v) for t, v in self.dynamic if t in (_DT_RUNPATH, _DT_RPATH)]
        interp = next((s for s in self.segments if s.type == _PT_INTERP), None)
        return ElfInfo(
            machine=MACHINES.get(self.e_machine, f"machine-{self.e_machine}"),
            is_64bit=self.is_64,
            exported_functions=tuple(sorted(exported)),
            big_endian=self.big,
            kind=kind,
            kind_basis=basis,
            supported=self.e_machine in MACHINES,
            e_type=self.e_type,
            e_machine=self.e_machine,
            e_flags=self.e_flags,
            entry=self.entry,
            build_id=self.build_id,
            notes=tuple(note for _, note in sorted(self.notes.items())),
            soname=strings(dyn[_DT_SONAME]) if _DT_SONAME in dyn else None,
            interpreter=self.d.cstr(interp.offset, interp.offset + interp.filesz) or None
            if interp
            else None,
            needed=tuple(strings(v) for t, v in self.dynamic if t == _DT_NEEDED),
            search_paths=tuple(p for p in paths if p),
            init=dyn.get(_DT_INIT),
            fini=dyn.get(_DT_FINI),
            sections=tuple(self.sections),
            segments=tuple(self.segments),
            dynamic=tuple(self.dynamic),
            dynamic_symbols=tuple(self.dynamic_symbols),
            static_symbols=tuple(self.static_symbols),
            pointer_relocs=tuple(self.pointer_relocs),
            data_relocs=self.data_relocs,
            other_relocs=self.other_relocs,
            arrays=tuple(self.arrays),
            has_section_table=self.has_section_table,
            stripped=not self.static_symbols,
            has_debug_info=".debug_info" in names or ".zdebug_info" in names,
            modinfo=tuple(self.modinfo) if self.modinfo is not None else None,
            problems=tuple(self.problems),
        )

    def _kind(self) -> tuple[ElfKind, str]:
        names = {s.name for s in self.sections}
        dyn = dict(self.dynamic)
        if self.e_type == _ET_REL:
            if ".modinfo" in names or ".gnu.linkonce.this_module" in names:
                return ElfKind.KERNEL_MODULE, "재배치 가능 오브젝트이고 모듈 정보 섹션이 있다"
            return ElfKind.RELOCATABLE, "ELF 종류가 ET_REL이다"
        if self.e_type == _ET_EXEC:
            return ElfKind.EXECUTABLE, "ELF 종류가 ET_EXEC이다"
        if self.e_type == _ET_DYN:
            if dyn.get(_DT_FLAGS_1, 0) & _DF_1_PIE:
                return ElfKind.PIE, "동적 정보에 PIE 표시(DF_1_PIE)가 있다"
            has_interp = any(s.type == _PT_INTERP for s in self.segments)
            if has_interp and _DT_SONAME not in dyn:
                return ElfKind.PIE, "인터프리터 세그먼트가 있고 공유 객체 이름이 없다"
            return ElfKind.SHARED, "ELF 종류가 ET_DYN이고 실행 파일의 표시가 없다"
        return ElfKind.OTHER, f"ELF 종류가 {self.e_type}이다"

    # ------------------------------------------------------------ 머리와 표

    def _header(self) -> None:
        d = self.d
        self.e_type, self.e_machine = d.unpack("HH", 16)
        if self.is_64:
            self.entry, self._phoff, self._shoff = d.unpack("QQQ", 24)
            self.e_flags = d.u32(48)
            rest = d.unpack("HHHHHH", 52)
        else:
            self.entry, self._phoff, self._shoff = d.unpack("III", 24)
            self.e_flags = d.u32(36)
            rest = d.unpack("HHHHHH", 40)
        _, self._phentsize, self._phnum, self._shentsize, self._shnum, self._shstrndx = rest

    def _raw_section(self, index: int) -> tuple:
        base = self._shoff + index * self._shentsize
        fmt = "IIQQQQIIQQ" if self.is_64 else "IIIIIIIIII"
        name, sh_type, flags, addr, offset, size, link, info, align, entsize = self.d.unpack(
            fmt, base
        )
        return name, sh_type, flags, addr, offset, size, link, info, entsize, align

    def _segments(self) -> None:
        if not self._phoff:
            return
        count = self._phnum
        if count == _PN_XNUM and self._shoff:
            count = self._raw_section(0)[7]  # 수가 넘치면 첫 섹션의 sh_info에 적는다
        min_size = 56 if self.is_64 else 32
        if self._phentsize < min_size:
            self.problems.append("세그먼트 표: 항목의 크기가 맞지 않는다")
            return
        for index in range(min(count, _MAX_ENTRIES)):
            base = self._phoff + index * self._phentsize
            if self.is_64:
                p_type, flags, offset, vaddr, _, filesz, memsz, align = self.d.unpack(
                    "IIQQQQQQ", base
                )
            else:
                p_type, offset, vaddr, _, filesz, memsz, flags, align = self.d.unpack(
                    "IIIIIIII", base
                )
            self.segments.append(Segment(p_type, flags, offset, vaddr, filesz, memsz, align))

    def _sections(self) -> None:
        if not self._shoff:
            return
        min_size = 64 if self.is_64 else 40
        if self._shentsize < min_size:
            self.problems.append("섹션 표: 항목의 크기가 맞지 않는다")
            return
        count, strndx = self._shnum, self._shstrndx
        first = self._raw_section(0)
        if count == 0:
            count = first[5]  # 수가 넘치면 첫 섹션의 sh_size에 적는다
        if strndx == _SHN_XINDEX:
            strndx = first[6]
        raw = [self._raw_section(index) for index in range(min(count, _MAX_ENTRIES))]
        self.has_section_table = bool(raw)
        str_off = str_end = 0
        if strndx < len(raw):
            str_off, str_end = raw[strndx][4], raw[strndx][4] + raw[strndx][5]
        for index, (name, *rest) in enumerate(raw):
            text = self.d.cstr(str_off + name, str_end) if str_end else ""
            self.sections.append(Section(index, text, *rest))

    def _section(self, name: str) -> Section | None:
        return next((s for s in self.sections if s.name == name), None)

    def _section_at(self, va: int) -> Section | None:
        """`va`를 품은 섹션. 메모리에 놓이는 섹션만 본다."""
        if not self._starts and self.sections:
            placed = sorted(
                (s for s in self.sections if s.flags & _SHF_ALLOC and s.addr and s.size),
                key=lambda s: (s.addr, s.index),
            )
            self._ranges = placed
            self._starts = [s.addr for s in placed]
        at = bisect_right(self._starts, va) - 1
        if at >= 0 and va < self._ranges[at].addr + self._ranges[at].size:
            return self._ranges[at]
        return None

    def _offset_of(self, va: int) -> int:
        """가상 주소의 파일 오프셋. 파일에 담기지 않은 주소이면 `_Short`."""
        for segment in self.segments:
            if segment.type == _PT_LOAD and segment.vaddr <= va < segment.vaddr + segment.filesz:
                return segment.offset + (va - segment.vaddr)
        raise _Short

    def _is_code(self, va: int) -> bool:
        section = self._section_at(va)
        if section is not None:
            return section.executable
        return any(
            s.type == _PT_LOAD and s.executable and s.vaddr <= va < s.vaddr + s.memsz
            for s in self.segments
        )

    # ------------------------------------------------------------ 동적 정보

    def _dynamic(self) -> None:
        segment = next((s for s in self.segments if s.type == _PT_DYNAMIC), None)
        if segment is not None:
            offset, size = segment.offset, segment.filesz
        else:
            section = self._section(".dynamic")
            if section is None or section.type == _SHT_NOBITS:
                return
            offset, size = section.offset, section.size
        step = 2 * self.d.word_size
        for index in range(_count(size, step)):
            tag = self.d.word(offset + index * step)
            value = self.d.word(offset + index * step + self.d.word_size)
            if tag == 0:
                break
            self.dynamic.append((tag, value))

    def _dynamic_strings(self):
        dyn = dict(self.dynamic)

        def text(index: int) -> str:
            if _DT_STRTAB not in dyn:
                return ""
            try:
                base = self._offset_of(dyn[_DT_STRTAB])
            except _Short:
                return ""
            limit = base + dyn[_DT_STRSZ] if _DT_STRSZ in dyn else None
            return self.d.cstr(base + index, limit)

        return text

    # ------------------------------------------------------------ 심볼

    def _read_symbols(
        self, label: str, offset: int, count: int, str_off: int, str_end: int | None
    ) -> list[Symbol]:
        """심볼 표를 읽는다. 파일이 잘려 있으면 읽은 데까지 돌려준다."""
        entsize = 24 if self.is_64 else 16
        symbols: list[Symbol] = []
        for index in range(min(count, _MAX_ENTRIES)):
            base = offset + index * entsize
            try:
                if self.is_64:
                    name, info, other, shndx, value, size = self.d.unpack("IBBHQQ", base)
                else:
                    name, value, size, info, other, shndx = self.d.unpack("IIIBBH", base)
            except _Short:
                self.problems.append(
                    f"{label}: 파일이 잘려 있어 {count}개 가운데 {index}개만 읽었다"
                )
                break
            symbols.append(
                Symbol(
                    name=self.d.cstr(str_off + name, str_end) if name else "",
                    value=value,
                    size=size,
                    type=_SYMBOL_TYPES.get(info & 0xF, f"type-{info & 0xF}"),
                    bind=_SYMBOL_BINDS.get(info >> 4, f"bind-{info >> 4}"),
                    visibility=_VISIBILITY[other & 3],
                    shndx=shndx,
                )
            )
        return symbols

    def _symbols_of_section(self, section: Section) -> list[Symbol]:
        entsize = 24 if self.is_64 else 16
        if section.link >= len(self.sections):
            self.problems.append(f"{section.name}: 문자열 표를 찾을 수 없다")
            return []
        strtab = self.sections[section.link]
        return self._read_symbols(
            section.name or "심볼 표",
            section.offset,
            _count(section.size, entsize),
            strtab.offset,
            strtab.offset + strtab.size,
        )

    def _dynamic_symbols(self) -> None:
        section = next((s for s in self.sections if s.type == _SHT_DYNSYM), None)
        if section is not None:
            self.dynamic_symbols = self._symbols_of_section(section)
            return
        # 섹션 표가 지워진 파일. 동적 정보에서 표의 위치를 찾고, 수는 해시 표에서 얻는다.
        dyn = dict(self.dynamic)
        if _DT_SYMTAB not in dyn or _DT_STRTAB not in dyn:
            return
        count = self._dynamic_symbol_count(dyn)
        if count is None:
            self.problems.append("동적 심볼: 섹션 표와 해시 표가 없어 심볼의 수를 알 수 없다")
            return
        str_off = self._offset_of(dyn[_DT_STRTAB])
        str_end = str_off + dyn[_DT_STRSZ] if _DT_STRSZ in dyn else None
        self.dynamic_symbols = self._read_symbols(
            "동적 심볼", self._offset_of(dyn[_DT_SYMTAB]), count, str_off, str_end
        )

    def _dynamic_symbol_count(self, dyn: dict[int, int]) -> int | None:
        if _DT_MIPS_SYMTABNO in dyn:
            return dyn[_DT_MIPS_SYMTABNO]
        if _DT_HASH in dyn:
            return self.d.u32(self._offset_of(dyn[_DT_HASH]) + 4)  # nchain
        if _DT_GNU_HASH not in dyn:
            return None
        base = self._offset_of(dyn[_DT_GNU_HASH])
        nbuckets, symoffset, bloom_size, _ = self.d.unpack("IIII", base)
        buckets = base + 16 + bloom_size * self.d.word_size
        chains = buckets + nbuckets * 4
        if nbuckets > _MAX_ENTRIES:
            raise ValueError
        last = max((self.d.u32(buckets + i * 4) for i in range(nbuckets)), default=0)
        if last < symoffset:
            return symoffset
        for _ in range(_MAX_ENTRIES):  # 사슬의 끝은 맨 아래 비트가 1인 항목이다
            if self.d.u32(chains + (last - symoffset) * 4) & 1:
                return last + 1
            last += 1
        raise ValueError

    def _static_symbols(self) -> None:
        section = next((s for s in self.sections if s.type == _SHT_SYMTAB), None)
        if section is not None:
            self.static_symbols = self._symbols_of_section(section)

    def _link_symbols(self) -> list[Symbol]:
        return self.dynamic_symbols or self.static_symbols

    # ------------------------------------------------------------ 재배치

    def _relocations(self) -> None:
        if self.e_machine not in _POINTER_RELOCS:
            return
        if self.e_type == _ET_REL:
            self._object_relocations()
        else:
            self._dynamic_relocations()

    def _split_info(self, base: int) -> tuple[int, int]:
        """재배치 항목의 (심볼 번호, 종류)."""
        if not self.is_64:
            info = self.d.u32(base + 4)
            return info >> 8, info & 0xFF
        if self.e_machine == 8:
            # MIPS64는 r_info를 한 수가 아니라 필드의 나열로 적는다. 바이트 순서와 무관하다.
            return self.d.u32(base + 8), self.d.data[base + 15]
        info = self.d.unpack("Q", base + 8)[0]
        return info >> 32, info & 0xFFFFFFFF

    def _table(self, va: int, size: int, *, rela: bool) -> list[tuple[int, int, int, int | None]]:
        """재배치 표를 (칸의 주소, 심볼 번호, 종류, 더할 값)으로 읽는다."""
        words = 3 if rela else 2
        step = words * self.d.word_size
        base = self._offset_of(va)
        rows = []
        for index in range(_count(size, step)):
            at = base + index * step
            sym, r_type = self._split_info(at)
            addend = self.d.sword(at + 2 * self.d.word_size) if rela else None
            rows.append((self.d.word(at), sym, r_type, addend))
        return rows

    def _relr(self, va: int, size: int) -> list[int]:
        """RELR 표를 칸의 주소로 푼다. 모두 상대 재배치이다."""
        step = self.d.word_size
        bits = step * 8
        base = self._offset_of(va)
        slots: list[int] = []
        where = 0
        for index in range(_count(size, step)):
            entry = self.d.word(base + index * step)
            if entry & 1 == 0:
                slots.append(entry)
                where = entry + step
                continue
            for bit in range(1, bits):
                if entry >> bit & 1:
                    slots.append(where + (bit - 1) * step)
            where += (bits - 1) * step
            if len(slots) > _MAX_ENTRIES:
                raise ValueError
        return slots

    def _sleb(self, cursor: list[int], end: int) -> int:
        result = shift = 0
        while True:
            if cursor[0] >= end:
                raise _Short
            byte = self.d.data[cursor[0]]
            cursor[0] += 1
            result |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                break
            if shift > 70:
                raise ValueError
        if byte & 0x40:
            result -= 1 << shift
        return result

    def _android_packed(self, va: int, size: int, *, rela: bool):
        """안드로이드의 묶음 재배치(APS2)를 푼다."""
        base = self._offset_of(va)
        if self.d.slice(base, 4) != b"APS2":
            self.problems.append("재배치: 안드로이드 묶음 재배치의 표시(APS2)가 없다")
            return []
        cursor, end = [base + 4], base + size
        total = self._sleb(cursor, end)
        offset = self._sleb(cursor, end)
        if not 0 <= total <= _MAX_ENTRIES:
            raise ValueError
        mask = (1 << (64 if self.is_64 else 32)) - 1
        rows = []
        addend = 0
        while len(rows) < total:
            group = self._sleb(cursor, end)
            flags = self._sleb(cursor, end)
            by_info, by_delta, by_addend, has_addend = (flags & 1, flags & 2, flags & 4, flags & 8)
            delta = self._sleb(cursor, end) if by_delta else 0
            info = self._sleb(cursor, end) if by_info else 0
            if has_addend and by_addend:
                addend += self._sleb(cursor, end)
            elif not has_addend:
                addend = 0
            if group <= 0:
                raise ValueError
            for _ in range(min(group, total - len(rows))):
                offset += delta if by_delta else self._sleb(cursor, end)
                if not by_info:
                    info = self._sleb(cursor, end)
                if has_addend and not by_addend:
                    addend += self._sleb(cursor, end)
                info &= mask
                sym, r_type = (
                    (info >> 32, info & 0xFFFFFFFF) if self.is_64 else (info >> 8, info & 0xFF)
                )
                if self.e_machine == 8:
                    r_type &= 0xFF  # MIPS64는 종류 셋을 한데 적는다. 첫째가 맨 아래 바이트이다
                rows.append((offset & mask, sym, r_type, addend if rela else None))
        return rows

    def _dynamic_relocations(self) -> None:
        dyn = dict(self.dynamic)
        rows: list[tuple[int, int, int, int | None]] = []
        tables = (
            (_DT_REL, _DT_RELSZ, False, self._table),
            (_DT_RELA, _DT_RELASZ, True, self._table),
            (_DT_ANDROID_REL, _DT_ANDROID_RELSZ, False, self._android_packed),
            (_DT_ANDROID_RELA, _DT_ANDROID_RELASZ, True, self._android_packed),
        )
        for where, size, rela, reader in tables:
            if where in dyn and dyn.get(size):
                rows += self._guarded(reader, dyn[where], dyn[size], rela=rela)
        if _DT_JMPREL in dyn and dyn.get(_DT_PLTRELSZ):
            rela = dyn.get(_DT_PLTREL) == _DT_RELA
            rows += self._guarded(self._table, dyn[_DT_JMPREL], dyn[_DT_PLTRELSZ], rela=rela)
        relative, irelative, with_symbol = _POINTER_RELOCS[self.e_machine]
        for where, size in ((_DT_RELR, _DT_RELRSZ), (_DT_ANDROID_RELR, _DT_ANDROID_RELRSZ)):
            if where in dyn and dyn.get(size):
                for slot in self._guarded(self._relr, dyn[where], dyn[size]):
                    self._add_relative(slot, None, "relative")
        symbols = self.dynamic_symbols
        for slot, sym, r_type, addend in rows:
            if self.e_machine == 8 and r_type == _R_MIPS_REL32 and sym == 0:
                self._add_relative(slot, addend, "relative")
            elif r_type == relative and relative is not None:
                self._add_relative(slot, addend, "relative")
            elif r_type == irelative and irelative is not None:
                self._add_relative(slot, addend, "irelative")
            elif r_type in with_symbol and 0 < sym < len(symbols):
                symbol = symbols[sym]
                target = symbol.value if symbol.defined else None
                section = self._section_at(slot)
                self.pointer_relocs.append(
                    PointerReloc(
                        section=section.name if section else None,
                        offset=slot,
                        kind="symbol",
                        symbol=symbol.name,
                        target=target,
                        target_section=self._name_at(target),
                        executable=target is not None
                        and self._is_code(target)
                        and not self._is_code(slot),
                    )
                )
            else:
                self.other_relocs += 1

    def _guarded(self, read, *args, **options) -> list:
        """표 하나가 깨져도 다른 표는 읽는다."""
        try:
            return read(*args, **options)
        except _Short:
            self.problems.append("재배치: 표가 파일 밖에 있거나 잘려 있다")
        except (ValueError, IndexError, OverflowError):
            self.problems.append("재배치: 표에 읽을 수 없는 값이 있다")
        return []

    def _name_at(self, va: int | None) -> str | None:
        section = self._section_at(va) if va is not None else None
        return section.name if section else None

    def _add_relative(self, slot: int, addend: int | None, kind: str) -> None:
        if addend is None:  # 더할 값이 칸에 들어 있다
            try:
                target = self.d.word(self._offset_of(slot))
            except _Short:
                self.problems.append(f"재배치: 칸 {slot:#x}의 값을 파일에서 읽을 수 없다")
                return
        else:
            target = addend & ((1 << self.d.word_size * 8) - 1)
        if not self._is_code(target):
            self.data_relocs += 1
            if self.keep_data_pointers:
                self.data_pointers[slot] = target
            return
        section = self._section_at(slot)
        self.pointer_relocs.append(
            PointerReloc(
                section=section.name if section else None,
                offset=slot,
                kind=kind,
                target=target,
                target_section=self._name_at(target),
                executable=not self._is_code(slot),
            )
        )

    def _object_relocations(self) -> None:
        """재배치 가능 오브젝트. 실행 영역 밖의 섹션에 놓인 절대 주소 재배치만 남긴다."""
        _, _, with_symbol = _POINTER_RELOCS[self.e_machine]
        symbols = self.static_symbols
        for table in self.sections:
            if table.type not in (_SHT_REL, _SHT_RELA) or table.info >= len(self.sections):
                continue
            home = self.sections[table.info]
            rela = table.type == _SHT_RELA
            step = (3 if rela else 2) * self.d.word_size
            for index in range(_count(table.size, step)):
                at = table.offset + index * step
                try:
                    slot = self.d.word(at)
                    sym, r_type = self._split_info(at)
                    if (
                        home.executable
                        or not home.flags & _SHF_ALLOC  # 디버그 정보 따위. 실행 중에 없는 곳이다
                        or r_type not in with_symbol
                        or not sym < len(symbols)
                    ):
                        self.other_relocs += 1
                        continue
                    if rela:
                        addend = self.d.sword(at + 2 * self.d.word_size)
                    else:
                        addend = self.d.word(home.offset + slot)
                except _Short:
                    self.problems.append(f"{table.name}: 파일이 잘려 있어 끝까지 읽지 못했다")
                    break
                symbol = symbols[sym]
                target_section = None
                target = None
                if symbol.defined and symbol.shndx < min(len(self.sections), _SHN_LORESERVE):
                    target_section = self.sections[symbol.shndx]
                    target = symbol.value + addend
                self.pointer_relocs.append(
                    PointerReloc(
                        section=home.name,
                        offset=slot,
                        kind="symbol",
                        symbol=symbol.name or (target_section.name if target_section else None),
                        target=target,
                        target_section=target_section.name if target_section else None,
                        executable=bool(target_section and target_section.executable),
                    )
                )

    # ------------------------------------------------------------ 배열, 노트, 모듈 정보

    def _arrays(self) -> None:
        """초기화·종료 배열의 칸. 칸은 파일 안에 있는 만큼만 읽는다."""
        dyn = dict(self.dynamic)
        step = self.d.word_size
        by_slot = {(r.section, r.offset): r for r in self.pointer_relocs}
        by_address = {r.offset: r for r in self.pointer_relocs}
        kinds = (
            ("preinit", _SHT_PREINIT_ARRAY, _DT_PREINIT_ARRAY, _DT_PREINIT_ARRAYSZ),
            ("init", _SHT_INIT_ARRAY, _DT_INIT_ARRAY, _DT_INIT_ARRAYSZ),
            ("fini", _SHT_FINI_ARRAY, _DT_FINI_ARRAY, _DT_FINI_ARRAYSZ),
        )
        for array, sh_type, where, size in kinds:
            # (칸의 주소, 칸의 파일 오프셋, 재배치)를 차례로 낸다. 동적 정보가 있으면 그것을 따른다.
            if self.e_type != _ET_REL and where in dyn and dyn.get(size):
                spans = [(dyn[where], None, None, dyn[size])]
            else:
                spans = [
                    (s.addr, s.offset, s.name, s.size) for s in self.sections if s.type == sh_type
                ]
            for base, file_at, name, total in spans:
                for index in range(_count(total, step)):
                    offset = index * step
                    try:
                        at = self._offset_of(base + offset) if file_at is None else file_at + offset
                        value = self.d.word(at)
                    except _Short:
                        self.problems.append(
                            f"초기화·종료 배열: {array} 배열이 파일 밖으로 나가 "
                            f"{index}칸까지만 읽었다"
                        )
                        break
                    if self.e_type == _ET_REL:
                        reloc = by_slot.get((name, offset))
                        target = reloc.target if reloc else None
                        address = offset
                    else:
                        address = base + offset
                        reloc = by_address.get(address)
                        target = reloc.target if reloc else value
                    self.arrays.append(
                        ArraySlot(array, address, target, reloc.symbol if reloc else None)
                    )

    def _notes(self, offset: int, size: int, align: int) -> None:
        """노트 영역 하나를 읽는다. 같은 노트를 섹션과 세그먼트로 두 번 만나도 한 번만 적는다."""
        pad = 8 if align == 8 else 4
        end = min(offset + size, len(self.d.data))
        while offset + 12 <= end and len(self.notes) < _MAX_NOTES:
            namesz, descsz, n_type = self.d.unpack("III", offset)
            name_at = offset + 12
            # 채움은 노트의 처음부터 센 위치에 건다. 8바이트 정렬의 노트에서 둘이 달라진다.
            desc_at = offset + (12 + namesz + pad - 1) // pad * pad
            if desc_at + descsz > end:
                return
            owner = self.d.data[name_at : name_at + namesz].rstrip(b"\x00")
            desc = self.d.data[desc_at : desc_at + descsz]
            self.notes.setdefault(offset, Note(owner.decode("utf-8", "replace"), n_type, desc))
            if self.build_id is None and n_type == _NT_GNU_BUILD_ID and owner == b"GNU":
                self.build_id = desc.hex()
            offset += (desc_at - offset + descsz + pad - 1) // pad * pad

    def _all_notes(self) -> None:
        for section in self.sections:
            if section.type == _SHT_NOTE:
                self._notes(section.offset, section.size, section.align)
        for segment in self.segments:
            if segment.type == _PT_NOTE:
                self._notes(segment.offset, segment.filesz, segment.align)

    def _modinfo(self) -> None:
        section = self._section(".modinfo")
        if section is None or section.type == _SHT_NOBITS:
            return
        self.modinfo = []
        for raw in self.d.slice(section.offset, section.size).split(b"\x00"):
            if not raw:
                continue
            key, _, value = raw.decode("utf-8", errors="replace").partition("=")
            self.modinfo.append((key, value))


def parse_elf(data: bytes) -> ElfInfo | None:
    """ELF가 아니면 None을 돌려준다. 깨진 ELF는 읽은 데까지 돌려준다."""
    if len(data) < 20 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
        return None
    return _Parser(data).run()


def read_elf(path: Path) -> ElfInfo | None:
    """ELF가 아니거나 읽을 수 없으면 None을 돌려준다."""
    return parse_elf(Path(path).read_bytes())


def read_data_pointers(path: Path) -> dict[int, int]:
    """재배치가 채우는 칸 가운데 데이터를 가리키는 것. 칸의 주소 → 가리키는 주소.

    `ElfInfo`에는 수만 있다. 문자열을 가리키는 칸으로 표의 꼴(JNI 등록 표)을 알아볼 때 쓴다.
    """
    data = Path(path).read_bytes()
    if len(data) < 20 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
        return {}
    parser = _Parser(data)
    parser.keep_data_pointers = True
    parser.run()
    return parser.data_pointers
