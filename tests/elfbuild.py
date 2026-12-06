"""시험용 ELF와 `ar` 아카이브를 바이트로 조립한다. 도구를 쓰지 않고, 만든 것을 실행하지 않는다.

배치는 단순하다. 머리와 세그먼트 표 뒤에 섹션의 내용을 차례로 놓고, 파일 전체를 가상 주소 0에
그대로 올리는 `PT_LOAD` 하나를 둔다. 그래서 메모리에 놓이는 섹션의 가상 주소는 파일 오프셋과
같다.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

ET_REL, ET_EXEC, ET_DYN, ET_CORE = 1, 2, 3, 4
EM_386, EM_MIPS, EM_ARM, EM_X86_64, EM_AARCH64, EM_RISCV = 3, 8, 40, 62, 183, 243
PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_NOTE = 1, 2, 3, 4
SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_RELA, SHT_HASH, SHT_DYNAMIC = 1, 2, 3, 4, 5, 6
SHT_NOTE, SHT_NOBITS, SHT_REL, SHT_DYNSYM = 7, 8, 9, 11
SHT_INIT_ARRAY, SHT_FINI_ARRAY = 14, 15
SHF_WRITE, SHF_ALLOC, SHF_EXEC = 1, 2, 4
DT_NEEDED, DT_PLTRELSZ, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_RELA, DT_RELASZ = 1, 2, 4, 5, 6, 7, 8
DT_STRSZ, DT_INIT, DT_FINI, DT_SONAME, DT_RPATH, DT_REL, DT_RELSZ = 10, 12, 13, 14, 15, 17, 18
DT_PLTREL, DT_JMPREL, DT_INIT_ARRAY, DT_FINI_ARRAY = 20, 23, 25, 26
DT_INIT_ARRAYSZ, DT_FINI_ARRAYSZ, DT_RUNPATH, DT_RELRSZ, DT_RELR = 27, 28, 29, 35, 36
DT_ANDROID_RELA, DT_ANDROID_RELASZ = 0x60000011, 0x60000012
DT_GNU_HASH, DT_FLAGS_1, DT_MIPS_SYMTABNO = 0x6FFFFEF5, 0x6FFFFFFB, 0x70000011
DF_1_PIE = 0x08000000
STB_LOCAL, STB_GLOBAL, STB_WEAK = 0, 1, 2
STT_NOTYPE, STT_OBJECT, STT_FUNC, STT_SECTION = 0, 1, 2, 3


@dataclass
class _Section:
    name: str
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int | str
    info: int | str
    entsize: int


class ElfBuilder:
    def __init__(
        self,
        *,
        machine: int = EM_AARCH64,
        bits: int = 64,
        big: bool = False,
        e_type: int = ET_DYN,
        segments: int = 8,
    ) -> None:
        self.machine, self.bits, self.big, self.e_type = machine, bits, big, e_type
        self.order = ">" if big else "<"
        self.word = "Q" if bits == 64 else "I"
        self.word_size = bits // 8
        self.ehsize = 64 if bits == 64 else 52
        self.phentsize = 56 if bits == 64 else 32
        self.body = bytearray(self.ehsize + segments * self.phentsize)
        self._reserved = segments
        self.sections: list[_Section] = [_Section("", 0, 0, 0, 0, 0, 0, 0, 0)]
        self.segments: list[tuple] = []
        self.entry = 0
        self.e_flags = 0
        self.strings: dict[str, int] = {}  # `shared_object`가 채운다: 동적 문자열의 위치
        self.dyn: list[tuple[int, int]] = []  # `shared_object`가 채운다: 동적 정보의 항목

    # ------------------------------------------------------------ 값 싸기

    def pack(self, fmt: str, *values: int) -> bytes:
        return struct.pack(self.order + fmt, *values)

    def words(self, *values: int) -> bytes:
        mask = (1 << self.bits) - 1
        return b"".join(self.pack(self.word, value & mask) for value in values)

    def symbol(
        self,
        name: int,
        value: int = 0,
        size: int = 0,
        *,
        bind: int = STB_GLOBAL,
        type: int = STT_FUNC,
        shndx: int = 1,
        other: int = 0,
    ) -> bytes:
        info = bind << 4 | type
        if self.bits == 64:
            return self.pack("IBBHQQ", name, info, other, shndx, value, size)
        return self.pack("IIIBBH", name, value, size, info, other, shndx)

    def rel(self, offset: int, sym: int, r_type: int, addend: int | None = None) -> bytes:
        """재배치 항목 하나. `addend`를 주면 RELA이다."""
        if self.bits == 32:
            out = self.pack("II", offset, sym << 8 | r_type)
            return out if addend is None else out + self.pack("i", addend)
        if self.machine == EM_MIPS:
            # MIPS64는 r_info를 필드의 나열로 적는다: 심볼(4), ssym, type3, type2, type.
            out = self.pack("QI", offset, sym) + bytes([0, 0, 0, r_type])
        else:
            out = self.pack("QQ", offset, sym << 32 | r_type)
        return out if addend is None else out + self.pack("q", addend)

    # ------------------------------------------------------------ 섹션과 세그먼트

    def add(
        self,
        name: str,
        sh_type: int,
        data: bytes = b"",
        *,
        flags: int = 0,
        link: int | str = 0,
        info: int | str = 0,
        entsize: int = 0,
        size: int | None = None,
    ) -> _Section:
        """섹션을 더한다. 메모리에 놓이는 섹션의 주소는 파일 오프셋과 같다."""
        while len(self.body) % 8:
            self.body.append(0)
        offset = len(self.body)
        self.body += data
        placed = bool(flags & SHF_ALLOC) and self.e_type != ET_REL
        section = _Section(
            name,
            sh_type,
            flags,
            offset if placed else 0,
            offset,
            len(data) if size is None else size,
            link,
            info,
            entsize,
        )
        self.sections.append(section)
        return section

    def index(self, name: str) -> int:
        return next(i for i, s in enumerate(self.sections) if s.name == name)

    def get(self, name: str) -> _Section:
        return self.sections[self.index(name)]

    def strtab(self, name: str, strings: list[str], *, flags: int = 0) -> dict[str, int]:
        """문자열 표를 더하고, 문자열마다의 위치를 돌려준다."""
        data = bytearray(b"\x00")
        at = {}
        for text in strings:
            at[text] = len(data)
            data += text.encode() + b"\x00"
        self.add(name, SHT_STRTAB, bytes(data), flags=flags)
        return at

    def segment(
        self,
        p_type: int,
        offset: int,
        size: int,
        *,
        flags: int = 4,
        vaddr: int | None = None,
        align: int = 4,
        memsz: int | None = None,
    ) -> None:
        assert len(self.segments) < self._reserved
        self.segments.append(
            (p_type, flags, offset, offset if vaddr is None else vaddr, size, align, memsz)
        )

    def dynamic(self, entries: list[tuple[int, int]]) -> _Section:
        data = b"".join(self.words(tag, value) for tag, value in [*entries, (0, 0)])
        section = self.add(
            ".dynamic", SHT_DYNAMIC, data, flags=SHF_ALLOC | SHF_WRITE, entsize=2 * self.word_size
        )
        self.segment(PT_DYNAMIC, section.offset, len(data), flags=6)
        return section

    def note(self, name: str, n_type: int, desc: bytes, owner: bytes = b"GNU\x00") -> _Section:
        pad = (4 - len(desc) % 4) % 4
        data = self.pack("III", len(owner), len(desc), n_type) + owner + desc + b"\x00" * pad
        return self.add(name, SHT_NOTE, data, flags=SHF_ALLOC)

    # ------------------------------------------------------------ 조립

    def build(self, *, section_table: bool = True, load: bool = True) -> bytes:
        """파일의 바이트. 빌더의 상태를 바꾸지 않으므로 옵션을 달리해 여러 번 부를 수 있다."""
        body = bytearray(self.body)
        segments = list(self.segments)
        if load and self.e_type != ET_REL:
            # 파일 전체를 주소 0부터 그대로 올린다. 실행 섹션이 놓인 구간만 실행 가능하다.
            code = [s for s in self.sections if s.flags & SHF_EXEC and s.flags & SHF_ALLOC]
            if code:
                start = min(s.offset for s in code)
                end = max(s.offset + s.size for s in code)
                pieces = [(4, 0, start), (5, start, end - start), (6, end, len(body) - end)]
            else:
                pieces = [(4, 0, len(body))]
            loads = [
                (PT_LOAD, flags, at, at, size, 0x1000, None) for flags, at, size in pieces if size
            ]
            segments[:0] = loads
            assert len(segments) <= self._reserved
        names = bytearray(b"\x00")
        name_at = []
        sections = list(self.sections)
        if section_table:
            sections.append(_Section(".shstrtab", SHT_STRTAB, 0, 0, 0, 0, 0, 0, 0))
        for section in sections:
            name_at.append(len(names) if section.name else 0)
            if section.name:
                names += section.name.encode() + b"\x00"
        shoff = shnum = shstrndx = 0
        if section_table:
            sections[-1].offset, sections[-1].size = len(body), len(names)
            body += names
            while len(body) % 8:
                body.append(0)
            shoff, shnum, shstrndx = len(body), len(sections), len(sections) - 1

            def ref(value: int | str) -> int:
                return value if isinstance(value, int) else self.index(value)

            for at, s in zip(name_at, sections, strict=True):
                if self.bits == 64:
                    body += self.pack(
                        "IIQQQQIIQQ", at, s.type, s.flags, s.addr, s.offset, s.size,
                        ref(s.link), ref(s.info), 8, s.entsize,
                    )  # fmt: skip
                else:
                    body += self.pack(
                        "IIIIIIIIII", at, s.type, s.flags, s.addr, s.offset, s.size,
                        ref(s.link), ref(s.info), 4, s.entsize,
                    )  # fmt: skip
        phoff = self.ehsize if segments else 0
        for number, (p_type, flags, offset, vaddr, size, align, memsz) in enumerate(segments):
            at = self.ehsize + number * self.phentsize
            mem = size if memsz is None else memsz
            if self.bits == 64:
                raw = self.pack("IIQQQQQQ", p_type, flags, offset, vaddr, vaddr, size, mem, align)
            else:
                raw = self.pack("IIIIIIII", p_type, offset, vaddr, vaddr, size, mem, flags, align)
            body[at : at + self.phentsize] = raw
        ident = b"\x7fELF" + bytes([2 if self.bits == 64 else 1, 2 if self.big else 1, 1, 0])
        head = ident + b"\x00" * 8 + self.pack("HHI", self.e_type, self.machine, 1)
        head += self.words(self.entry, phoff, shoff)
        head += self.pack(
            "IHHHHHH",
            self.e_flags,
            self.ehsize,
            self.phentsize,
            len(segments),
            64 if self.bits == 64 else 40,
            shnum,
            shstrndx,
        )
        body[: len(head)] = head
        return bytes(body)


def sysv_hash(builder: ElfBuilder, count: int) -> bytes:
    """심볼의 수(nchain)만 맞는 SysV 해시 표."""
    return builder.pack("II", 1, count) + builder.pack("I", 0) * (1 + count)


def gnu_hash(builder: ElfBuilder, count: int, symoffset: int = 1) -> bytes:
    """심볼의 수만 맞는 GNU 해시 표. 버킷 하나에 모든 심볼을 건다."""
    head = builder.pack("IIII", 1, symoffset, 1, 0) + builder.words(0)
    if count <= symoffset:
        return head + builder.pack("I", 0)
    chain = [2] * (count - symoffset - 1) + [3]  # 마지막 항목만 맨 아래 비트가 1이다
    return head + builder.pack("I", symoffset) + b"".join(builder.pack("I", c) for c in chain)


def shared_object(
    *,
    machine: int = EM_AARCH64,
    bits: int = 64,
    big: bool = False,
    exports: tuple[str, ...] = ("run",),
    imports: tuple[str, ...] = ("read",),
    needed: tuple[str, ...] = ("libc.so",),
    soname: str | None = "libdemo.so",
    extra_dynamic: tuple[tuple[int, int], ...] = (),
    hash_style: str = "sysv",
    static_symbols: bool = True,
    code: bytes = b"\x00" * 64,
) -> ElfBuilder:
    """동적 심볼과 코드, 데이터 섹션이 든 공유 객체의 뼈대. `.dynamic`은 부르는 쪽이 닫는다."""
    b = ElfBuilder(machine=machine, bits=bits, big=big, e_type=ET_DYN)
    text = b.add(".text", SHT_PROGBITS, code, flags=SHF_ALLOC | SHF_EXEC)
    b.add(".data", SHT_PROGBITS, b"\x00" * 64, flags=SHF_ALLOC | SHF_WRITE)
    names = [*imports, *exports, *needed, *([soname] if soname else []), "/opt/lib"]
    at = b.strtab(".dynstr", names, flags=SHF_ALLOC)
    syms = b.symbol(0, type=STT_NOTYPE, bind=STB_LOCAL, shndx=0)
    for name in imports:
        syms += b.symbol(at[name], shndx=0)
    for number, name in enumerate(exports):
        syms += b.symbol(at[name], text.addr + 8 * number, 8, shndx=b.index(".text"))
    count = 1 + len(imports) + len(exports)
    entsize = 24 if bits == 64 else 16
    b.add(".dynsym", SHT_DYNSYM, syms, flags=SHF_ALLOC, link=".dynstr", info=1, entsize=entsize)
    b.strings = at
    b.dyn = [(DT_NEEDED, at[name]) for name in needed]
    if soname:
        b.dyn.append((DT_SONAME, at[soname]))
    b.dyn += [
        (DT_SYMTAB, b.get(".dynsym").addr),
        (DT_STRTAB, b.get(".dynstr").addr),
        (DT_STRSZ, b.get(".dynstr").size),
    ]
    if hash_style == "sysv":
        table = b.add(".hash", SHT_HASH, sysv_hash(b, count), flags=SHF_ALLOC, link=".dynsym")
        b.dyn.append((DT_HASH, table.addr))
    elif hash_style == "gnu":
        table = b.add(".gnu.hash", 0x6FFFFFF6, gnu_hash(b, count), flags=SHF_ALLOC)
        b.dyn.append((DT_GNU_HASH, table.addr))
    elif hash_style == "mips":
        b.dyn.append((DT_MIPS_SYMTABNO, count))
    b.dyn += list(extra_dynamic)
    if static_symbols:
        sat = b.strtab(".strtab", ["helper", *exports])
        local = b.symbol(0, type=STT_NOTYPE, bind=STB_LOCAL, shndx=0)
        local += b.symbol(sat["helper"], text.addr + 32, 8, bind=STB_LOCAL, shndx=b.index(".text"))
        b.add(".symtab", SHT_SYMTAB, local, link=".strtab", info=2, entsize=entsize)
    return b


def ar_member(name: bytes, data: bytes, *, size: int | None = None) -> bytes:
    """`ar` 구성원 하나. 이름은 16바이트 칸에 그대로 넣는다."""
    head = name.ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6) + b"644".ljust(8)
    head += str(len(data) if size is None else size).encode().ljust(10) + b"`\n"
    return head + data + (b"\n" if len(data) % 2 else b"")
