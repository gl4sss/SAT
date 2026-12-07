"""시험에서 함께 쓰는 도우미."""

from __future__ import annotations

import struct

from sat.models.records import (
    CodeKind,
    Location,
    NativeLocation,
    Origin,
    PrimitiveSide,
    ReviewUnit,
    SourceKind,
    UnitKind,
    sha256_text,
)
from sat.orchestrator.queue import WorkUnit

LIBRARY = "lib/libdemo.so"
SHA = "ab" * 32


def make_native(n: int = 1, size: int = 0x40, **overrides) -> NativeLocation:
    fields = dict(
        library=LIBRARY,
        virtual_address=0x1000 * n,
        file_offset=0x1000 * n,
        binary_sha256=SHA,
        size=size,
        asm_path=f"extracted/native/demo/asm/part-{n:04d}.s",
        asm_line_start=1,
        asm_line_end=8,
        source_kind=SourceKind.PSEUDO,
    )
    fields.update(overrides)
    return NativeLocation(**fields)


def make_unit(n: int, lines: int = 10, **overrides) -> ReviewUnit:
    fields = dict(
        id=f"U-{n:06d}",
        kind=UnitKind.NATIVE_FUNCTION,
        code_kind=CodeKind.NATIVE,
        bundle_path=f"extracted/native/demo/pseudo/part-{n:04d}.c",
        line_start=1,
        line_end=lines,
        symbol=f"sub_{0x1000 * n:X}",
        container_path=LIBRARY,
        line_count=lines,
        native=make_native(n),
    )
    fields.update(overrides)
    return ReviewUnit(**fields)


def make_location(snippet: str = "return input;", **overrides) -> Location:
    fields = dict(
        bundle_path="extracted/native/demo/pseudo/part-0001.c",
        line_start=3,
        line_end=3,
        symbol="sub_1000",
        container_path=LIBRARY,
        snippet=snippet,
        snippet_sha256=sha256_text(snippet),
        native=make_native(1),
    )
    fields.update(overrides)
    return Location(**fields)


def finding_fields(**overrides) -> dict:
    fields = dict(
        id="F-000001",
        kind="부실 코드",
        category="길이 검사 누락",
        location=[make_location()],
        rationale="외부 입력의 길이를 검사하지 않고 복사한다.",
        precondition=PrimitiveSide(tag="길이나 개수를 통제한다", text="머리의 길이 필드를 정한다"),
        capability=PrimitiveSide(tag="범위를 벗어나 쓴다", text="버퍼의 끝을 넘어 쓴다"),
        verified=["길이를 검사하는 코드가 없음"],
        unverified=[],
        origin=Origin(stage="S2", run_id="run-1"),
    )
    fields.update(overrides)
    return fields


def work_units(count: int, stage: str = "S2") -> list[WorkUnit]:
    return [
        WorkUnit(id=f"{stage}-{i:06d}", stage=stage, kind="review", payload={"n": i})
        for i in range(1, count + 1)
    ]


def make_elf(symbols: list[str], machine: int = 0xB7) -> bytes:
    """내보낸 함수 이름만 든 최소한의 64비트 ELF."""
    strtab = b"\x00" + b"".join(s.encode() + b"\x00" for s in symbols)
    syms = b"\x00" * 24
    offset = 1
    for symbol in symbols:
        syms += struct.pack("<IBBHQQ", offset, 0x12, 0, 1, 0x1000, 4)
        offset += len(symbol) + 1
    str_off = 64
    sym_off = str_off + len(strtab)
    shoff = sym_off + len(syms)

    def section(sh_type: int, off: int, size: int, link: int, entsize: int) -> bytes:
        return struct.pack("<IIQQQQIIQQ", 0, sh_type, 0, 0, off, size, link, 0, 8, entsize)

    sections = (
        section(0, 0, 0, 0, 0)
        + section(3, str_off, len(strtab), 0, 0)
        + section(11, sym_off, len(syms), 1, 24)
    )
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    fields = (3, machine, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 3, 0)
    header = ident + struct.pack("<HHIQQQIHHHHHH", *fields)
    return header + strtab + syms + sections
