"""시험에서 함께 쓰는 도우미."""

from __future__ import annotations

import struct

from sat.models.records import (
    CodeKind,
    Location,
    Origin,
    PrimitiveSide,
    ReviewUnit,
    UnitKind,
    sha256_text,
)
from sat.orchestrator.queue import WorkUnit


def make_unit(n: int, lines: int = 10, **overrides) -> ReviewUnit:
    fields = dict(
        id=f"U-{n:06d}",
        kind=UnitKind.METHOD,
        code_kind=CodeKind.JAVA,
        bundle_path=f"extracted/src/a/A{n}.java",
        line_start=1,
        line_end=lines,
        symbol=f"La/A{n};->run()V",
        container_path="classes.dex",
        line_count=lines,
    )
    fields.update(overrides)
    return ReviewUnit(**fields)


def make_location(snippet: str = "return input;", **overrides) -> Location:
    fields = dict(
        bundle_path="extracted/src/a/A1.java",
        line_start=3,
        line_end=3,
        symbol="La/A1;->run()V",
        container_path="classes.dex",
        snippet=snippet,
        snippet_sha256=sha256_text(snippet),
    )
    fields.update(overrides)
    return Location(**fields)


def finding_fields(**overrides) -> dict:
    fields = dict(
        id="F-000001",
        kind="부실 코드",
        category="입력 검증",
        location=[make_location()],
        rationale="외부 입력을 검증 없이 돌려준다.",
        precondition=PrimitiveSide(tag="기타", text="딥링크 파라미터를 통제한다"),
        capability=PrimitiveSide(tag="임의의 URL을 WebView에 로드한다", text="임의 URL 로드"),
        verified=["입력이 그대로 반환됨"],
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
