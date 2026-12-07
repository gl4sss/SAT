"""대상 바이너리의 추출 (EXT-05, EXT-07, EXT-12, EXT-18, EXT-19, EXT-21, EXT-24, EXT-26, EVD-03).

IDA를 화면 없이 네트워크가 막힌 상태로 띄워 대상 바이너리마다 내보내기 기록을 만들고
(`idaexport.py`), 그 기록을 증적 묶음의 파일과 검토 단위로 바꾼다. 대상은 `targets.py`가 정한
대상 바이너리뿐이다. 디컴파일에는 시간이 오래 걸리므로 시작하기 전에 목록을 보이고 사용자의
진행 확인을 받는다. 내보내기 기록은 대상 바이너리 단위로 캐시에 남아, 중단 뒤에 다시
실행하면 끝난 대상은 건너뛰고 하던 대상은 이어서 한다.

대상 바이너리 하나의 산출물은 `extracted/native/<해시 앞 16자>-<이름>/` 아래에 둔다.

    pseudo/part-0001.c          의사코드. 함수마다 머리 주석을 붙여 이어 쓴다
    pseudo/part-0001.lines.tsv  의사코드의 줄 → 그 줄이 나온 명령의 주소
    asm/part-0001.s             디스어셈블리. 명령마다 주소가 붙는다
    data/part-0001.txt          함수 포인터 표와 초기화·종료 배열 (데이터 단위의 원문)
    index/                      보조 인덱스 (함수 목록, 문자열, 심볼, 상호 참조, 타입 따위)

검토 단위는 셋이다. 디컴파일된 함수는 의사코드가 원문이다. 디컴파일에 실패했거나 시간 상한을
넘긴 함수는 디스어셈블리가 원문이다(`디스어셈블리 대체`). 포인터 표는 데이터 단위이다.
디스어셈블리도 얻지 못한 함수는 `검토 불가`로 등록한다. 어느 경우에도 함수를 조용히 빼지
않는다.
"""

from __future__ import annotations

import bisect
import glob
import hashlib
import json
import os
import re
import unicodedata
from collections import Counter
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import IO

from sat.extract.base import (
    EXTRACTED_DIR,
    Artifact,
    ExtractContext,
    ExtractionResult,
    FileEntry,
    RequestDraft,
    UnitDraft,
    make_read_only,
    sha256_file,
    write_artifact,
)
from sat.extract.elf import ElfInfo, ElfKind, read_elf
from sat.extract.idaexport import (
    EXPORT_FILE,
    FORMAT_VERSION,
    ExportError,
    ExportJob,
    ExportOutcome,
    iter_functions,
    read_header,
    read_tables,
    run_export,
)
from sat.extract.sandbox import network_block_available
from sat.extract.targets import describe
from sat.models.records import (
    FLAG_AUTO_NAME,
    FLAG_LIBRARY,
    FLAG_SWITCH_ON_TABLE,
    FLAG_THUNK,
    FLAG_WARNED,
    CodeKind,
    NativeLocation,
    RequestType,
    Scope,
    SourceKind,
    UnitKind,
)
from sat.userreq.requests import OPTION_EXEMPT, OPTION_PROCEED, OPTION_RETRY, OPTION_STOP

NATIVE_DIR = f"{EXTRACTED_DIR}/native"
LIBRARIES_JSON = f"{NATIVE_DIR}/libraries.json"

# 산출물 파일 하나의 최대 줄 수. 함수 경계에서만 나눈다.
SHARD_MAX_LINES = 5000

# 바이너리 목록(`libraries.json`)의 분류. 구성요소의 식별은 뒤의 단계가 한다 (SCP-01).
CLASS_OWN = "자체 코드"
CLASS_THIRD_PARTY = "서드파티"

# 사용자가 이름표를 두는 곳. `<프로젝트>/symbols/<대상 파일 이름>.names.json`.
SYMBOLS_DIR = "symbols"
NAMES_SUFFIX = ".names.json"

# 디컴파일 상태 → 디스어셈블리로 대체한 사유.
_FALLBACK_REASONS = {
    "failed": "디컴파일 실패",
    "timeout": "시간 상한 초과",
    "no-decompiler": "이 아키텍처의 디컴파일러 없음",
}
_ARRAY_TITLES = {
    "init": ("초기화 배열", "init_array"),
    "fini": ("종료 배열", "fini_array"),
    "preinit": ("초기화 이전 배열", "preinit_array"),
}
_TABLE_TITLE = ("함수 포인터 표", "table")
# 데이터 단위마다 칸과 그 칸이 가리키는 함수를 적은 보조 인덱스. 호출 그래프가 읽는다.
DATA_UNITS_FILE = "data_units.json"
FUNCTIONS_INDEX = "functions.jsonl"

Placement = tuple[str, int, int]  # 파일, 시작 줄, 끝 줄


def safe_name(name: str) -> str:
    """경로에 쓸 수 있게 고른 이름. 구분은 앞에 붙는 해시가 한다 (EXT-26)."""
    plain = unicodedata.normalize("NFC", name)
    return re.sub(r"[^0-9A-Za-z._-]", "_", plain)[:80] or "binary"


def target_dir(sha256: str, name: str) -> str:
    return f"{NATIVE_DIR}/{sha256[:16]}-{safe_name(name)}"


# 디컴파일러가 지은 이름 가운데 `sub_…` 말고도 함수가 무엇인지 알려 주지 않는 것 (빈 함수 따위).
# 이런 이름을 남아 있는 이름으로 치면, 어디서나 불리는 빈 함수 하나가 자체 코드로 보여 그것을
# 부르는 구성요소의 함수가 모두 무리에서 빠진다 (SCP-11).
_TOOL_MADE_NAME = re.compile(r"^(?:j_)*(?:nullsub|unknown_libname)_\d+$")


@dataclass
class Library:
    """대상 바이너리 하나."""

    entry: FileEntry
    name: str
    info: ElfInfo | None = None
    names_file: Path | None = None

    @property
    def abi(self) -> str:
        return self.info.machine if self.info is not None else ""

    @property
    def summary(self) -> str:
        return describe(self.info) if self.info is not None else "ELF를 읽지 못함"

    @property
    def directory(self) -> str:
        return target_dir(self.entry.sha256, self.name)

    @property
    def relocatable(self) -> bool:
        """주소가 정해지지 않은 파일인지. 그러면 가상 주소는 IDA가 지어낸 것이다."""
        return bool(self.info and self.info.kind in (ElfKind.RELOCATABLE, ElfKind.KERNEL_MODULE))

    @property
    def pointer_hints(self) -> tuple[tuple[int, int], ...]:
        """재배치가 알려 주는 (칸의 주소, 가리키는 실행 주소). 함수 포인터 표의 근거이다."""
        if self.info is None or self.relocatable:
            return ()  # 내보내기 스크립트가 데이터를 훑어 찾는다.
        return tuple(
            sorted(
                (reloc.offset, reloc.target)
                for reloc in self.info.code_pointers
                if reloc.kind != "symbol" and reloc.target is not None
            )
        )


def scope_digest(libraries: list[Library]) -> str:
    rows = [f"format:{FORMAT_VERSION}"]
    rows += [f"{lib.entry.container_path}:{lib.entry.sha256}" for lib in libraries]
    return hashlib.sha256("\n".join(rows).encode()).hexdigest()[:16]


def hidden_warnings() -> frozenset[int]:
    """머리 주석에 싣지 않는 디컴파일러 경고의 번호."""
    source = resources.files("sat.resources.native").joinpath("hidden_warnings.json")
    return frozenset(int(number) for number in json.loads(source.read_text("utf-8"))["hidden"])


# ---------------------------------------------------------------- 산출물 쓰기


@contextmanager
def stream_artifact(path: Path) -> Iterator[IO[str]]:
    """큰 산출물을 한 줄씩 쓴다. 같은 내용이 이미 있으면 그대로 둔다 (EXT-10)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    with open(temporary, "w", encoding="utf-8") as handle:
        yield handle
    if path.exists():
        if sha256_file(path) == sha256_file(temporary):
            temporary.unlink()
            return
        os.chmod(path, 0o644)
    os.replace(temporary, path)
    make_read_only(path)


class _Shards:
    """블록을 받아 줄 수가 넘지 않게 파일로 나누어 쓴다. 블록 가운데에서는 나누지 않는다."""

    def __init__(self, evidence: Path, directory: str, suffix: str, side_suffix: str = "") -> None:
        self.evidence = evidence
        self.directory = directory
        self.suffix = suffix
        self.side_suffix = side_suffix
        self.number = 1
        self.lines: list[str] = []
        self.side: list[str] = []
        self.written: list[str] = []

    def _path(self, suffix: str) -> str:
        return f"{self.directory}/part-{self.number:04d}{suffix}"

    def add(self, block: list[str]) -> Placement:
        """블록을 싣고 놓인 자리를 준다. 블록 뒤에 빈 줄 하나를 둔다."""
        if self.lines and len(self.lines) + len(block) > SHARD_MAX_LINES:
            self.flush()
        start = len(self.lines) + 1
        self.lines += block
        end = len(self.lines)
        self.lines.append("")
        return self._path(self.suffix), start, end

    def note(self, rows: list[str]) -> None:
        """방금 실은 블록에 딸린 곁 파일의 줄을 싣는다."""
        self.side += rows

    def flush(self) -> None:
        if not self.lines:
            return
        path = self._path(self.suffix)
        write_artifact(self.evidence / path, ("\n".join(self.lines) + "\n").encode("utf-8"))
        self.written.append(path)
        if self.side_suffix:
            side = self._path(self.side_suffix)
            write_artifact(self.evidence / side, "".join(f"{row}\n" for row in self.side).encode())
            self.written.append(side)
        self.number += 1
        self.lines, self.side = [], []


def _cell(value: object) -> str:
    """표의 칸 하나. 주소는 16진수로, 글은 JSON 문자열로 적어 탭과 줄 바꿈이 칸을 깨지 않게 한다."""
    if value is None:
        return ""
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    return f"{value:#x}"


def _tsv(path: Path, header: list[str], rows: Iterable[list[object]]) -> None:
    with stream_artifact(path) as out:
        out.write("\t".join(header) + "\n")
        for row in rows:
            out.write("\t".join(_cell(value) for value in row) + "\n")


# ---------------------------------------------------------------- 단위 만들기


@dataclass
class TargetBuild:
    """대상 바이너리 하나를 증적 묶음의 파일과 검토 단위로 바꾼 결과."""

    units: list[UnitDraft] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    header: dict = field(default_factory=dict)
    functions: int = 0
    pseudo: int = 0
    fallback: Counter[str] = field(default_factory=Counter)  # 사유 → 수
    unreviewable: int = 0
    no_body: int = 0  # 파일에 본문이 없어 단위로 만들지 않은 함수
    data_units: int = 0
    slots: int = 0
    slots_without_file: int = 0
    warned: int = 0  # 머리 주석에 경고를 실은 함수
    coverage: list[dict] = field(default_factory=list)


def _function_title(record: dict, display: str) -> str:
    return (
        f"==== {display} | va {record['va']:#x} | file offset {record['file_offset']:#x} | "
        f"size {record['size']} ===="
    )


def build_target(evidence: Path, export_dir: Path, lib: Library) -> TargetBuild:
    """내보내기 기록을 읽어 산출물을 쓰고 검토 단위 초안을 만든다.

    함수 기록을 하나씩 읽어 바로 쓴다. 기록 전체를 메모리에 올리지 않는다.
    """
    base = lib.directory
    build = TargetBuild(header=read_header(export_dir))
    hidden = hidden_warnings()
    pseudo = _Shards(evidence, f"{base}/pseudo", ".c", ".lines.tsv")
    asm = _Shards(evidence, f"{base}/asm", ".s")
    names: dict[int, str] = {}
    xrefs: list[tuple] = []
    index = evidence / base / "index"

    def location(record: dict, asm_at: Placement, kind: SourceKind) -> NativeLocation:
        return NativeLocation(
            library=lib.entry.inner_path,
            virtual_address=record["va"],
            file_offset=record["file_offset"],
            binary_sha256=lib.entry.sha256,
            size=record["size"],
            section=record.get("segment"),
            section_offset=record.get("section_offset"),
            mode=record.get("mode"),
            asm_path=asm_at[0],
            asm_line_start=asm_at[1],
            asm_line_end=asm_at[2],
            source_kind=kind,
        )

    # 표는 함수보다 먼저 읽는다. switch의 표가 포인터 칸과 겹치는 함수를 가리는 데 쓴다.
    tables = read_tables(export_dir)
    slot_addresses = {slot["slot"] for slot in tables["pointer_slots"]}
    slot_owners = {slot["owner"] for slot in tables["pointer_slots"] if slot["state"] == "inside"}

    def flags_of(record: dict, shown: bool) -> list[str]:
        flags = []
        if record.get("thunk"):
            flags.append(FLAG_THUNK)
        if record.get("library"):
            flags.append(FLAG_LIBRARY)
        if shown:
            flags.append(FLAG_WARNED)
        # 디컴파일러가 함수 포인터 표를 switch로 보았을 수 있다. 의사코드의 인자가 어긋난다.
        if record["va"] in slot_owners or any(
            switch.get("table") in slot_addresses for switch in record.get("switches", ())
        ):
            flags.append(FLAG_SWITCH_ON_TABLE)
        if record.get("name_from") == "auto" or (
            record.get("name_from") == "label" and _TOOL_MADE_NAME.match(record.get("name") or "")
        ):
            flags.append(FLAG_AUTO_NAME)
        return flags

    with stream_artifact(index / "functions.jsonl") as listing:
        for record in iter_functions(export_dir):
            build.functions += 1
            display = record.get("full_name") or record["name"]
            symbol = f"{display}@{record['va']:#x}"
            names[record["va"]] = symbol
            status = record["decompile"]["status"]
            if record["file_offset"] < 0:
                # 파일에 본문이 없는 곳이다. 읽을 원문이 없으므로 단위로 만들지 않고 센다.
                build.no_body += 1
                listing.write(_listing_row(record, symbol, None, None) + "\n")
                continue

            head = [f"; {_function_title(record, display)}"]
            if status in _FALLBACK_REASONS:
                detail = record["decompile"].get("text")
                head.append(
                    f"; {_FALLBACK_REASONS[status]}{f' ({detail})' if detail else ''}. "
                    "이 디스어셈블리가 원문이다."
                )
            elif status == "no-function":
                head.append(
                    f"; 디스어셈블리 없음: {record['decompile'].get('text') or '사유 없음'}"
                )
            asm_at = asm.add(head + [f"{at:08X}  {text}" for at, _, text in record["asm"]])

            scope, why = Scope.IN_SCOPE, None
            shown = [w for w in record["warnings"] if w["id"] not in hidden]
            if status == "ok":
                block = [f"// {_function_title(record, display)}"]
                if record.get("signature"):
                    block.append(f"// 시그니처: {record['signature']}")
                block.append(f"// 디스어셈블리: {asm_at[0]}:{asm_at[1]}-{asm_at[2]}")
                for warning in shown:
                    where = f" (주소 {warning['ea']:#x})" if warning.get("ea") is not None else ""
                    block.append(f"// 디컴파일러 경고 [{warning['id']}]: {warning['text']}{where}")
                first = len(block)
                block += record["pseudo"]
                unit_at = pseudo.add(block)
                pseudo.note(
                    [
                        f"{unit_at[1] + first + n}\t{','.join(f'{ea:#x}' for ea in addresses)}"
                        for n, addresses in enumerate(record["pseudo_ea"])
                        if addresses
                    ]
                )
                build.pseudo += 1
                build.warned += bool(shown)
                kind = SourceKind.PSEUDO
            elif status in _FALLBACK_REASONS:
                build.fallback[_FALLBACK_REASONS[status]] += 1
                unit_at, kind = asm_at, SourceKind.ASM_FALLBACK
            else:
                # 디스어셈블리도 없다. 빠뜨리지 않고 검토 불가로 등록한다 (EXT-21).
                build.unreviewable += 1
                unit_at, kind, scope = asm_at, SourceKind.ASM_FALLBACK, Scope.UNREVIEWABLE
                why = f"디스어셈블리를 얻지 못함: {record['decompile'].get('text')}"

            build.units.append(
                UnitDraft(
                    kind=UnitKind.NATIVE_FUNCTION,
                    code_kind=CodeKind.NATIVE,
                    bundle_path=unit_at[0],
                    line_start=unit_at[1],
                    line_end=unit_at[2],
                    symbol=symbol,
                    container_path=lib.entry.container_path,
                    line_count=unit_at[2] - unit_at[1] + 1,
                    native=location(record, asm_at, kind),
                    scope=scope,
                    scope_evidence=why,
                    flags=flags_of(record, bool(shown)),
                    indirect_calls=sum(1 for c in record["calls"] if c["kind"] == "indirect"),
                )
            )
            listing.write(
                _listing_row(record, symbol, unit_at if status == "ok" else None, asm_at) + "\n"
            )
            for call in record["calls"]:
                kind_name = call["kind"] + ("-tail" if call.get("tail") else "")
                xrefs.append((record["va"], symbol, kind_name, call["at"], call["target"]))
            xrefs += [(record["va"], symbol, "data", None, ref) for ref in record["refs"]]
    pseudo.flush()
    asm.flush()

    data = _Shards(evidence, f"{base}/data", ".txt")
    listed = _data_units(build, data, lib, tables, names)
    data.flush()
    write_artifact(
        index / DATA_UNITS_FILE,
        (json.dumps(listed, ensure_ascii=False, indent=1, sort_keys=True) + "\n").encode(),
    )
    build.coverage = tables["exec_coverage"]
    build.files = [
        *pseudo.written,
        *asm.written,
        *data.written,
        f"{base}/index/functions.jsonl",
        f"{base}/index/{DATA_UNITS_FILE}",
        *_write_index(index, base, build.header, tables, names, xrefs, export_dir, lib),
    ]
    return build


def _listing_row(
    record: dict, symbol: str, pseudo_at: Placement | None, asm_at: Placement | None
) -> str:
    """보조 인덱스의 함수 목록 한 줄. 원문을 뺀 모든 것과, 원문이 있는 곳을 적는다."""
    row = {k: v for k, v in record.items() if k not in ("record", "pseudo", "pseudo_ea", "asm")}
    row["symbol"] = symbol
    row["pseudo"] = list(pseudo_at) if pseudo_at else None
    row["asm"] = list(asm_at) if asm_at else None
    return json.dumps(row, ensure_ascii=False, sort_keys=True)


def _file_offset(header: dict, address: int) -> int | None:
    for segment in header["segments"]:
        if segment["start"] <= address < segment["end"] and segment["file_offset"] >= 0:
            return segment["file_offset"] + address - segment["start"]
    return None


def _data_units(
    build: TargetBuild, shards: _Shards, lib: Library, tables: dict, names: dict[int, str]
) -> list[dict]:
    """EXT-07: 함수 포인터 표와 초기화·종료 배열을 데이터 단위로 만든다.

    붙어 있는 칸을 한 단위로 묶는다. 초기화·종료 배열에 속한 칸은 표와 붙어 있어도 따로 묶는다.
    """
    arrays = {slot.address: slot.array for slot in lib.info.arrays} if lib.info else {}
    width = build.header["ptr_size"]
    groups: list[list[dict]] = []
    key = None
    for slot in tables["pointer_slots"]:
        current = (slot["group"], arrays.get(slot["slot"]))
        if current != key:
            groups.append([])
            key = current
        groups[-1].append(slot)

    listed = []
    for slots in groups:
        build.slots += len(slots)
        first = slots[0]["slot"]
        offset = _file_offset(build.header, first)
        if offset is None:
            build.slots_without_file += len(slots)
            continue
        title, label = _ARRAY_TITLES.get(arrays.get(first, ""), _TABLE_TITLE)
        block = [
            f"// ==== {title} | va {first:#x} | file offset {offset:#x} | 칸 {len(slots)}개 | "
            f"섹션 {slots[0].get('segment') or '?'} ====",
            "// 칸의 주소, 가리키는 주소, 가리키는 곳",
        ]
        for slot in slots:
            target = slot["target"]
            if slot["state"] == "start":
                what = names.get(target, f"함수 {target:#x}")
            elif slot["state"] == "inside":
                owner = slot["owner"]
                what = f"{names.get(owner, f'함수 {owner:#x}')}의 안 (+{target - owner:#x})"
            else:
                what = "함수가 아닌 실행 영역"
            mode = f" ({slot['mode']})" if slot.get("mode") else ""
            block.append(f"{slot['slot']:#x}  {target:#x}  {what}{mode}")
        path, start, end = shards.add(block)
        listed.append(
            {
                "symbol": f"{label}@{first:#x}",
                "kind": label,
                "va": first,
                "size": len(slots) * width,
                "slots": [[s["slot"], s["target"], s["state"], s["owner"]] for s in slots],
            }
        )
        build.data_units += 1
        build.units.append(
            UnitDraft(
                kind=UnitKind.DATA,
                code_kind=CodeKind.NATIVE,
                bundle_path=path,
                line_start=start,
                line_end=end,
                symbol=f"{label}@{first:#x}",
                container_path=lib.entry.container_path,
                line_count=end - start + 1,
                native=NativeLocation(
                    library=lib.entry.inner_path,
                    virtual_address=first,
                    file_offset=offset,
                    binary_sha256=lib.entry.sha256,
                    size=len(slots) * width,
                    section=slots[0].get("segment"),
                    source_kind=SourceKind.DATA,
                ),
            )
        )
    return listed


def _write_index(
    index: Path,
    base: str,
    header: dict,
    tables: dict,
    functions: dict[int, str],
    xrefs: list[tuple],
    export_dir: Path,
    lib: Library,
) -> list[str]:
    """EXT-19: 보조 인덱스를 증적 묶음에 둔다. 쓴 파일의 경로를 준다."""
    data_names = {row["va"]: row["name"] for row in tables["data_names"]}
    names = {**{row["va"]: row["name"] for row in tables["imports"]}, **functions}
    ranges = sorted((s["va"], s["va"] + s["length"], s["text"]) for s in tables["strings"])
    starts = [start for start, _, _ in ranges]

    def target_text(address: int | None) -> str | None:
        """참조가 가리키는 곳의 이름. 문자열은 범위 안의 어느 주소를 가리켜도 그 문자열이다."""
        if address is None:
            return None
        if address in names:
            return names[address]
        at = bisect.bisect_right(starts, address) - 1
        if at >= 0 and ranges[at][0] <= address < ranges[at][1]:
            return ranges[at][2]
        return data_names.get(address)

    def as_json(value: object) -> bytes:
        return (json.dumps(value, ensure_ascii=False, indent=1, sort_keys=True) + "\n").encode()

    write_artifact(index / "header.json", as_json(header))
    write_artifact(index / "export.json", (export_dir / EXPORT_FILE).read_bytes())
    write_artifact(index / "types.h", tables["types"].encode("utf-8"))
    write_artifact(index / "exec_coverage.json", as_json(tables["exec_coverage"]))
    _tsv(
        index / "strings.tsv",
        ["va", "length", "text"],
        ([s["va"], s["length"], s["text"]] for s in tables["strings"]),
    )
    _tsv(
        index / "imports.tsv",
        ["va", "name", "module"],
        ([row["va"], row["name"], row["module"]] for row in tables["imports"]),
    )
    _tsv(
        index / "exports.tsv",
        ["va", "name"],
        ([row["va"], row["name"]] for row in tables["exports"]),
    )
    _tsv(
        index / "data_names.tsv",
        ["va", "name", "segment"],
        ([row["va"], row["name"], row["segment"]] for row in tables["data_names"]),
    )
    _tsv(
        index / "pointer_slots.tsv",
        ["slot", "target", "state", "function", "segment", "source"],
        (
            [
                s["slot"],
                s["target"],
                s["state"],
                names.get(s["owner"]),
                s.get("segment"),
                s["source"],
            ]
            for s in tables["pointer_slots"]
        ),
    )
    _tsv(
        index / "address_taken.tsv",
        ["function", "name", "referenced_from"],
        (
            [int(address), names.get(int(address)), " ".join(f"{source:#x}" for source in sources)]
            for address, sources in sorted(tables["address_taken"].items(), key=lambda p: int(p[0]))
        ),
    )
    # 상호 참조: 함수가 부르는 곳과 참조하는 데이터. 받는 쪽으로 찾을 때에는 target으로 거른다.
    _tsv(
        index / "xrefs.tsv",
        ["from", "from_name", "kind", "at", "target", "target_name"],
        (
            [caller, symbol, kind, at, target, target_text(target)]
            for caller, symbol, kind, at, target in xrefs
        ),
    )
    written = [
        "header.json",
        "export.json",
        "types.h",
        "exec_coverage.json",
        "strings.tsv",
        "imports.tsv",
        "exports.tsv",
        "data_names.tsv",
        "pointer_slots.tsv",
        "address_taken.tsv",
        "xrefs.tsv",
    ]
    if lib.names_file is not None:
        # 적용한 이름표를 증적 묶음에 함께 둔다 (TGT-09: 적용한 심볼의 출처를 기록한다).
        write_artifact(index / "names.json", lib.names_file.read_bytes())
        written.append("names.json")
    return [f"{base}/index/{name}" for name in written]


# ---------------------------------------------------------------- IDA와 이름표 찾기


def find_ida_dir(configured: str | None) -> Path | None:
    candidates = (
        [configured]
        if configured
        else sorted(glob.glob("/Applications/IDA*.app/Contents/MacOS"), reverse=True)
    )
    for candidate in candidates:
        if candidate and (Path(candidate) / "libidalib.dylib").is_file():
            return Path(candidate)
    return None


def find_names_file(project_dir: Path, name: str, sha256: str) -> Path | None:
    """사용자가 둔 이름표를 찾는다. 파일 이름으로 둔 것이 해시로 둔 것보다 앞선다."""
    for stem in (name, sha256):
        candidate = project_dir / SYMBOLS_DIR / f"{stem}{NAMES_SUFFIX}"
        if candidate.is_file():
            return candidate
    return None


def describe_names(path: Path) -> tuple[int, bool]:
    """이름표에 든 함수의 수와, 이름표의 함수만 내보내는지를 준다."""
    table = json.loads(path.read_text(encoding="utf-8"))
    return len(table["functions"]), bool(table.get("only"))


# ---------------------------------------------------------------- 추출기


class NativeExtractor:
    name = "native"

    def select(self, files: list[FileEntry]) -> list[FileEntry]:
        return [f for f in files if f.binary_id is not None]

    def run(self, ctx: ExtractContext, files: list[FileEntry]) -> ExtractionResult:
        result = ExtractionResult()
        libraries = []
        for entry in sorted(files, key=lambda f: f.container_path):
            name = entry.container_path.rsplit("/", 1)[-1]
            info = read_elf(ctx.local(entry.bundle_path))
            names = find_names_file(ctx.project_dir, name, entry.sha256)
            libraries.append(Library(entry=entry, name=name, info=info, names_file=names))
        self._write_library_list(ctx, libraries, result)
        if not libraries:
            return result

        key = f"native-scope:{scope_digest(libraries)}"
        if ctx.decisions.get(key) != OPTION_PROCEED:
            result.requests.append(self._scope_request(key, libraries))
            return result

        ida_dir = find_ida_dir(ctx.config.tools.ida_dir)
        if ida_dir is None or not network_block_available():
            problem = (
                "IDA의 설치 폴더(libidalib.dylib)를 찾을 수 없다"
                if ida_dir is None
                else "외부 도구의 네트워크를 막을 방법이 없다"
            )
            result.requests.append(
                RequestDraft(
                    type=RequestType.TOOL,
                    reason=(
                        f"대상 바이너리를 추출할 수 없다. {problem}. "
                        f"대상 바이너리 {len(libraries)}개가 막혀 있다."
                    ),
                    todo=f"설정의 tools.ida_dir을 확인한 뒤 `{OPTION_RETRY}`를 고른다.",
                    options=[OPTION_RETRY, OPTION_EXEMPT],
                    dedupe_key="tool:ida",
                )
            )
            return result

        ordered = sorted(libraries, key=lambda lib: lib.entry.size)
        for number, lib in enumerate(ordered, start=1):
            order = f"{number}/{len(ordered)}"
            ctx.progress(f"디컴파일 {order}: {lib.name} ({lib.entry.size:,}바이트)")
            self._extract_library(ctx, ida_dir, lib, result, order)
        return result

    def _write_library_list(
        self, ctx: ExtractContext, libraries: list[Library], result: ExtractionResult
    ) -> None:
        """대상 바이너리의 목록을 증적 묶음에 남긴다."""
        listing = [
            {
                "name": lib.name,
                "binary_id": lib.entry.binary_id,
                "container_path": lib.entry.container_path,
                "directory": lib.directory,
                "abi": lib.abi,
                "size": lib.entry.size,
                "sha256": lib.entry.sha256,
                "class": CLASS_OWN,
                "evidence": "사용자가 직접 등록한 대상이다",
                "exported_functions": len(lib.info.exported_functions) if lib.info else None,
                "jni_classes": list(lib.info.jni_classes) if lib.info else [],
                "registers_natives_dynamically": (
                    lib.info.registers_natives_dynamically if lib.info else None
                ),
            }
            for lib in libraries
        ]
        data = json.dumps(listing, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        write_artifact(ctx.local(LIBRARIES_JSON), data.encode())
        result.artifacts.append(Artifact(LIBRARIES_JSON, "sat", "native-classifier"))

    def _scope_request(self, key: str, libraries: list[Library]) -> RequestDraft:
        """EXT-27: 디컴파일하기 전에 대상의 목록과 크기를 보이고 진행 확인을 받는다."""

        def row(lib: Library) -> str:
            text = (
                f"  {lib.entry.binary_id} {lib.name} "
                f"({lib.entry.size / 1_048_576:.1f}MB): {lib.summary}"
            )
            if lib.names_file is not None:
                count, only = describe_names(lib.names_file)
                scope = "이름표에 있는 함수만 내보낸다" if only else "모든 함수를 내보낸다"
                text += (
                    f"\n    이름표 `{SYMBOLS_DIR}/{lib.names_file.name}`을 붙인다 "
                    f"(함수 {count:,}개. {scope})"
                )
            return text

        total_mb = sum(lib.entry.size for lib in libraries) / 1_048_576
        table = "\n".join(row(lib) for lib in libraries)
        return RequestDraft(
            type=RequestType.DECISION,
            reason=(
                f"대상 바이너리 {len(libraries)}개(합계 {total_mb:.1f}MB)를 IDA로 디컴파일하려 "
                "한다. 크기와 난독화 정도에 따라 몇 시간이 걸릴 수 있다.\n" + table
            ),
            todo=(
                f"목록이 맞으면 `{OPTION_PROCEED}`을 고르고 추출을 다시 실행한다. "
                f"지금 하지 않으려면 `{OPTION_STOP}`을 고른다. 이름표가 있는 대상에서 내보낼 "
                "범위를 바꾸려면 이름표 파일의 `only` 값을 고친 뒤 다시 실행한다."
            ),
            options=[OPTION_PROCEED, OPTION_STOP],
            dedupe_key=key,
        )

    @staticmethod
    def _tool_request(lib: Library, reason: str, todo: str, error: str | None = None):
        return RequestDraft(
            type=RequestType.TOOL,
            reason=reason,
            todo=todo,
            options=[OPTION_RETRY, OPTION_EXEMPT],
            dedupe_key=f"tool:ida:{lib.entry.sha256[:16]}",
            error_text=error,
        )

    def _extract_library(
        self,
        ctx: ExtractContext,
        ida_dir: Path,
        lib: Library,
        result: ExtractionResult,
        order: str,
    ) -> None:
        tools = ctx.config.tools
        job = ExportJob(
            source=ctx.local(lib.entry.bundle_path),
            sha256=lib.entry.sha256,
            work_dir=ctx.cache_dir / "native-work" / lib.entry.sha256[:16],
            out_dir=ctx.cache_dir / "native-export" / lib.entry.sha256,
            names_file=lib.names_file,
            pointer_hints=lib.pointer_hints,
            relocatable=lib.relocatable,
            function_seconds=tools.decompile_seconds,
            checkpoint_seconds=tools.ida_checkpoint_seconds,
            isolate_user_dir=tools.ida_isolate_user_dir,
        )
        try:
            outcome = run_export(
                job, ida_dir, progress=lambda message: ctx.progress(f"[{order}] {message}")
            )
        except ExportError as exc:
            result.requests.append(
                self._tool_request(
                    lib,
                    f"{lib.name}의 네이티브 추출에 실패했다.",
                    f"오류 내용을 확인한 뒤 `{OPTION_RETRY}`를 고른다.",
                    str(exc),
                )
            )
            return

        header = read_header(job.out_dir)
        problem = self._mismatch(lib, header)
        if problem:
            # 다른 파일의 기록이거나 IDA가 파일을 다르게 읽었다. 쓰지 않는다.
            result.requests.append(
                self._tool_request(
                    lib,
                    f"{lib.name}의 내보내기 기록이 대상과 맞지 않는다. {problem}.",
                    f"`.cache/native-export/{job.out_dir.name}`을 지운 뒤 "
                    f"`{OPTION_RETRY}`를 고른다.",
                )
            )
            return

        build = build_target(ctx.evidence_dir, job.out_dir, lib)
        version = str(header.get("backend_version", "unknown"))
        result.artifacts += [Artifact(path, "ida", version) for path in build.files]
        result.units += build.units
        fallback = sum(build.fallback.values())
        reason = (
            f"IDA {version}로 추출함 (함수 {build.functions}개: 의사코드 {build.pseudo}개, "
            f"디스어셈블리 대체 {fallback}개, 검토 불가 {build.unreviewable}개. "
            f"데이터 단위 {build.data_units}개)"
        )
        if header["only_named"]:
            reason += ". 이름표에 있는 함수만 내보내 그 밖의 함수는 검토 단위에 없음"
        result.file_scopes[lib.entry.container_path] = (Scope.IN_SCOPE, reason)
        result.notes += self._notes(lib, build, outcome)

    @staticmethod
    def _mismatch(lib: Library, header: dict) -> str | None:
        recorded = header.get("input_sha256")
        if recorded and recorded != lib.entry.sha256:
            return f"기록의 입력은 {recorded[:16]}이고 대상은 {lib.entry.sha256[:16]}이다"
        if lib.info is not None and (
            header["bits"] != lib.info.bits or header["big_endian"] != lib.info.big_endian
        ):
            return (
                f"IDA는 {header['bits']}비트 "
                f"{'빅' if header['big_endian'] else '리틀'} 엔디언으로 읽었으나 "
                f"ELF 머리는 {lib.summary}이다"
            )
        return None

    @staticmethod
    def _notes(lib: Library, build: TargetBuild, outcome: ExportOutcome) -> list[str]:
        """EXT-21, EXT-22, EXT-24: 대상 바이너리별로 수와 사유를 알린다."""
        name = lib.name
        fallback = sum(build.fallback.values())
        notes = [
            f"{name}: 함수 {build.functions:,}개 가운데 의사코드 단위 {build.pseudo:,}개, "
            f"디스어셈블리 대체 단위 {fallback:,}개, 검토 불가 {build.unreviewable:,}개. "
            f"데이터 단위 {build.data_units:,}개(포인터 칸 {build.slots:,}개). "
            f"산출물 파일 {len(build.files):,}개"
        ]
        if fallback:
            detail = ", ".join(
                f"{why} {count:,}개" for why, count in sorted(build.fallback.items())
            )
            notes.append(f"{name}: 디스어셈블리로 대체한 사유는 {detail}이다")
        if build.no_body:
            notes.append(
                f"{name}: 파일에 본문이 없는 함수 {build.no_body:,}개는 단위로 만들지 않았다"
            )
        if build.slots_without_file:
            notes.append(
                f"{name}: 파일에 내용이 없는 곳의 포인터 칸 {build.slots_without_file:,}개는 "
                "데이터 단위로 만들지 않았다"
            )
        if build.warned:
            notes.append(f"{name}: 디컴파일러의 경고가 붙은 함수가 {build.warned:,}개 있다")
        header = build.header
        if header["added_functions"]:
            notes.append(
                f"{name}: 포인터 칸이 가리키는데 함수로 잡히지 않은 곳 "
                f"{len(header['added_functions']):,}개를 함수로 만들었다"
            )
        if header["only_named"]:
            notes.append(
                f"{name}: 이름표에 있는 함수({header['named']:,}개)만 내보냈다. 이름표에 없는 "
                "함수는 검토 단위에 없다. 실행 영역별 범위: " + "; ".join(_coverage_rows(build))
            )
        else:
            outside = sum(row["code_outside"] for row in build.coverage)
            total = sum(row["end"] - row["start"] for row in build.coverage)
            if total:
                notes.append(
                    f"{name}: 실행 영역 {total:,}바이트 가운데 함수에 속하지 않는 코드가 "
                    f"{outside:,}바이트({outside * 100 / total:.1f}%)이다"
                )
        recorded = json.loads((outcome.out_dir / EXPORT_FILE).read_text(encoding="utf-8"))
        if recorded.get("launches", 1) > 1:
            notes.append(
                f"{name}: 내보내기가 {recorded['launches']}번에 나뉘어 이루어졌다. 끊기지 않은 "
                "실행과 본문이 없는 함수(thunk)의 원형 표기가 다를 수 있다"
            )
        if not outcome.reused and not outcome.isolated:
            notes.append(
                f"{name}: IDA의 사용자 폴더를 그대로 썼다. 사용자 플러그인이 올라왔을 수 있다"
            )
        return notes


def _coverage_rows(build: TargetBuild) -> list[str]:
    """실행 영역마다 내보낸 함수가 덮은 범위. 이름표의 함수만 낸 기록에서 빠진 곳을 보인다."""
    counts: Counter[str] = Counter()
    covered: Counter[str] = Counter()
    for unit in build.units:
        if unit.kind is UnitKind.NATIVE_FUNCTION and unit.native is not None:
            counts[unit.native.section or "?"] += 1
            covered[unit.native.section or "?"] += unit.native.size or 0
    rows = []
    for row in build.coverage:
        size = row["end"] - row["start"]
        share = min(100.0, covered[row["segment"]] * 100 / size) if size else 0.0
        rows.append(
            f"{row['segment']} {size / 1_048_576:.1f}MB: 함수 {counts[row['segment']]:,}개, "
            f"덮은 바이트 {share:.0f}%"
        )
    return rows
