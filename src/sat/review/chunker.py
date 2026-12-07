"""청크 구성 (REV-01, REV-04, REV-05, REV-23).

검토 대상 단위를 호출 그래프의 아래쪽 층부터, 같은 대상 바이너리에서 주소가 가까운 함수끼리
이어서 청크로 묶는다. 구성은 결정적이며, 검토 대상을 줄이는 어떤 규칙도 적용하지 않는다
(REV-02).

- 한 청크에는 한 대상 바이너리의 단위만 담는다.
- 디스어셈블리 대체 단위는 의사코드 단위와 섞지 않고 상한을 따로 쓴다. 같은 일을 하는 코드가
  디스어셈블리로는 몇 배 길기 때문이다.
- 한 청크에 담을 수 없는 큰 함수는 겹침을 두고 나눈다. 조각마다 함수의 머리(원형과 지역 변수
  선언)를 되풀이해 싣는다. 머리가 없으면 뒤 조각의 워커는 변수의 타입을 알 수 없다.
- 설정으로 켜면(`review.attach_asm`) 함수마다 디스어셈블리를 함께 싣는다.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from sat.config import Config
from sat.models.records import ReviewState, Scope, SourceKind
from sat.orchestrator.queue import WorkUnit
from sat.project import EVIDENCE_DIR, Project

STAGE = "S2"
KIND_REVIEW = "review"

Range = tuple[int, int]


class SourceCache:
    """추출 산출물의 줄을 읽어 둔다."""

    def __init__(self, evidence_dir: Path, limit: int = 256) -> None:
        self.evidence_dir = evidence_dir
        self.limit = limit
        self._files: dict[str, list[str]] = {}

    def lines(self, bundle_path: str) -> list[str]:
        cached = self._files.get(bundle_path)
        if cached is None:
            if len(self._files) >= self.limit:
                self._files.pop(next(iter(self._files)))
            text = (self.evidence_dir / bundle_path).read_text(encoding="utf-8", errors="replace")
            cached = self._files[bundle_path] = text.split("\n")
        return cached

    def text(self, bundle_path: str, ranges: list[Range]) -> list[tuple[int, str]]:
        """(줄 번호, 내용)의 목록."""
        lines = self.lines(bundle_path)
        out = []
        for start, end in ranges:
            for number in range(start, min(end, len(lines)) + 1):
                out.append((number, lines[number - 1]))
        return out


@dataclass(frozen=True)
class ChunkUnit:
    unit_id: str
    bundle_path: str
    symbol: str
    ranges: tuple[Range, ...]
    part: int = 1
    parts: int = 1
    # 앞의 몇 줄이 되풀이해 실은 함수의 머리인지 (REV-05). 조각이 아니면 0이다.
    head_lines: int = 0
    # 함께 싣는 디스어셈블리 (REV-27의 설정). (경로, 시작 줄, 끝 줄)
    asm: tuple[str, int, int] | None = None

    def payload(self) -> dict:
        data = {
            "unit_id": self.unit_id,
            "bundle_path": self.bundle_path,
            "symbol": self.symbol,
            "ranges": [list(r) for r in self.ranges],
            "part": self.part,
            "parts": self.parts,
        }
        if self.head_lines:
            data["head_lines"] = self.head_lines
        if self.asm is not None:
            data["asm"] = {
                "bundle_path": self.asm[0],
                "line_start": self.asm[1],
                "line_end": self.asm[2],
            }
        return data


@dataclass(frozen=True)
class Chunk:
    layer: int
    units: tuple[ChunkUnit, ...]

    def payload(self) -> dict:
        return {"layer": self.layer, "units": [u.payload() for u in self.units]}


def split_ranges(ranges: list[Range], max_lines: int, overlap: int) -> list[list[Range]]:
    """REV-05: 한 청크에 담을 수 없는 단위를 겹침을 두고 여러 조각으로 나눈다."""
    numbers = [n for start, end in ranges for n in range(start, end + 1)]
    if len(numbers) <= max_lines:
        return [ranges]
    step = max(max_lines - overlap, 1)
    pieces = []
    for begin in range(0, len(numbers), step):
        window = numbers[begin : begin + max_lines]
        pieces.append(_to_ranges(window))
        if begin + max_lines >= len(numbers):
            break
    return pieces


def _to_ranges(numbers: list[int]) -> list[Range]:
    ranges: list[Range] = []
    for number in numbers:
        if ranges and number == ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], number)
        else:
            ranges.append((number, number))
    return ranges


# 지역 변수 선언으로 보는 줄: 들여쓰기가 있고 `;`로 끝나며(뒤에 주석이 올 수 있다) 대입이 없다.
_DECLARATION = re.compile(r"^\s+[A-Za-z_][^=]*;\s*(//.*)?$")
_STATEMENT = re.compile(r"^\s+(return|if|for|while|do|goto|break|continue|switch|case|else)\b")


def head_end(lines: list[tuple[int, str]]) -> int:
    """함수의 머리가 끝나는 줄 번호. 머리를 가릴 수 없으면 0이다.

    의사코드의 꼴에 기댄다. 원형이 오고, `{`만 있는 줄이 오고, 지역 변수 선언이 이어진다.
    선언이 끝나는 곳(빈 줄이나 첫 문장)의 앞 줄까지가 머리이다.
    """
    brace = next((i for i, (_, text) in enumerate(lines) if text.strip() == "{"), None)
    if brace is None:
        return 0
    last = brace
    for index in range(brace + 1, len(lines)):
        text = lines[index][1]
        if not _DECLARATION.match(text) or _STATEMENT.match(text) or "(" in text.split("//")[0]:
            # 함수 포인터 선언에는 괄호가 있지만, 호출문과 가릴 수 없으므로 머리에 넣지 않는다.
            break
        last = index
    return lines[last][0]


def split_unit(
    lines: list[tuple[int, str]], max_lines: int, max_chars: int, overlap: int
) -> tuple[list[list[Range]], int]:
    """큰 단위를 조각으로 나눈다. (조각마다의 줄 범위, 되풀이한 머리의 줄 수)를 돌려준다.

    머리는 조각 상한의 3분의 1까지만 되풀이한다. 그보다 길면 머리를 되풀이하지 않고 처음 조각에만
    싣는다. 지역 변수가 수백 개인 함수에서 조각마다 머리만 실리는 일을 막는다.
    """
    total_chars = sum(len(text) + 1 for _, text in lines)
    per_piece = max_lines
    if total_chars > max_chars and lines:
        # 글자 수 상한도 지키도록, 줄 수 상한을 평균 줄 길이에 맞춰 줄인다.
        per_piece = max(min(max_lines, int(max_chars / (total_chars / len(lines)))), 1)
    start, end = lines[0][0], lines[-1][0]
    head_last = head_end(lines)
    head = head_last - start + 1 if head_last else 0
    if head <= 0 or head > per_piece // 3 or head >= len(lines):
        pieces = split_ranges([(start, end)], per_piece, min(overlap, per_piece // 2))
        return pieces, 0
    room = per_piece - head
    body = split_ranges([(head_last + 1, end)], room, min(overlap, room // 2))
    return [[(start, head_last), *piece] for piece in body], head


def _size(source: SourceCache, bundle_path: str, ranges: list[Range]) -> tuple[int, int]:
    text = source.text(bundle_path, ranges)
    return len(text), sum(len(line) + 1 for _, line in text)


def build_chunks(
    project: Project,
    unit_ids: set[str] | None = None,
    *,
    one_per_chunk: bool = False,
    include_reviewed: bool = False,
) -> list[Chunk]:
    """아직 검토하지 않은 검토 대상 단위로 청크를 만든다.

    `unit_ids`를 주면 그 단위들만 대상으로 한다. `one_per_chunk`가 참이면 단위마다 청크를
    따로 만든다. 실패한 청크를 더 작게 나눌 때 쓴다 (REV-15). `include_reviewed`가 참이면
    이미 검토한 단위도 넣는다. 표본 재검토에 쓴다 (REV-14).
    """
    config: Config = project.config
    review = config.review
    if unit_ids is not None and not isinstance(unit_ids, set | frozenset):
        # 목록으로 받으면 단위가 수십만일 때 아래의 포함 검사가 제곱으로 느려진다.
        unit_ids = set(unit_ids)
    overlap = review.split_overlap_lines
    attach = review.attach_asm
    source = SourceCache(project.directory / EVIDENCE_DIR)

    rows = project.store.query(
        "SELECT unit_id, scope, review_state, "
        "json_extract(data, '$.symbol') AS symbol, "
        "json_extract(data, '$.bundle_path') AS bundle_path, "
        "json_extract(data, '$.line_start') AS line_start, "
        "json_extract(data, '$.line_end') AS line_end, "
        "json_extract(data, '$.layer') AS layer, "
        "json_extract(data, '$.native.binary_sha256') AS sha, "
        "json_extract(data, '$.native.virtual_address') AS va, "
        "json_extract(data, '$.native.source_kind') AS source_kind, "
        "json_extract(data, '$.native.asm_path') AS asm_path, "
        "json_extract(data, '$.native.asm_line_start') AS asm_start, "
        "json_extract(data, '$.native.asm_line_end') AS asm_end FROM units"
    )

    def lane(row) -> str:
        """같은 청크에 담을 수 있는 무리. 디스어셈블리 대체 단위는 따로 묶는다."""
        return "asm" if row["source_kind"] == SourceKind.ASM_FALLBACK else "text"

    targets = [
        row
        for row in rows
        if row["scope"] == Scope.IN_SCOPE
        and (include_reviewed or row["review_state"] == ReviewState.NOT_REVIEWED)
        and (unit_ids is None or row["unit_id"] in unit_ids)
    ]
    targets.sort(
        key=lambda r: (
            r["layer"] or 0,
            r["sha"] or "",
            lane(r),
            r["va"] if r["va"] is not None else -1,
            r["bundle_path"],
            r["line_start"],
            r["unit_id"],
        )
    )

    chunks: list[Chunk] = []
    current: list[ChunkUnit] = []
    current_key: tuple | None = None
    current_layer = 0
    lines_used = chars_used = 0

    def flush() -> None:
        nonlocal current, lines_used, chars_used
        if current:
            chunks.append(Chunk(current_layer, tuple(current)))
        current, lines_used, chars_used = [], 0, 0

    for row in targets:
        layer = row["layer"] or 0
        ranges = [(row["line_start"], row["line_end"])]
        lines, chars = _size(source, row["bundle_path"], ranges)
        asm = None
        if attach and lane(row) == "text" and row["asm_path"] and row["asm_start"]:
            asm = (row["asm_path"], row["asm_start"], row["asm_end"])
            extra = _size(source, asm[0], [(asm[1], asm[2])])
            lines, chars = lines + extra[0], chars + extra[1]
        wide = lane(row) == "asm" or asm is not None
        max_lines = review.asm_chunk_max_lines if wide else review.chunk_max_lines
        max_chars = review.asm_chunk_max_chars if wide else review.chunk_max_chars
        key = (layer, row["sha"], lane(row))
        if key != current_key:
            flush()
            current_key, current_layer = key, layer
        if lines > max_lines or chars > max_chars:
            flush()
            if asm is not None:
                # 디스어셈블리까지 실으면 넘치는 함수는 의사코드만으로 나눈다. 이 함수의
                # 디스어셈블리는 교차 확인이 본다.
                asm = None
                max_lines, max_chars = review.chunk_max_lines, review.chunk_max_chars
            text = source.text(row["bundle_path"], ranges)
            if lane(row) == "text":
                pieces, head = split_unit(text, max_lines, max_chars, overlap)
            else:
                total = sum(len(line) + 1 for _, line in text)
                per_piece = max_lines
                if total > max_chars and text:
                    per_piece = max(min(max_lines, int(max_chars / (total / len(text)))), 1)
                pieces = split_ranges(ranges, per_piece, min(overlap, per_piece // 2))
                head = 0
            for index, piece in enumerate(pieces, start=1):
                unit = ChunkUnit(
                    row["unit_id"],
                    row["bundle_path"],
                    row["symbol"],
                    tuple(piece),
                    index,
                    len(pieces),
                    head if index > 1 else 0,
                )
                chunks.append(Chunk(layer, (unit,)))
            continue
        too_big = lines_used + lines > max_lines or chars_used + chars > max_chars
        if current and (one_per_chunk or too_big):
            flush()
        current.append(
            ChunkUnit(row["unit_id"], row["bundle_path"], row["symbol"], tuple(ranges), asm=asm)
        )
        lines_used += lines
        chars_used += chars
    flush()
    return chunks


def plan_work_units(project: Project, chunks: list[Chunk], prefix: str = STAGE) -> list[WorkUnit]:
    """청크에 작업 단위 ID를 붙인다. 이미 계획된 것 뒤에 이어서 번호를 매긴다."""
    last = project.store.scalar(
        "SELECT COUNT(*) FROM work_units WHERE stage = ? AND kind = ?", [prefix, KIND_REVIEW]
    )
    return [
        WorkUnit(
            id=f"{prefix}-{last + number:06d}",
            stage=prefix,
            kind=KIND_REVIEW,
            payload=chunk.payload(),
            round=chunk.layer,
        )
        for number, chunk in enumerate(chunks, start=1)
    ]
