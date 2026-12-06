"""청크 구성 (REV-04, REV-05, REV-23).

검토 대상 단위를 호출 그래프의 아래쪽 층부터, 같은 파일의 단위끼리 이어서 청크로 묶는다.
구성은 결정적이며, 검토 대상을 줄이는 어떤 규칙도 적용하지 않는다 (REV-02).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from sat.config import Config
from sat.models.records import ReviewState, Scope, UnitKind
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

    def payload(self) -> dict:
        return {
            "unit_id": self.unit_id,
            "bundle_path": self.bundle_path,
            "symbol": self.symbol,
            "ranges": [list(r) for r in self.ranges],
            "part": self.part,
            "parts": self.parts,
        }


@dataclass(frozen=True)
class Chunk:
    layer: int
    units: tuple[ChunkUnit, ...]

    def payload(self) -> dict:
        return {"layer": self.layer, "units": [u.payload() for u in self.units]}


def own_ranges(start: int, end: int, taken: list[Range]) -> list[Range]:
    """`start`~`end` 가운데 다른 단위가 맡지 않은 구간들."""
    ranges = []
    cursor = start
    for t_start, t_end in sorted(taken):
        if t_end < cursor or t_start > end:
            continue
        if t_start > cursor:
            ranges.append((cursor, t_start - 1))
        cursor = max(cursor, t_end + 1)
    if cursor <= end:
        ranges.append((cursor, end))
    return ranges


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
    max_lines = config.review.chunk_max_lines
    max_chars = config.review.chunk_max_chars
    overlap = config.review.split_overlap_lines
    source = SourceCache(project.directory / EVIDENCE_DIR)

    rows = project.store.query(
        "SELECT unit_id, scope, review_state, json_extract(data, '$.kind') AS kind, "
        "json_extract(data, '$.symbol') AS symbol, "
        "json_extract(data, '$.bundle_path') AS bundle_path, "
        "json_extract(data, '$.line_start') AS line_start, "
        "json_extract(data, '$.line_end') AS line_end, "
        "json_extract(data, '$.layer') AS layer FROM units"
    )
    by_file: dict[str, list[Range]] = defaultdict(list)
    for row in rows:
        if row["kind"] != UnitKind.CLASS_MEMBERS:
            by_file[row["bundle_path"]].append((row["line_start"], row["line_end"]))

    targets = [
        row
        for row in rows
        if row["scope"] == Scope.IN_SCOPE
        and (include_reviewed or row["review_state"] == ReviewState.NOT_REVIEWED)
        and (unit_ids is None or row["unit_id"] in unit_ids)
    ]
    targets.sort(key=lambda r: (r["layer"] or 0, r["bundle_path"], r["line_start"], r["unit_id"]))

    chunks: list[Chunk] = []
    current: list[ChunkUnit] = []
    current_layer = -1
    lines_used = chars_used = 0

    def flush() -> None:
        nonlocal current, lines_used, chars_used
        if current:
            chunks.append(Chunk(current_layer, tuple(current)))
        current, lines_used, chars_used = [], 0, 0

    for row in targets:
        layer = row["layer"] or 0
        if row["kind"] == UnitKind.CLASS_MEMBERS:
            ranges = own_ranges(row["line_start"], row["line_end"], by_file[row["bundle_path"]])
            if not ranges:
                ranges = [(row["line_start"], row["line_start"])]
        else:
            ranges = [(row["line_start"], row["line_end"])]
        lines, chars = _size(source, row["bundle_path"], ranges)
        if layer != current_layer:
            flush()
            current_layer = layer
        if lines > max_lines or chars > max_chars:
            # 글자 수 상한도 지키도록, 줄 수 상한을 평균 줄 길이에 맞춰 줄인다.
            per_piece = max_lines
            if chars > max_chars and lines:
                per_piece = max(min(max_lines, int(max_chars / (chars / lines))), 1)
            pieces = split_ranges(ranges, per_piece, min(overlap, per_piece // 2))
            flush()
            for index, piece in enumerate(pieces, start=1):
                unit = ChunkUnit(
                    row["unit_id"],
                    row["bundle_path"],
                    row["symbol"],
                    tuple(piece),
                    index,
                    len(pieces),
                )
                chunks.append(Chunk(layer, (unit,)))
            continue
        too_big = lines_used + lines > max_lines or chars_used + chars > max_chars
        if current and (one_per_chunk or too_big):
            flush()
        current.append(ChunkUnit(row["unit_id"], row["bundle_path"], row["symbol"], tuple(ranges)))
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
