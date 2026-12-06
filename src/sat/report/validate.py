"""보고서 대조기 (RPT-04 ~ RPT-07, RPT-10, AC-22).

보고서에 적힌 수치, 발견·체인 ID, 인용 스니펫을 상태 저장소 및 원문과 기계적으로 대조한다.
하나라도 어긋나면 그 보고서는 불합격이며, 사유를 알려 다시 쓰게 한다.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from pydantic import ValidationError

from sat.models.worker_io import ReportOutput
from sat.project import Project
from sat.report.facts import Facts, mask, secret_literals
from sat.report.prompt import LIMIT_WORDS, SECTION_LIMITS, SECTION_REPRO, SECTIONS
from sat.review.chunker import SourceCache
from sat.review.validate import _same_text

# 목록의 항목 안에 들여 쓴 코드 블록도 코드 블록이다.
_FENCE = re.compile(r"^[ \t]*```[^\n]*\n(.*?)^[ \t]*```[ \t]*$", re.S | re.M)
_INLINE = re.compile(r"`[^`\n]*`")
# 한글 조사가 바로 붙으므로, 앞뒤의 경계는 영문자와 숫자만으로 따진다.
_BEFORE = r"(?<![A-Za-z0-9_-])"
_AFTER = r"(?![A-Za-z0-9_-])"
_ID = re.compile(_BEFORE + r"(F-\d{6}|C-\d{6}|U-\d{6,}|R-\d{6})" + _AFTER)
_ANY_ID = re.compile(_BEFORE + r"(?:[FCUR]|RUN|S[234])-\d+" + _AFTER)
# 식별자나 버전 표기에 붙은 숫자(`sha256`, `arm64-v8a`, `1.2.3`의 뒷부분)는 수치로 세지 않는다.
_NUMBER = re.compile(r"(?<![A-Za-z0-9_.\-])\d[\d,]*(?:\.\d+)?(?![A-Za-z_])")
_LINE_REF = re.compile(r"\d+(?:\s*[-~–]\s*\d+)?\s*(?:행|번째 줄)")
_LIST_MARK = re.compile(r"^\s*\d+[.)]\s", re.M)
_HEX = re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{32,}(?![0-9A-Za-z])")
_POLITE = re.compile(r"(습니다|합니다|됩니다|입니다|십시오|세요|에요|예요)(?=[\s.!?,)\]]|$)")
# 자료에 없어도 알아볼 수 있는 비밀값의 꼴.
_SECRET_SHAPES = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}"),
]
# 검토하지 않기로 한 코드 종류가 있을 때, 자료의 수치 이름과 한계 절에 나와야 하는 말.
NOT_REVIEWED_NUMBER = "검토하지 않은 "
NOT_SELECTED_WORD = "검토하지 않기로"

ID_TABLES = {
    "F": ("findings", "finding_id"),
    "C": ("chains", "chain_id"),
    "U": ("units", "unit_id"),
    "R": ("requests", "request_id"),
}


@dataclass
class ReportCheck:
    ok: bool
    error: str | None = None
    output: ReportOutput | None = None


def _fail(message: str) -> ReportCheck:
    return ReportCheck(False, message)


def numbers_in(text: str) -> set[float]:
    found = set()
    for token in _NUMBER.findall(text):
        try:
            found.add(float(token.replace(",", "")))
        except ValueError:
            continue
    return found


def split_sections(markdown: str) -> dict[str, str]:
    """`## 이름` 절의 본문. 코드 블록 안의 `##`은 절로 보지 않는다."""
    sections: dict[str, str] = {}
    current = None
    fenced = False
    for line in markdown.split("\n"):
        if line.lstrip().startswith("```"):
            fenced = not fenced
        if not fenced and line.startswith("## "):
            current = line[3:].strip()
            sections[current] = ""
        elif current is not None:
            sections[current] += line + "\n"
    return sections


def _prose(markdown: str) -> str:
    """코드 블록과 인라인 코드를 뺀 글."""
    return _INLINE.sub(" ", _FENCE.sub(" ", markdown))


def _normalized(text: str) -> list[str]:
    lines = [line.strip() for line in text.split("\n")]
    return [line for line in lines if line]


def _quoted_elsewhere(snippet: str, lines: list[str]) -> bool:
    """인용한 줄들이 그 파일의 다른 곳에 그대로 이어져 있는지.

    인용은 원문 그대로인데 줄 번호만 어긋나게 적는 일이 잦다. 내용이 원문에 있으면 인용으로
    인정한다. 줄을 빼거나 고친 인용은 어디에도 맞지 않으므로 그대로 불합격이다.
    """
    wanted = snippet.strip("\n").split("\n")
    count = len(wanted)
    return any(
        _same_text(snippet, lines[start : start + count]) for start in range(len(lines) - count + 1)
    )


def validate_report(
    project: Project,
    kind: str,
    facts: Facts,
    raw_output: dict | None,
    source: SourceCache,
) -> ReportCheck:
    if raw_output is None:
        return _fail("응답이 없다")
    try:
        output = ReportOutput.model_validate(raw_output)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first["loc"])
        return _fail(f"응답이 형식에 맞지 않는다: {where}: {first['msg']}")
    markdown = output.markdown.strip()
    store = project.store
    secrets = secret_literals(project)

    # 구성 (RPT-01, RPT-03, RPT-05)
    if not markdown.startswith("# "):
        return _fail("첫 줄이 `# `로 시작하는 제목이 아니다")
    sections = split_sections(markdown)
    names = [name for name in sections if name in SECTIONS[kind]]
    if names != SECTIONS[kind]:
        missing = [name for name in SECTIONS[kind] if name not in sections]
        if missing:
            return _fail(f"빠진 절이 있다: {', '.join(missing)}")
        return _fail("절의 순서가 구성과 다르다")
    limits = sections[SECTION_LIMITS]
    wanted = list(LIMIT_WORDS[kind])
    if any(name.startswith(NOT_REVIEWED_NUMBER) for name in facts.numbers):
        # 읽지 않기로 한 코드가 있으면 한계에서 밝혀야 한다 (RPT-05).
        wanted.append(NOT_SELECTED_WORD)
    lacking = [word for word in wanted if word not in limits]
    if lacking:
        return _fail(f"`{SECTION_LIMITS}` 절에 다음 내용이 없다: {', '.join(lacking)}")

    prose = _prose(markdown)

    # 문체 (RPT-07)
    polite = _POLITE.search(prose)
    if polite:
        around = prose[max(polite.start() - 15, 0) : polite.end()]
        return _fail(f"평서체가 아닌 문장이 있다: `…{around}`")

    # ID (RPT-04)
    mentioned = set(_ID.findall(markdown))
    for value in sorted(mentioned | set(output.cited_ids)):
        table = ID_TABLES.get(value.split("-", 1)[0])
        if table is None or not _ID.fullmatch(value):
            return _fail(f"알 수 없는 꼴의 ID이다: {value}")
        if not store.scalar(f"SELECT COUNT(*) FROM {table[0]} WHERE {table[1]} = ?", [value]):
            return _fail(f"상태 저장소에 없는 ID를 적었다: {value}")
    absent = [value for value in facts.required_ids if value not in mentioned]
    if absent:
        return _fail(f"본문에 나와야 하는 ID가 없다: {', '.join(absent[:10])}")

    # 인용 (RPT-10, RPT-06)
    cited_blocks: list[list[str]] = []
    for snippet in output.cited_snippets:
        where = f"{snippet.bundle_path} {snippet.line_start}-{snippet.line_end}행"
        if not (source.evidence_dir / snippet.bundle_path).is_file():
            return _fail(f"인용한 파일이 증적 묶음에 없다: {snippet.bundle_path}")
        span = [(snippet.line_start, snippet.line_end)]
        actual = [text for _, text in source.text(snippet.bundle_path, span)]
        masked = [mask(line, secrets) for line in actual]
        if masked != actual and _same_text(snippet.snippet, actual):
            return _fail(f"인용에 비밀값이 가려지지 않았다: {where}")
        if not _same_text(snippet.snippet, masked):
            whole = [mask(line, secrets) for line in source.lines(snippet.bundle_path)]
            if not _quoted_elsewhere(snippet.snippet, whole):
                return _fail(f"인용한 코드가 원문과 다르다: {where}")
        cited_blocks.append(_normalized(snippet.snippet))
    for name, body in sections.items():
        if name == SECTION_REPRO:
            continue  # 명령과 입력의 예는 인용이 아니다.
        for block in _FENCE.findall(body):
            if _normalized(block) not in cited_blocks:
                first = (_normalized(block) or [""])[0][:60]
                return _fail(f"`{name}` 절의 코드 블록이 `cited_snippets`에 없다 (첫 줄: {first})")

    # 비밀값 (RPT-06)
    for secret in secrets:
        if secret in markdown:
            return _fail(f"비밀값이 가려지지 않았다: {secret[:4]}…")
    for shape in _SECRET_SHAPES:
        found = shape.search(markdown)
        if found:
            return _fail(f"비밀값으로 보이는 문자열이 가려지지 않았다: {found.group(0)[:8]}…")

    # 수치 (RPT-10, AC-22)
    for cited in output.cited_numbers:
        if cited.name not in facts.numbers:
            return _fail(f"자료에 없는 이름의 수치를 적었다: {cited.name}")
        expected = facts.numbers[cited.name]
        if abs(float(expected) - cited.value) > 1e-6:
            return _fail(
                f"수치가 자료와 다르다: {cited.name} (자료 {expected}, 보고서 {cited.value})"
            )
    allowed = numbers_in(facts.text())
    for snippet in output.cited_snippets:
        allowed |= {float(snippet.line_start), float(snippet.line_end)}
    checked = _LIST_MARK.sub(" ", prose)
    checked = _HEX.sub(" ", _ANY_ID.sub(" ", _LINE_REF.sub(" ", checked)))
    for line in checked.split("\n"):
        if line.startswith("#"):
            continue  # 제목의 번호는 수치가 아니다.
        for token in _NUMBER.findall(line):
            try:
                value = float(token.replace(",", ""))
            except ValueError:
                continue
            if value not in allowed:
                return _fail(f"자료에 없는 수치를 적었다: {token} (`{line.strip()[:60]}`)")
    return ReportCheck(True, output=output)
