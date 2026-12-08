"""워커 출력의 기계적 검증 (COV-04, REV-10, REV-22, WRK-07).

워커가 완료를 보고해도, 여기서 하나라도 불합격이면 그 작업 단위는 완료가 아니다.
판정은 모두 기계적으로 확인할 수 있는 것뿐이다 (ORC-02).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from pydantic import ValidationError

from sat.config import Config
from sat.extract.callgraph import is_pseudo_call
from sat.models.records import CallCheck, FindingKind, Tier
from sat.models.worker_io import FindingDraft, ReviewOutput
from sat.review.chunker import Range, SourceCache
from sat.review.tiers import tier_of

_CALL_TAIL = re.compile(r"\(.*$")
_TEMPLATE = re.compile(r"<[^<>]*>")
# 디컴파일러가 붙인 접두사: 연결용 함수(`j_`), 가져온 심볼(`__imp_`), 앞의 밑줄과 점.
_PREFIX = re.compile(r"^(?:j_|__imp_|\.)+")
# 간접 호출로 보는 이름: 지역 변수와 인자(`v12`, `a3`), 반환값 변수, 주소로만 불리는 전역 칸
# (`off_725BFD0`). 전역 칸을 거친 호출은 그 칸에 든 함수 포인터를 부르는 것이다.
_LOCAL = re.compile(r"^(?:v|a)\d+$|^result$|^(?:off|qword|dword|unk)_[0-9A-Fa-f]+$")
# 비율과 상관없이 빠뜨려도 되는 호출의 수.
CALL_MISS_ALLOWANCE = 1


@dataclass
class ReviewCheck:
    ok: bool
    error: str | None = None
    output: ReviewOutput | None = None
    call_checks: dict[str, CallCheck] = field(default_factory=dict)


def _fail(message: str) -> ReviewCheck:
    return ReviewCheck(False, message)


def normalize_call(name: str) -> str:
    """호출 이름을 견줄 수 있는 꼴로 다듬는다 (REV-22). 양쪽에 똑같이 쓴다.

    인자와 템플릿 인자를 떼고, C++ 이름은 마지막 이름만 남기고, 디컴파일러가 붙인 접두사와
    앞의 밑줄을 뗀다. `j_memcpy`, `_memcpy`, `.memcpy`, `std::memcpy`가 모두 `memcpy`가 된다.
    """
    name = _CALL_TAIL.sub("", name.strip())
    while _TEMPLATE.search(name):
        name = _TEMPLATE.sub("", name)
    if name.startswith("new "):
        return "new " + name[4:].strip().rsplit(".", 1)[-1]
    last = re.split(r"[.\s:>-]+", name)[-1] if name else name
    stripped = _PREFIX.sub("", last).lstrip("_")
    return stripped or last


def is_indirect(name: str) -> bool:
    """대조에서 빼는 이름. 지역 변수나 전역 칸을 거친 호출은 간접 호출이다."""
    return _LOCAL.match(name) is not None


def _not_compared(name: str) -> bool:
    """대조에서 빼는 이름: 간접 호출과, 호출의 꼴로 적혔을 뿐 호출이 아닌 것.

    뽑아 둔 목록에는 호출이 아닌 이름이 섞여 있을 수 있다(예전 방식으로 뽑은 과제). 워커가
    그것을 적지 않았다고 불합격시키면, 호출을 바르게 적은 응답이 떨어진다.
    """
    return is_indirect(name) or is_pseudo_call(name)


def _in_ranges(start: int, end: int, ranges: list[Range]) -> bool:
    numbers = {n for r_start, r_end in ranges for n in range(r_start, r_end + 1)}
    return all(n in numbers for n in range(start, end + 1))


def _same_text(snippet: str, lines: list[str]) -> bool:
    """인용 대조. 줄 끝 공백과 앞뒤의 빈 줄, 들여쓰기, 역슬래시의 차이만 허용한다.

    워커는 응답을 JSON으로 내는데, 원문의 `'\\"'` 같은 이스케이프를 옮기면서 역슬래시를 하나
    빠뜨리는 일이 잦다. 읽은 코드는 맞는데 표기가 한 겹 벗겨진 것이므로 같은 것으로 본다.
    발견에 남기는 스니펫은 워커의 인용이 아니라 원문에서 다시 읽은 것이어서 증적은 달라지지 않는다.
    """

    def clean(parts: list[str]) -> list[str]:
        stripped = [part.strip().replace("\\", "") for part in parts]
        while stripped and not stripped[0]:
            stripped.pop(0)
        while stripped and not stripped[-1]:
            stripped.pop()
        return stripped

    return clean(snippet.split("\n")) == clean(lines)


def check_snippet(draft: FindingDraft, unit: dict, source: SourceCache) -> str | None:
    """REV-10: 인용한 스니펫이 기재된 경로와 줄 범위에 그대로 있는지 대조한다."""
    ranges = [tuple(r) for r in unit["ranges"]]
    if not _in_ranges(draft.line_start, draft.line_end, ranges):
        return (
            f"{draft.unit_id}의 발견이 단위의 범위 밖을 가리킨다 "
            f"({draft.line_start}-{draft.line_end}행)"
        )
    actual = [
        text for _, text in source.text(unit["bundle_path"], [(draft.line_start, draft.line_end)])
    ]
    if not _same_text(draft.snippet, actual):
        where = _first_difference(draft.snippet, actual)
        return (
            f"{draft.unit_id}의 발견이 인용한 코드가 원문 "
            f"{draft.line_start}-{draft.line_end}행과 다르다 ({where})"
        )
    return None


def relocate_snippet(draft: FindingDraft, unit: dict, source: SourceCache) -> FindingDraft | None:
    """인용은 원문 그대로인데 줄 번호만 어긋난 발견을 바로잡는다.

    워커는 코드를 그대로 옮기고도 끝 줄 번호를 하나 틀리게 적는 일이 잦다. 인용한 줄들이
    그 단위 안에 그대로 있으면, 적어 낸 시작 줄에 가장 가까운 곳으로 줄 번호를 고쳐 준다.
    인용이 원문에 없으면 None을 돌려준다. 그것은 여전히 불합격이다 (REV-10).
    """
    quoted = [line.strip() for line in draft.snippet.split("\n")]
    while quoted and not quoted[0]:
        quoted.pop(0)
    while quoted and not quoted[-1]:
        quoted.pop()
    if not quoted:
        return None
    numbered = source.text(unit["bundle_path"], [tuple(r) for r in unit["ranges"]])
    lines = [(number, text.strip()) for number, text in numbered]
    found = []
    for index in range(len(lines) - len(quoted) + 1):
        window = lines[index : index + len(quoted)]
        # 범위가 여러 조각이면 조각을 건너뛰어 이어 붙인 것은 인용으로 보지 않는다.
        contiguous = window[-1][0] - window[0][0] == len(quoted) - 1
        if contiguous and [text for _, text in window] == quoted:
            found.append(window[0][0])
    if not found:
        return None
    start = min(found, key=lambda number: (abs(number - draft.line_start), number))
    return draft.model_copy(update={"line_start": start, "line_end": start + len(quoted) - 1})


def _first_difference(snippet: str, actual: list[str]) -> str:
    """어디서 어긋났는지. 불합격의 원인을 나중에 가려 볼 수 있게 사유에 남긴다."""
    quoted = [line.strip() for line in snippet.split("\n")]
    source = [line.strip() for line in actual]
    if len(quoted) != len(source):
        hint = f"인용 {len(quoted)}줄, 원문 {len(source)}줄. "
    else:
        hint = ""
    for number, (left, right) in enumerate(zip(quoted, source, strict=False), start=1):
        if left != right:
            return f"{hint}{number}번째 줄에서 인용 `{left[:60]}` / 원문 `{right[:60]}`"
    return f"{hint}앞부분은 같다"


# 형식 이름과 메서드 이름을 밑줄로 이어 붙인 함수 이름에서 생성자를 나타내는 꼬리.
# IL2CPP의 의사코드는 `Assets__MX_Network_Message___ctor(…)`처럼 적는다.
_CTOR_TAIL = r"(?:_+|\$\$\.?|\.)\.?c?ctor(?:_\d+)?"


def _mention_pattern(name: str) -> str:
    """워커가 적은 호출 이름이 원문에 있는지 찾는 정규식.

    네이티브 의사코드는 `형식__메서드`처럼 이름을 밑줄로 이어 붙인다. 워커는 지시대로 메서드
    이름만 적으므로(`Close`), 밑줄 뒤에 붙어 있는 것도 그 이름으로 본다. 생성자(`new 형식`)는
    `형식___ctor`의 꼴로 나온다.
    """
    if name.startswith("new "):
        word = re.escape(name[4:])
        return rf"(?:(?<![A-Za-z0-9$])|(?<=_)){word}(?:(?![\w$])|{_CTOR_TAIL}(?![A-Za-z]))"
    return rf"(?:(?<![A-Za-z0-9$])|(?<=_)){re.escape(name)}(?![\w$])"


def _same_call(wanted: str, written: str) -> bool:
    """원문에서 뽑은 호출 이름과 워커가 적은 이름이 같은 호출을 가리키는지."""
    if wanted == written:
        return True
    if written.startswith("new "):
        word = re.escape(written[4:])
        return re.fullmatch(rf"(?:.*_)?{word}{_CTOR_TAIL}", wanted) is not None
    return wanted.endswith(("_" + written, "$$" + written))


def check_calls(
    reported: list[str],
    expected: list[str] | None,
    unit_text: str,
    threshold: float,
) -> CallCheck:
    """REV-22: 워커가 적은 호출 목록을 원문에서 뽑은 목록과 대조한다.

    적은 이름은 그 단위의 줄에 있어야 한다. 파일 하나에 함수가 수천 개 들어 있으므로, 파일의 다른
    곳에 있는 이름은 그 단위의 호출이 아니다.
    """
    if expected is None:
        return CallCheck(passed=True, missed_ratio=0.0, skipped=True)
    names = {normalize_call(name) for name in reported if name.strip()}
    names = {name for name in names if name and not is_indirect(name)}
    allowance = CALL_MISS_ALLOWANCE

    # 원문에 아예 없는 이름을 적었는지 본다. 추출기가 놓친 호출 형태에 흔들리지 않게,
    # 추출한 목록이 아니라 원문의 글자와 견준다.
    def appears(name: str) -> bool:
        pattern = _mention_pattern(name)
        return re.search(pattern, unit_text) is not None

    unknown = sorted(name for name in names if not appears(name))
    # 원문에서 뽑은 이름도 같은 꼴로 줄인다. C++ 이름(`std::thread::~thread`)은 워커가 적은 쪽만
    # 줄이면 영영 맞지 않는다.
    wanted = {normalize_call(name) for name in expected if not _not_compared(name)} - {""}
    missed_count = sum(1 for want in wanted if not any(_same_call(want, name) for name in names))
    missed = missed_count / len(wanted) if wanted else 0.0
    return CallCheck(
        # 호출이 몇 개뿐인 단위에서는 하나만 빠져도 비율이 기준을 넘는다. 하나까지는 봐준다.
        passed=not unknown and (missed <= threshold or missed_count <= allowance),
        missed_ratio=round(missed, 4),
        unknown_calls=unknown,
    )


def check_entry_candidates(output: ReviewOutput, units: dict, candidates: set[str]) -> str | None:
    """REV-29: 진입점 후보마다 진입점 발견이나 그렇게 보지 않는 사유가 있는지 본다."""
    entries = {d.unit_id for d in output.findings if d.kind is FindingKind.ENTRY}
    for result in output.units:
        if result.unit_id not in candidates:
            continue
        verdict = result.entry_candidate
        if verdict is None and result.unit_id in entries:
            continue  # 진입점 발견을 적었다. 판정을 따로 적지 않아도 된다 (REV-29).
        if verdict is None:
            return (
                f"{result.unit_id}는 진입점 후보인데 판정(`entry_candidate`)이 없다. 진입점 발견을 "
                "적거나 진입점으로 보지 않는 사유를 적어야 한다"
            )
        # 조각으로 나뉜 단위는 값이 들어오는 줄이 다른 조각에 있을 수 있다.
        whole = units[result.unit_id]["parts"] == 1
        if verdict.is_entry and whole and result.unit_id not in entries:
            return (
                f"{result.unit_id}를 진입점으로 본다고 적었지만 그 단위의 진입점 발견이 "
                "`findings`에 없다"
            )
    return None


def check_tiers(output: ReviewOutput, config: Config | None) -> str | None:
    """REV-31: `조력` 갈래의 부실 코드에는 `flows_to`가 있어야 한다."""
    for draft in output.findings:
        if draft.kind is not FindingKind.SLOPPY:
            continue
        tier, _name = tier_of(draft.category, config)
        if tier is Tier.ASSIST and draft.flows_to is None:
            return (
                f"{draft.unit_id}의 부실 코드(분류 `{draft.category}`)는 `조력` 갈래인데 "
                "`flows_to`가 없다. 값이나 상태가 흘러가는 곳을 적고, 가릴 수 없으면 `미상`으로 "
                "적는다"
            )
    return None


def validate_review(
    payload: dict,
    raw_output: dict | None,
    source: SourceCache,
    expected_calls: dict[str, list[str] | None],
    call_miss_threshold: float,
    *,
    candidates: set[str] | None = None,
    config: Config | None = None,
) -> ReviewCheck:
    if raw_output is None:
        return _fail("응답이 없다")
    try:
        output = ReviewOutput.model_validate(raw_output)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first["loc"])
        return _fail(f"응답이 형식에 맞지 않는다: {where}: {first['msg']}")

    units = {unit["unit_id"]: unit for unit in payload["units"]}
    missing = output.missing_units(list(units))
    if missing:
        return _fail(f"검토 범위의 단위가 응답에 없다: {', '.join(missing)}")
    answered = [u.unit_id for u in output.units]
    extra = sorted(set(answered) - set(units))
    if extra:
        return _fail(f"검토 범위에 없는 단위를 적었다: {', '.join(extra)}")
    if len(answered) != len(set(answered)):
        return _fail("같은 단위를 두 번 적었다")

    for index, draft in enumerate(output.findings):
        unit = units.get(draft.unit_id)
        if unit is None:
            return _fail(f"검토 범위에 없는 단위의 발견이 있다: {draft.unit_id}")
        problem = check_snippet(draft, unit, source)
        if problem:
            moved = relocate_snippet(draft, unit, source)
            if moved is None:
                return _fail(problem)
            output.findings[index] = moved

    problem = check_entry_candidates(output, units, candidates or set())
    if problem is None:
        problem = check_tiers(output, config)
    if problem:
        return _fail(problem)

    check = ReviewCheck(True, output=output)
    for result in output.units:
        unit = units[result.unit_id]
        if unit["parts"] > 1:
            # 조각으로 나뉜 단위는 조각마다 호출이 달라 통째의 목록과 견줄 수 없다.
            check.call_checks[result.unit_id] = CallCheck(
                passed=True, missed_ratio=0.0, skipped=True
            )
            continue
        text = "\n".join(
            line for _, line in source.text(unit["bundle_path"], [tuple(r) for r in unit["ranges"]])
        )
        call_check = check_calls(
            result.calls,
            expected_calls.get(result.unit_id),
            text,
            call_miss_threshold,
        )
        check.call_checks[result.unit_id] = call_check
        if not call_check.passed:
            if call_check.unknown_calls:
                detail = f"원문에 없는 호출을 적었다 ({', '.join(call_check.unknown_calls[:5])})"
            else:
                detail = f"원문의 호출 중 {call_check.missed_ratio:.0%}를 빠뜨렸다"
            return ReviewCheck(False, f"{result.unit_id}의 호출 목록이 원문과 어긋난다: {detail}")
    return check
