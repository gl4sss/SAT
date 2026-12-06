"""취약점 키우기 출력의 기계적 검증 (ESC-02, ESC-05, ESC-06, ESC-10 ~ ESC-13, ESC-16, WRK-07).

워커가 완료를 보고해도, 여기서 하나라도 불합격이면 그 작업 단위는 완료가 아니다.
판정은 모두 기계적으로 확인할 수 있는 것뿐이다 (ORC-02).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from pydantic import ValidationError

from sat.escalate.prompt import KIND_FOCUS
from sat.models.records import FindingKind, FindingStatus, Likelihood, SourceRef
from sat.models.worker_io import NEW_REF, EscalateOutput, FindingDraft
from sat.project import Project
from sat.review.chunker import SourceCache
from sat.review.validate import check_snippet, relocate_snippet

_NEW = re.compile(NEW_REF)


@dataclass
class EscalateCheck:
    ok: bool
    error: str | None = None
    output: EscalateOutput | None = None
    # 새 발견의 표지 → 검토 단위가 정해진 초안.
    drafts: dict[str, FindingDraft] = field(default_factory=dict)
    # 있는 곳이 아니어서 버린 "다음에 찾아볼 곳". 결과는 받아들이고 이것만 뺀다.
    dropped_hints: list[str] = field(default_factory=list)


def _fail(message: str) -> EscalateCheck:
    return EscalateCheck(False, message)


def unit_at(project: Project, bundle_path: str, start: int, end: int) -> str | None:
    """그 줄 범위를 통째로 담은 가장 좁은 검토 단위."""
    rows = project.store.query(
        "SELECT unit_id, json_extract(data, '$.line_start') AS line_start, "
        "json_extract(data, '$.line_end') AS line_end FROM units "
        "WHERE json_extract(data, '$.bundle_path') = ? ORDER BY unit_id",
        [bundle_path],
    )
    holders = [
        (row["line_end"] - row["line_start"], row["unit_id"])
        for row in rows
        if row["line_start"] <= start and end <= row["line_end"]
    ]
    return min(holders)[1] if holders else None


def units_overlapping(project: Project, ref: SourceRef) -> list[str]:
    """그 줄 범위와 겹치는 검토 단위들."""
    rows = project.store.query(
        "SELECT unit_id FROM units WHERE json_extract(data, '$.bundle_path') = ? "
        "AND json_extract(data, '$.line_start') <= ? AND json_extract(data, '$.line_end') >= ? "
        "ORDER BY unit_id",
        [ref.bundle_path, ref.line_end, ref.line_start],
    )
    return [row["unit_id"] for row in rows]


def check_ref(ref: SourceRef, source: SourceCache, what: str) -> str | None:
    """위치가 증적 묶음에 있는 곳이면 None, 아니면 문제를 적은 말."""
    path = source.evidence_dir / ref.bundle_path
    if not path.is_file():
        return f"{what}의 파일이 증적 묶음에 없다: {ref.bundle_path}"
    if ref.line_start > len(source.lines(ref.bundle_path)):
        return f"{what}의 줄 번호가 파일의 끝을 넘는다: {ref.bundle_path} {ref.line_start}행"
    return None


def validate_escalation(
    project: Project, payload: dict, raw_output: dict | None, source: SourceCache
) -> EscalateCheck:
    if raw_output is None:
        return _fail("응답이 없다")
    try:
        output = EscalateOutput.model_validate(raw_output)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first["loc"])
        return _fail(f"응답이 형식에 맞지 않는다: {where}: {first['msg']}")
    store = project.store
    check = EscalateCheck(True, output=output)

    # 새 발견: 위치가 검토 단위 안이고, 인용이 원문과 같아야 한다 (REV-10과 같은 기준).
    for new in output.new_findings:
        if new.ref in check.drafts:
            return _fail(f"새 발견의 표지가 겹친다: {new.ref}")
        if not (source.evidence_dir / new.bundle_path).is_file():
            return _fail(f"새 발견 {new.ref}의 파일이 증적 묶음에 없다: {new.bundle_path}")
        unit_id = unit_at(project, new.bundle_path, new.line_start, new.line_end)
        if unit_id is None:
            return _fail(
                f"새 발견 {new.ref}의 위치가 검토 단위 하나의 안쪽이 아니다: "
                f"{new.bundle_path} {new.line_start}-{new.line_end}행"
            )
        try:
            draft = new.as_draft(unit_id)
        except ValidationError as exc:
            return _fail(f"새 발견 {new.ref}이 형식에 맞지 않는다: {exc.errors()[0]['msg']}")
        unit = store.get_unit(unit_id)
        span = {"ranges": [[unit.line_start, unit.line_end]], "bundle_path": unit.bundle_path}
        problem = check_snippet(draft, span, source)
        if problem:
            # 인용은 맞는데 줄 번호만 어긋난 것은 바로잡는다.
            draft = relocate_snippet(draft, span, source)
            if draft is None:
                return _fail(f"새 발견 {new.ref}: {problem}")
        check.drafts[new.ref] = draft

    kinds: dict[str, FindingKind] = {}

    def known(finding_id: str) -> str | None:
        """등록된 발견이거나 이 응답의 새 발견이면 None, 아니면 문제를 적은 말."""
        if _NEW.match(finding_id):
            if finding_id not in check.drafts:
                return f"`new_findings`에 없는 표지를 가리킨다: {finding_id}"
            kinds[finding_id] = check.drafts[finding_id].kind
            return None
        finding = store.get_finding(finding_id)
        if finding is None:
            return f"없는 발견을 가리킨다: {finding_id}"
        if finding.status is not FindingStatus.REGISTERED:
            return f"조합에서 빠진 발견을 가리킨다: {finding_id} ({finding.status})"
        kinds[finding_id] = finding.kind
        return None

    def dropped(finding_id: str) -> bool:
        """계획한 뒤에 사용자가 오탐으로 표시해 조합에서 빠진 발견인지."""
        finding = None if _NEW.match(finding_id) else store.get_finding(finding_id)
        return finding is not None and finding.status is not FindingStatus.REGISTERED

    # ESC-02: 할당된 부실 코드와 새로 찾은 부실 코드 모두에 단독 평가가 있어야 한다.
    expected = [fid for fid in payload.get("assess_ids", []) if not dropped(fid)] + [
        ref for ref, draft in check.drafts.items() if draft.kind is FindingKind.SLOPPY
    ]
    missing = output.missing_assessments(expected)
    if missing:
        return _fail(f"단독 평가가 빠진 부실 코드가 있다: {', '.join(missing)}")
    assessed = [a.finding_id for a in output.solo_assessments]
    if len(assessed) != len(set(assessed)):
        return _fail("같은 발견의 단독 평가를 두 번 적었다")
    for finding_id in assessed:
        if dropped(finding_id):
            continue  # 반영할 때 버린다.
        problem = known(finding_id)
        if problem:
            return _fail(f"단독 평가가 {problem}")

    # ESC-03: 주어진 연결 후보를 모두 판정해야 한다.
    judged = {(v.from_id, v.to_id) for v in output.candidate_verdicts}
    left = [
        f"{c['from']}→{c['to']}"
        for c in payload.get("candidates", [])
        if (c["from"], c["to"]) not in judged
    ]
    if left:
        return _fail(f"판정하지 않은 연결 후보가 있다: {', '.join(left[:5])}")

    target = payload.get("chain_id")
    replaced = [chain.replaces for chain in output.chains if chain.replaces]
    if len(replaced) > 1:
        return _fail("고쳐 쓴 체인이 둘 이상이다")
    if replaced and replaced[0] != target:
        return _fail(f"이 작업의 대상이 아닌 체인을 고쳐 썼다: {replaced[0]}")
    if payload.get("kind") == KIND_FOCUS and not replaced:
        # ESC-23: 지정한 체인은 결과가 어떻든 다시 적어야 한다. 없으면 한 일이 남지 않는다.
        return _fail(f"대상 체인 {target}을 다시 적지 않았다 (`replaces`가 없다)")

    blocked = {m.chain_index for m in output.missing_links if m.chain_index is not None}
    for index, chain in enumerate(output.chains):
        for link in chain.links:
            problem = known(link.finding_id)
            if problem:
                return _fail(f"체인 {index}의 고리가 {problem}")
            if link.evidence is not None:
                problem = check_ref(link.evidence, source, f"체인 {index}의 고리 근거")
                if problem:
                    return _fail(problem)
            # ESC-16: 알려진 취약점은 도달을 원문으로 확인한 위치가 있어야 확인된 고리이다.
            is_known_vuln = kinds[link.finding_id] is FindingKind.KNOWN_VULN
            if is_known_vuln and link.verified and link.evidence is None:
                return _fail(
                    f"체인 {index}: 알려진 취약점 {link.finding_id}를 확인된 고리로 적었지만 "
                    "도달을 확인한 위치(evidence)가 없다"
                )
        if chain.likelihood.grade is Likelihood.CONFIRMED and index in blocked:
            return _fail(f"체인 {index}: 확정(정적) 등급인데 빠진 고리가 있다")

    cleaned = []
    for missing_link in output.missing_links:
        index = missing_link.chain_index
        if index is not None and index >= len(output.chains):
            return _fail(f"빠진 고리가 없는 체인을 가리킨다: chain_index {index}")
        # 다음에 찾아볼 곳은 다음 라운드의 길잡이일 뿐이다. 없는 곳을 적었다고 체인과 평가까지
        # 버리지 않고, 그 길잡이만 뺀다.
        kept = []
        for ref in missing_link.next_locations:
            problem = check_ref(ref, source, "빠진 고리의 다음에 찾아볼 곳")
            if problem:
                check.dropped_hints.append(problem)
            else:
                kept.append(ref)
        if len(kept) != len(missing_link.next_locations):
            missing_link = missing_link.model_copy(update={"next_locations": kept})
        cleaned.append(missing_link)
    if check.dropped_hints:
        output = output.model_copy(update={"missing_links": cleaned})
        check.output = output

    # ESC-19: 열람했다고 적은 위치는 실제로 있는 곳이어야 한다.
    for ref in output.opened:
        problem = check_ref(ref, source, "열람한 위치")
        if problem:
            return _fail(problem)
    return check
