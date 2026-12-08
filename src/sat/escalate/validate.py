"""취약점 키우기 출력의 기계적 검증 (ESC-02, ESC-05, ESC-10 ~ ESC-13, ESC-16, WRK-07, WRK-13).

워커가 완료를 보고해도, 핵심 필드가 하나라도 불합격이면 그 작업 단위는 완료가 아니다.
판정은 모두 기계적으로 확인할 수 있는 것뿐이다 (ORC-02).

필드는 핵심과 보조로 나눈다 (WRK-13). 핵심(체인의 고리, 평가, 인용, 열람한 위치, 값을 정하는
쪽)은 엄격하게 본다. 보조(고리의 주소 범위, 가정을 푼 근거, 범위 판정의 근거, 영향받는 API,
다음에 찾아볼 곳)는 대조에 실패하면 그 항목만 버리고 무엇을 왜 버렸는지 남긴다.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from pydantic import ValidationError

from sat.escalate import control
from sat.escalate.prompt import KIND_FOCUS, policy_documents
from sat.models.records import (
    AddressRange,
    CallerAssumption,
    Controller,
    FindingKind,
    FindingStatus,
    Likelihood,
    PolicyScope,
    PolicyVerdict,
    ResolutionKind,
    SourceRef,
)
from sat.models.worker_io import NEW_REF, ChainDraft, EscalateOutput, FindingDraft, PolicyOutput
from sat.project import EVIDENCE_DIR, POLICY_DIR, Project
from sat.review.chunker import SourceCache
from sat.review.validate import check_snippet, relocate_snippet

_NEW = re.compile(NEW_REF)


POLICY_PREFIX = f"{POLICY_DIR}/"
NOTE_NO_POLICY_VERDICT = "워커가 범위 판정을 적지 않았다"


@dataclass
class ChainExtras:
    """체인 하나의, 대조를 거친 보조 필드."""

    assumptions: list[CallerAssumption] = field(default_factory=list)
    # 고리의 순번(0부터) → 대조를 통과한 명령 주소의 범위.
    asm_ranges: dict[int, AddressRange] = field(default_factory=dict)
    policy_scope: PolicyVerdict | None = None
    affected_api: list[str] = field(default_factory=list)


@dataclass
class EscalateCheck:
    ok: bool
    error: str | None = None
    output: EscalateOutput | None = None
    # 새 발견의 표지 → 검토 단위가 정해진 초안.
    drafts: dict[str, FindingDraft] = field(default_factory=dict)
    # 있는 곳이 아니어서 버린 "다음에 찾아볼 곳". 결과는 받아들이고 이것만 뺀다.
    dropped_hints: list[str] = field(default_factory=list)
    # 체인의 순번 → 보조 필드.
    extras: dict[int, ChainExtras] = field(default_factory=dict)
    # 범위 판정만 다시 한 작업에서, 체인 ID → 대조를 거친 판정.
    policy_verdicts: dict[str, PolicyVerdict | None] = field(default_factory=dict)
    # WRK-13: 대조에 실패해 버린 보조 필드. 무엇을 왜 버렸는지 적는다.
    dropped_fields: list[str] = field(default_factory=list)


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


def asm_owner(project: Project, bundle_path: str, start: int, end: int) -> dict | None:
    """그 줄 범위가 어느 함수의 덧붙인 디스어셈블리 안이면 그 함수의 원문 위치. 아니면 None이다.

    의사코드가 원문인 함수에는 디스어셈블리가 따로 붙어 있다. 그 줄은 검토 단위의 줄이 아니다.
    """
    rows = project.store.query(
        "SELECT unit_id, json_extract(data, '$.symbol') AS symbol, "
        "json_extract(data, '$.bundle_path') AS bundle_path, "
        "json_extract(data, '$.line_start') AS line_start, "
        "json_extract(data, '$.line_end') AS line_end FROM units "
        "WHERE json_extract(data, '$.native.asm_path') = ? "
        "AND json_extract(data, '$.native.asm_line_start') <= ? "
        "AND json_extract(data, '$.native.asm_line_end') >= ? ORDER BY unit_id",
        [bundle_path, start, end],
    )
    return dict(rows[0]) if rows else None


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


def parse_hex(text: str | None) -> int | None:
    if text is None or not text.strip():
        return None
    return int(text.strip().lower().removeprefix("0x"), 16)


def exported_names(project: Project) -> set[str]:
    """대상 바이너리들이 내보내는 함수의 이름."""
    from sat.extract.native import LIBRARIES_JSON

    evidence = project.directory / EVIDENCE_DIR
    path = evidence / LIBRARIES_JSON
    names: set[str] = set()
    if not path.is_file():
        return names
    for lib in json.loads(path.read_text(encoding="utf-8")):
        table = evidence / lib["directory"] / "index" / "exports.tsv"
        if not table.is_file():
            continue
        for line in table.read_text(encoding="utf-8").splitlines()[1:]:
            parts = line.split("\t")
            if len(parts) >= 2 and parts[1]:
                try:
                    names.add(json.loads(parts[1]))
                except ValueError:
                    names.add(parts[1])
    return names


def check_policy_verdict(
    project: Project, verdict: PolicyVerdict | None, documents: list[str], what: str
) -> tuple[PolicyVerdict | None, str | None]:
    """SRF-14: 범위 판정의 근거 위치를 범위 문서와 대조한다. (받아들일 판정, 버린 사유)."""
    if not documents:
        # 범위 문서가 없으면 범위 판정을 하지 않는다.
        return None, None
    if verdict is None:
        return (
            PolicyVerdict(scope=PolicyScope.UNKNOWN, reason=NOTE_NO_POLICY_VERDICT),
            f"{what}: {NOTE_NO_POLICY_VERDICT}. `불명`으로 둔다",
        )
    if verdict.scope is PolicyScope.UNKNOWN:
        return verdict.model_copy(update={"ref": None}), None
    problem = None
    if verdict.ref is None:
        problem = "근거가 된 문서의 위치가 없다"
    else:
        name = verdict.ref.path.removeprefix("./").removeprefix(POLICY_PREFIX)
        path = project.directory / EVIDENCE_DIR / POLICY_DIR / name
        if name not in documents or not path.is_file():
            problem = f"범위 문서에 없는 파일이다: {verdict.ref.path}"
        else:
            total = len(path.read_text(encoding="utf-8", errors="replace").split("\n"))
            if verdict.ref.line_start > total or verdict.ref.line_end < verdict.ref.line_start:
                problem = (
                    f"줄 번호가 문서의 범위를 벗어난다: {verdict.ref.path} "
                    f"{verdict.ref.line_start}-{verdict.ref.line_end}행"
                )
            elif name != verdict.ref.path:
                verdict = verdict.model_copy(
                    update={"ref": verdict.ref.model_copy(update={"path": name})}
                )
    if problem is None:
        return verdict, None
    note = (
        f"{what}: 범위 판정 `{verdict.scope}`의 근거를 대조하지 못했다 ({problem}). `불명`으로 둔다"
    )
    return (
        PolicyVerdict(
            scope=PolicyScope.UNKNOWN,
            reason=f"워커는 `{verdict.scope}`으로 적었으나 근거를 대조하지 못했다: {problem}",
        ),
        note,
    )


def _function_range(project: Project, finding_id: str, drafts: dict[str, FindingDraft]):
    """고리가 가리키는 발견이 든 함수의 주소 범위. 알 수 없으면 None."""
    store = project.store
    native = None
    if _NEW.match(finding_id):
        draft = drafts.get(finding_id)
        unit = store.get_unit(draft.unit_id) if draft is not None else None
        native = unit.native if unit is not None else None
    else:
        finding = store.get_finding(finding_id)
        if finding is not None and finding.location:
            native = finding.location[0].native
    if native is None or not native.size:
        return None
    return native.virtual_address, native.virtual_address + native.size


def check_extras(
    project: Project,
    index: int,
    chain: ChainDraft,
    check: EscalateCheck,
    source: SourceCache,
    documents: list[str],
    exports: set[str] | None,
    entries: list,
) -> ChainExtras:
    """체인 하나의 보조 필드를 대조한다. 실패한 항목은 버리고 사유를 남긴다 (WRK-13)."""
    extras = ChainExtras()
    what = f"체인 {index}"

    # EVD-10: 고리의 주소 범위는 그 고리의 발견이 든 함수의 범위 안이어야 한다.
    for number, link in enumerate(chain.links):
        if link.asm_start is None and link.asm_end is None:
            continue
        try:
            start, end = parse_hex(link.asm_start), parse_hex(link.asm_end)
        except ValueError:
            check.dropped_fields.append(
                f"{what}의 고리 {number + 1}: 주소 범위를 읽을 수 없어 버렸다 "
                f"({link.asm_start!r} ~ {link.asm_end!r})"
            )
            continue
        start = end if start is None else start
        end = start if end is None else end
        if end < start:
            start, end = end, start
        bounds = _function_range(project, link.finding_id, check.drafts)
        if bounds is not None and not (bounds[0] <= start and end < bounds[1]):
            check.dropped_fields.append(
                f"{what}의 고리 {number + 1}: 주소 범위 {start:#x}~{end:#x}가 발견이 든 함수의 "
                f"범위({bounds[0]:#x}~{bounds[1]:#x}) 밖이어서 버렸다"
            )
            continue
        extras.asm_ranges[number] = AddressRange(start=start, end=end)

    # SRF-08: 가정은 주어진 전제나 확인된 호출자로만 풀린다.
    assumptions: list[CallerAssumption] = []
    for draft in chain.caller_assumptions:
        assumption = CallerAssumption(
            kind=draft.kind, function=draft.function, position=draft.position, extent=draft.extent
        )
        if draft.resolved and draft.resolution is ResolutionKind.CONFIRMED_CALLER:
            problem = (
                "근거 위치가 없다"
                if draft.resolution_evidence is None
                else check_ref(draft.resolution_evidence, source, "가정을 푼 근거")
            )
            if problem is None:
                assumption = assumption.model_copy(
                    update={
                        "resolved": True,
                        "resolution": ResolutionKind.CONFIRMED_CALLER,
                        "resolution_evidence": draft.resolution_evidence,
                        "resolution_note": draft.resolution_note,
                    }
                )
            else:
                check.dropped_fields.append(
                    f"{what}의 호출자 가정({draft.function}의 {draft.position}): 확인된 호출자로 "
                    f"풀었다고 적었으나 근거를 대조하지 못해 풀리지 않은 것으로 둔다 ({problem})"
                )
        elif draft.resolved and control.match(assumption, entries) is None:
            # 주어진 전제로 푸는 것은 오케스트레이터가 명세와 맞추어 한다.
            check.dropped_fields.append(
                f"{what}의 호출자 가정({draft.function}의 {draft.position}): 풀었다고 적었으나 "
                "통제 인자 명세에 맞는 항목이 없어 풀리지 않은 것으로 둔다"
            )
        assumptions.append(assumption)
    extras.assumptions, _ = control.resolve(assumptions, entries)

    extras.policy_scope, note = check_policy_verdict(project, chain.policy_scope, documents, what)
    if note:
        check.dropped_fields.append(note)

    for name in chain.affected_api:
        plain = control.normalize_function(name)
        if exports is None or not exports or plain in exports or name in exports:
            extras.affected_api.append(name)
        else:
            check.dropped_fields.append(
                f"{what}: `affected_api`의 `{name}`은 대상이 내보내는 함수가 아니어서 버렸다"
            )
    return extras


def validate_policy(project: Project, payload: dict, raw_output: dict | None) -> EscalateCheck:
    """SRF-15: 범위 판정만 다시 하는 작업의 출력. 주어진 체인마다 판정이 있어야 한다."""
    if raw_output is None:
        return _fail("응답이 없다")
    try:
        output = PolicyOutput.model_validate(raw_output)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first["loc"])
        return _fail(f"응답이 형식에 맞지 않는다: {where}: {first['msg']}")
    answered = [verdict.chain_id for verdict in output.verdicts]
    missing = [chain_id for chain_id in payload["chain_ids"] if chain_id not in answered]
    if missing:
        return _fail(f"범위 판정이 빠진 체인이 있다: {', '.join(missing)}")
    extra = sorted(set(answered) - set(payload["chain_ids"]))
    if extra:
        return _fail(f"주어지지 않은 체인을 판정했다: {', '.join(extra)}")
    if len(answered) != len(set(answered)):
        return _fail("같은 체인을 두 번 판정했다")
    check = EscalateCheck(True)
    documents = policy_documents(project)
    for verdict in output.verdicts:
        kept, note = check_policy_verdict(
            project, verdict.policy_scope, documents, f"체인 {verdict.chain_id}"
        )
        check.policy_verdicts[verdict.chain_id] = kept
        if note:
            check.dropped_fields.append(note)
    return check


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
            where = f"{new.bundle_path} {new.line_start}-{new.line_end}행"
            owner = asm_owner(project, new.bundle_path, new.line_start, new.line_end)
            if owner is not None:
                # 함수 안이기는 하나 디스어셈블리의 줄이다. 무엇을 고쳐야 하는지 알려 준다.
                return _fail(
                    f"새 발견 {new.ref}의 위치를 디스어셈블리의 줄로 적었다: {where}. 이 줄은 "
                    f"{owner['symbol']}의 디스어셈블리이다. 위치는 그 함수의 의사코드 "
                    f"{owner['bundle_path']} {owner['line_start']}-{owner['line_end']}행 안의 "
                    "줄로 적고, 디스어셈블리의 주소와 줄은 `rationale`에 적는다"
                )
            return _fail(f"새 발견 {new.ref}의 위치가 검토 단위 하나의 안쪽이 아니다: {where}")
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
        # SRF-05: 값을 정하는 쪽이 `미상`이면 무엇을 가정했는지 적어야 한다.
        if chain.controller.who is Controller.UNKNOWN and not chain.caller_assumptions:
            return _fail(
                f"체인 {index}: `controller`가 `미상`인데 `caller_assumptions`가 비어 있다"
            )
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

    # WRK-13: 보조 필드는 대조에 실패한 항목만 버린다.
    documents = policy_documents(project)
    entries = control.entries_from_meta(project)
    exports = (
        exported_names(project) if any(chain.affected_api for chain in output.chains) else None
    )
    for index, chain in enumerate(output.chains):
        check.extras[index] = check_extras(
            project, index, chain, check, source, documents, exports, entries
        )
        # 6.1절: 메모리 오염을 다루는 체인의 `확정(정적)`은 디스어셈블리로도 확인한 것이다.
        if (
            chain.likelihood.grade is Likelihood.CONFIRMED
            and chain.memory is not None
            and not check.extras[index].asm_ranges
        ):
            return _fail(
                f"체인 {index}: 메모리 오염을 다루는 체인을 확정(정적)으로 적었지만, "
                "디스어셈블리로 확인한 주소 범위(`asm_start`, `asm_end`)가 대조를 통과한 "
                "고리가 없다"
            )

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
