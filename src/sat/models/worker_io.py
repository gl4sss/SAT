"""요구 명세서 부록 C의 워커 출력 형식.

ID, 해시, 실행 식별자처럼 오케스트레이터가 부여하는 필드는 여기에 없다.
"""

from __future__ import annotations

from pydantic import Field, field_validator, model_validator

from sat.attack_surface import EntrySurface
from sat.models.records import (
    CHAIN_ID,
    FINDING_ID,
    UNIT_ID,
    AssumptionKind,
    AttackerModel,
    CandidateVerdict,
    ControllerClaim,
    CrossResult,
    DynamicCheck,
    EntryVerdict,
    EscalationAttempt,
    FindingKind,
    FlowsTo,
    Graded,
    Impact,
    InputSource,
    Likelihood,
    MemoryNote,
    Mitigation,
    PolicyVerdict,
    PrimitiveSide,
    Record,
    ResolutionKind,
    SourceRef,
    Verdict,
    check_relative_path,
)

# ---------------------------------------------------------------- C.2 코드 검토용 출력


class UnitResult(Record):
    unit_id: str = Field(pattern=UNIT_ID)
    verdict: Verdict
    summary: str = Field(min_length=1)
    calls: list[str]
    # REV-28: 의사코드가 미덥지 않은 곳. 없으면 빈 목록이다.
    decompiler_doubts: list[str]
    # REV-29: 진입점 후보로 표시된 단위에만 적는다. 그 밖에는 null이다.
    entry_candidate: EntryVerdict | None


class FindingDraft(Record):
    kind: FindingKind
    category: str = Field(min_length=1)
    unit_id: str = Field(pattern=UNIT_ID)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    snippet: str = Field(min_length=1)
    rationale: str = Field(min_length=1)
    precondition: PrimitiveSide | None = None
    capability: PrimitiveSide | None = None
    constraints: str | None = None
    trust_assumption: str | None = None
    # REV-30: 전제가 기대는 값의 출처. 부실 코드에는 하나 이상 적는다.
    inputs: list[InputSource] = Field(default_factory=list)
    # REV-31: `조력` 갈래의 분류이면 적는다. 그 밖에는 null이다.
    flows_to: FlowsTo | None = None
    # 진입점에 적는다. 값이 들어오는 경로나 종류이다.
    entry_kind: str | None = None
    verified: list[str]
    unverified: list[str]

    @model_validator(mode="after")
    def _consistent(self) -> FindingDraft:
        if self.line_end < self.line_start:
            raise ValueError("line_end는 line_start보다 작을 수 없다")
        if self.kind is FindingKind.KNOWN_VULN:
            raise ValueError("알려진 취약점은 워커가 등록하지 않는다")
        # 레코드의 규칙과 같다. 여기서 걸러야 저장할 때가 아니라 검증에서 불합격이 된다.
        if self.kind is FindingKind.SLOPPY:
            if self.precondition is None or self.capability is None:
                raise ValueError("부실 코드에는 전제와 능력이 모두 있어야 한다 (REV-16)")
            if not self.inputs:
                raise ValueError(
                    "부실 코드에는 전제가 기대는 값의 출처(inputs)가 있어야 한다 (REV-30)"
                )
        if self.kind is FindingKind.ENTRY:
            if self.capability is None:
                raise ValueError("진입점에는 능력이 있어야 한다")
            if not (self.entry_kind or "").strip():
                raise ValueError("진입점에는 종류(entry_kind)가 있어야 한다")
        if self.kind is FindingKind.IMPACT and self.precondition is None:
            raise ValueError("영향 지점에는 전제가 있어야 한다")
        return self


class UnobtainedSignal(Record):
    """REV-13."""

    unit_id: str = Field(pattern=UNIT_ID)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    rationale: str = Field(min_length=1)


class InjectionSuspect(Record):
    """REV-12."""

    unit_id: str = Field(pattern=UNIT_ID)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    text: str = Field(min_length=1)


class ReviewOutput(Record):
    units: list[UnitResult]
    findings: list[FindingDraft]
    unobtained: list[UnobtainedSignal]
    injection_suspects: list[InjectionSuspect]

    def missing_units(self, expected: list[str]) -> list[str]:
        """범위 목록의 단위 중 응답에 없는 것. 하나라도 있으면 형식 불합격이다."""
        answered = {u.unit_id for u in self.units}
        return [unit_id for unit_id in expected if unit_id not in answered]


# ---------------------------------------------------------------- 교차 확인용 출력 (REV-27)


class CrossVerdict(Record):
    """등록된 발견 하나를 디스어셈블리에 견준 결과."""

    finding_id: str = Field(pattern=FINDING_ID)
    result: CrossResult
    # 근거가 된 명령의 주소 (16진수 문자열 `0x…`). `가릴 수 없음`이면 null일 수 있다.
    address: str | None
    reason: str = Field(min_length=1)


class CrossCheckOutput(Record):
    verdicts: list[CrossVerdict]
    # 디스어셈블리에서 새로 찾은 발견. 위치는 의사코드(또는 대체 원문)의 줄로 적는다.
    new_findings: list[FindingDraft]


# ---------------------------------------------------------------- C.4 취약점 키우기용 출력

# 이미 등록된 발견의 ID이거나, 같은 응답의 `new_findings`에 붙인 임시 표지(`N1`, `N2`, ...).
NEW_REF = r"^N\d+$"
FINDING_REF = r"^(F-\d{6}|N\d+)$"

OpenedLocation = SourceRef


class EscalateFindingDraft(Record):
    """경로를 따라가다 새로 찾은 발견. 같은 응답 안에서 `ref`로 가리킨다.

    워커는 위치를 경로와 줄 범위로 적고, 오케스트레이터가 그 줄을 담은 검토 단위를 찾는다.
    """

    ref: str = Field(pattern=NEW_REF)
    kind: FindingKind
    category: str = Field(min_length=1)
    bundle_path: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    snippet: str = Field(min_length=1)
    rationale: str = Field(min_length=1)
    precondition: PrimitiveSide | None = None
    capability: PrimitiveSide | None = None
    constraints: str | None = None
    trust_assumption: str | None = None
    inputs: list[InputSource] = Field(default_factory=list)
    flows_to: FlowsTo | None = None
    entry_kind: str | None = None
    verified: list[str]
    unverified: list[str]

    _relative = field_validator("bundle_path")(check_relative_path)

    def as_draft(self, unit_id: str) -> FindingDraft:
        """검토 단위가 정해진 뒤의, 코드 검토와 같은 형식의 초안."""
        fields = self.model_dump(exclude={"ref", "bundle_path"})
        return FindingDraft(unit_id=unit_id, **fields)


class ChainLinkDraft(Record):
    finding_id: str = Field(pattern=FINDING_REF)
    satisfies: str = Field(min_length=1)
    gains: str = Field(min_length=1)
    verified: bool
    evidence: SourceRef | None = None
    # 메모리 오염을 다루는 고리에서 디스어셈블리로 확인한 주소의 범위 (16진수 문자열).
    asm_start: str | None = None
    asm_end: str | None = None


class CallerAssumptionDraft(Record):
    """SRF-07, SRF-08."""

    kind: AssumptionKind
    function: str = Field(min_length=1)
    position: str = Field(min_length=1)
    extent: str = Field(min_length=1)
    # 워커가 호출자 문맥의 원문으로 풀었으면 true로 적고 근거 위치를 적는다.
    resolved: bool = False
    resolution: ResolutionKind | None = None
    resolution_evidence: SourceRef | None = None
    resolution_note: str | None = None


class ChainDraft(Record):
    """워커가 적는 체인. 상태와 공격자 구분은 워커가 적지 않는다 (ESC-26, SRF-17).

    핵심 필드가 형식에 맞지 않으면 응답이 불합격이다. 보조 필드(`mitigations`, `memory`,
    `affected_api`, `policy_scope`, 고리의 주소 범위, 가정을 푼 근거)는 대조에 실패하면 그
    항목만 버린다 (WRK-13).
    """

    # 기존 체인을 고쳐 쓴 것이면 그 체인의 ID. 새 체인이면 비운다.
    replaces: str | None = Field(default=None, pattern=CHAIN_ID)
    hypothesis: str = Field(min_length=1)
    attacker_model: list[AttackerModel] = Field(min_length=1)
    # SRF-16: 누가, 어느 경로로, 무엇을 보내거나 하고, 무엇을 얻는지.
    attack_scenario: str = Field(min_length=1)
    # SRF-05: 출발 값을 정하는 쪽과 근거.
    controller: ControllerClaim
    caller_assumptions: list[CallerAssumptionDraft] = Field(default_factory=list)
    # 출발 값이 대상 바이너리로 들어오는 경로. 신뢰 주체만이 값을 정하면 비운다.
    entry_surfaces: list[EntrySurface] = Field(default_factory=list)
    links: list[ChainLinkDraft] = Field(min_length=1)
    likelihood: Graded[Likelihood]
    impact: Graded[Impact]
    escalation_attempts: list[EscalationAttempt]
    dynamic_checks: list[DynamicCheck]
    assumptions: list[str]
    mitigations: list[Mitigation] = Field(default_factory=list)
    # 관련 보호 기법이 없으면 그 사유.
    mitigations_note: str | None = None
    memory: MemoryNote | None = None
    affected_api: list[str] = Field(default_factory=list)
    policy_scope: PolicyVerdict | None = None
    cwe: str | None = None
    repro_draft: str | None = None

    @model_validator(mode="after")
    def _confirmed_is_complete(self) -> ChainDraft:
        if self.likelihood.grade is Likelihood.CONFIRMED:
            if not all(link.verified for link in self.links):
                raise ValueError("확정(정적) 등급은 모든 고리가 원문으로 확인되어야 한다")
            if not self.repro_draft:
                raise ValueError("확정(정적) 등급에는 재현 입력의 초안이 있어야 한다 (ESC-13)")
        return self


class SoloAssessment(Record):
    """ESC-02."""

    finding_id: str = Field(pattern=FINDING_REF)
    likelihood: Graded[Likelihood]
    impact: Graded[Impact]


class TriageAssessment(Record):
    """ESC-22: 선별 평가 하나."""

    finding_id: str = Field(pattern=FINDING_ID)
    likelihood: Graded[Likelihood]
    impact: Graded[Impact]
    # 영향이 낮더라도 다른 발견과 이어 붙일 재료가 되는지.
    chainable: bool
    reason: str = Field(min_length=1)


class TriageOutput(Record):
    assessments: list[TriageAssessment] = Field(min_length=1)


class MissingLinkDraft(Record):
    """ESC-07. 다음에 찾아볼 곳은 위치로 적고, 오케스트레이터가 검토 단위 ID로 바꾼다."""

    # 이 고리가 없어 성립하지 못한 체인이 `chains`의 몇 번째인지 (0부터). 없으면 비운다.
    chain_index: int | None = Field(default=None, ge=0)
    precondition: str = Field(min_length=1)
    capability: str = Field(min_length=1)
    searched: str = Field(min_length=1)
    next_locations: list[SourceRef]


class EscalateOutput(Record):
    chains: list[ChainDraft]
    solo_assessments: list[SoloAssessment]
    candidate_verdicts: list[CandidateVerdict]
    missing_links: list[MissingLinkDraft]
    new_findings: list[EscalateFindingDraft]
    opened: list[SourceRef]

    def missing_assessments(self, expected: list[str]) -> list[str]:
        """할당된 부실 코드 중 단독 평가가 없는 것. 하나라도 있으면 형식 불합격이다."""
        answered = {a.finding_id for a in self.solo_assessments}
        return [finding_id for finding_id in expected if finding_id not in answered]


class PolicyChainVerdict(Record):
    """SRF-15: 체인 하나의 범위 판정."""

    chain_id: str = Field(pattern=CHAIN_ID)
    policy_scope: PolicyVerdict


class PolicyOutput(Record):
    """범위 문서가 바뀌었을 때 체인의 범위 판정만 다시 하는 작업의 출력."""

    verdicts: list[PolicyChainVerdict]


# ---------------------------------------------------------------- C.5 보고서 작성용 출력


class CitedNumber(Record):
    name: str = Field(min_length=1)
    value: float


class CitedSnippet(Record):
    bundle_path: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    snippet: str = Field(min_length=1)

    _relative = field_validator("bundle_path")(check_relative_path)


class ChainGroup(Record):
    """같은 취약점을 다루는 체인의 묶음."""

    chain_ids: list[str] = Field(min_length=1)
    reason: str = Field(min_length=1)


class GroupOutput(Record):
    """RPT-11: 보고서를 쓸 체인을 취약점 단위로 묶은 결과."""

    groups: list[ChainGroup] = Field(min_length=1)


class ReportOutput(Record):
    markdown: str = Field(min_length=1)
    cited_ids: list[str]
    cited_numbers: list[CitedNumber]
    cited_snippets: list[CitedSnippet]
