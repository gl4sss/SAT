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
    AttackerModel,
    CandidateVerdict,
    DynamicCheck,
    EscalationAttempt,
    FindingKind,
    Graded,
    Impact,
    Likelihood,
    PrimitiveSide,
    Record,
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
        if self.kind is FindingKind.ENTRY and self.capability is None:
            raise ValueError("진입점에는 능력이 있어야 한다")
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


class ChainDraft(Record):
    # 기존 체인을 고쳐 쓴 것이면 그 체인의 ID. 새 체인이면 비운다.
    replaces: str | None = Field(default=None, pattern=CHAIN_ID)
    hypothesis: str = Field(min_length=1)
    attacker_model: list[AttackerModel] = Field(min_length=1)
    # 출발점이 되는 값이 앱에 들어오는 외부 경로. 외부 경로가 아니면 비운다.
    entry_surfaces: list[EntrySurface] = Field(default_factory=list)
    links: list[ChainLinkDraft] = Field(min_length=1)
    likelihood: Graded[Likelihood]
    impact: Graded[Impact]
    escalation_attempts: list[EscalationAttempt]
    dynamic_checks: list[DynamicCheck]
    assumptions: list[str]
    repro_draft: str | None = None

    @model_validator(mode="after")
    def _confirmed_is_complete(self) -> ChainDraft:
        if self.likelihood.grade is Likelihood.CONFIRMED:
            if not all(link.verified for link in self.links):
                raise ValueError("확정(정적) 등급은 모든 고리가 원문으로 확인되어야 한다")
            if not self.repro_draft:
                raise ValueError("확정(정적) 등급에는 재현 절차 초안이 있어야 한다 (ESC-13)")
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
