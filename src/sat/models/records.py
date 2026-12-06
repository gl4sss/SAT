"""요구 명세서 부록 A의 레코드 정의.

증적 묶음에 JSON으로 내보내는 형식이며, 상태 저장소에도 이 형식으로 저장한다.
"""

from __future__ import annotations

import hashlib
import re
from enum import StrEnum
from pathlib import PurePosixPath

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sat.attack_surface import EntrySurface


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def check_relative_path(path: str) -> str:
    """EVD-07, OPS-12: 증적 묶음과 프로젝트 안의 경로는 모두 상대 경로이다."""
    parts = PurePosixPath(path).parts
    if (
        not path
        or path.startswith("/")
        or "\\" in path
        or ".." in parts
        or re.match(r"^[A-Za-z]:", path)
    ):
        raise ValueError(f"상대 경로여야 한다: {path!r}")
    return path


# ---------------------------------------------------------------- 열거형


class FindingKind(StrEnum):
    SLOPPY = "부실 코드"
    ENTRY = "진입점"
    IMPACT = "영향 지점"
    KNOWN_VULN = "알려진 취약점"


class FindingStatus(StrEnum):
    REGISTERED = "등록"
    REJECTED = "기각"
    USER_REJECTED = "사용자 기각"


class Likelihood(StrEnum):
    """요구 명세서 6.1절."""

    CONFIRMED = "확정(정적)"
    LIKELY = "유력"
    POSSIBLE = "가능"
    LOW = "낮음"


class Impact(StrEnum):
    """요구 명세서 6.2절."""

    CRITICAL = "치명"
    HIGH = "높음"
    MEDIUM = "중간"
    LOW = "낮음"


class ChainStatus(StrEnum):
    ESTABLISHED = "성립"
    NOT_ESTABLISHED = "미성립"
    NEEDS_REEVALUATION = "재평가 필요"


class AttackerModel(StrEnum):
    """ESC-06."""

    LOCAL_APP = "같은 기기의 악성 앱"
    REMOTE = "원격 서버·콘텐츠 제공자"
    MITM = "네트워크 중간자"
    PHYSICAL = "물리 접근"
    USER_OPENS = "악성 링크·파일을 여는 사용자"


class CodeKind(StrEnum):
    JAVA = "Java 수준 소스"
    SMALI = "저수준 표현"
    NATIVE = "네이티브 의사코드"
    MANAGED = "관리 코드"
    SCRIPT = "스크립트"
    CONFIG = "설정 파일"


class UnitKind(StrEnum):
    """COV-01."""

    METHOD = "메서드"
    CLASS_MEMBERS = "필드·초기화 블록"
    NATIVE_FUNCTION = "네이티브 함수"
    SCRIPT_BLOCK = "스크립트 함수·블록"
    CONFIG_FILE = "설정 파일"


class Scope(StrEnum):
    """EXT-03의 분류 상태."""

    IN_SCOPE = "검토 대상"
    EXCLUDED = "제외"
    UNOBTAINED = "미확보"
    UNREVIEWABLE = "검토 불가"


class ExclusionReason(StrEnum):
    """COV-06: 분모에서 제외되는 범주는 이것뿐이다."""

    THIRD_PARTY = "서드파티"
    BOILERPLATE = "보일러플레이트 생성 코드"
    ABI_DUPLICATE = "ABI 중복"
    UNOBTAINED = "미확보"
    EXEMPTED = "검토 불가(면제 승인됨)"
    # 사용자가 설정으로 검토 대상에서 뺀 코드 종류. 읽지 않은 코드이므로 보고서의 한계에 남는다.
    NOT_SELECTED = "검토하지 않기로 한 코드 종류"


class ReviewState(StrEnum):
    NOT_REVIEWED = "미검토"
    REVIEWED = "검토 완료"


class Verdict(StrEnum):
    CLEAN = "이상 없음"
    SLOPPY = "부실 코드 있음"


class RequestType(StrEnum):
    """REQ-02."""

    TOOL = "도구 연결"
    MATERIAL = "자료 공급"
    DECISION = "판단"


class EvalOutcome(StrEnum):
    """EVL-03."""

    CHAINED = "체인으로 성립"
    RECORDED_ONLY = "부실 코드로만 기록"
    MISSED = "놓침"


FINDING_ID = r"^F-\d{6}$"
CHAIN_ID = r"^C-\d{6}$"
UNIT_ID = r"^U-\d{6,}$"
REQUEST_ID = r"^R-\d{6}$"
BINARY_ID = r"^B-\d{6}$"


# ---------------------------------------------------------------- A.4 대상 바이너리


class ProtectionRecord(Record):
    """EXT-20: 보호 기법 하나. 상태는 `켜짐`, `꺼짐`, `확인 못 함`, `해당 없음`이다."""

    key: str = Field(min_length=1)
    label: str = Field(min_length=1)
    state: str = Field(min_length=1)
    detail: str = Field(min_length=1)


class Binary(Record):
    """대상 바이너리 하나 (부록 A.4).

    ELF에서 기계적으로 읽은 것만 담는다. 식별 결과, 함수 수, 추출 도구는 뒤의 단계가 채운다.
    """

    id: str = Field(pattern=BINARY_ID)
    container_path: str = Field(min_length=1)
    name: str = Field(min_length=1)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size: int = Field(ge=0)
    format: str = Field(min_length=1)
    format_basis: str = ""
    machine: str = Field(min_length=1)
    bits: int
    big_endian: bool
    build_id: str | None = None
    soname: str | None = None
    needed: list[str] = Field(default_factory=list)
    search_paths: list[str] = Field(default_factory=list)
    stripped: bool
    has_debug_info: bool = False
    # 함수 이름의 출처 (TGT-09). 별도 심볼 파일을 적용하면 그 출처를 여기에 적는다.
    symbol_source: str = Field(min_length=1)
    exported_functions: int = Field(default=0, ge=0)
    imported_symbols: int = Field(default=0, ge=0)
    protections: list[ProtectionRecord] = Field(default_factory=list)
    # 커널 모듈의 모듈 정보 (TGT-10). 커널 모듈이 아니면 비어 있다.
    module_info: dict[str, list[str]] = Field(default_factory=dict)
    # ELF를 읽다가 막힌 곳. 비어 있지 않으면 위의 값 가운데 일부가 빠져 있을 수 있다.
    problems: list[str] = Field(default_factory=list)

    _relative = field_validator("container_path")(check_relative_path)


# ---------------------------------------------------------------- A.3 위치


class NativeLocation(Record):
    """EVD-03."""

    library: str = Field(min_length=1)
    virtual_address: int = Field(ge=0)
    file_offset: int = Field(ge=0)

    _relative = field_validator("library")(check_relative_path)


class Location(Record):
    """EVD-02."""

    bundle_path: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    symbol: str = Field(min_length=1)
    container_path: str = Field(min_length=1)
    snippet: str = Field(min_length=1)
    snippet_sha256: str
    native: NativeLocation | None = None
    byte_offset: int | None = Field(default=None, ge=0)

    _relative = field_validator("bundle_path", "container_path")(check_relative_path)

    @model_validator(mode="after")
    def _consistent(self) -> Location:
        if self.line_end < self.line_start:
            raise ValueError("line_end는 line_start보다 작을 수 없다")
        if self.snippet_sha256 != sha256_text(self.snippet):
            raise ValueError("snippet_sha256이 스니펫과 맞지 않는다")
        return self


# ---------------------------------------------------------------- A.1 발견


class PrimitiveSide(Record):
    """REV-16, REV-21: 전제 또는 능력. 표준 태그와 설명으로 적는다."""

    tag: str = Field(min_length=1)
    text: str = Field(min_length=1)


class KnownVuln(Record):
    """SCP-11."""

    library: str = Field(min_length=1)
    version: str = Field(min_length=1)
    vuln_id: str = Field(min_length=1)
    version_evidence: str = Field(min_length=1)


class Origin(Record):
    stage: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    session_id: str | None = None
    work_unit_id: str | None = None


class Finding(Record):
    """EVD-04."""

    id: str = Field(pattern=FINDING_ID)
    kind: FindingKind
    category: str = Field(min_length=1)
    location: list[Location] = Field(default_factory=list)
    rationale: str = Field(min_length=1)
    precondition: PrimitiveSide | None = None
    capability: PrimitiveSide | None = None
    constraints: str | None = None
    trust_assumption: str | None = None
    known_vuln: KnownVuln | None = None
    verified: list[str]
    unverified: list[str]
    related_ids: list[str] = Field(default_factory=list)
    group_id: str | None = None
    status: FindingStatus = FindingStatus.REGISTERED
    status_reason: str | None = None
    status_at: str | None = None
    origin: Origin

    @model_validator(mode="after")
    def _required_by_kind(self) -> Finding:
        if self.kind is FindingKind.SLOPPY:
            if self.precondition is None or self.capability is None:
                raise ValueError("부실 코드에는 전제와 능력이 모두 있어야 한다 (REV-16)")
        if self.kind is FindingKind.ENTRY and self.capability is None:
            raise ValueError("진입점에는 능력이 있어야 한다")
        if self.kind is FindingKind.IMPACT and self.precondition is None:
            raise ValueError("영향 지점에는 전제가 있어야 한다")
        if self.kind is FindingKind.KNOWN_VULN:
            if self.known_vuln is None:
                raise ValueError("알려진 취약점에는 known_vuln이 있어야 한다 (SCP-11)")
        elif not self.location:
            raise ValueError("위치가 하나 이상 있어야 한다")
        if self.status is not FindingStatus.REGISTERED and not self.status_reason:
            raise ValueError("기각된 발견에는 사유가 있어야 한다 (EVD-08)")
        return self


# ---------------------------------------------------------------- A.2 체인


class Graded[G: StrEnum](Record):
    grade: G
    rationale: str = Field(min_length=1)


class SourceRef(Record):
    """증적 묶음 안의 한 구간. 열람한 위치(ESC-19)와 고리의 근거(ESC-16)에 쓴다."""

    bundle_path: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)

    _relative = field_validator("bundle_path")(check_relative_path)

    @model_validator(mode="after")
    def _ordered(self) -> SourceRef:
        if self.line_end < self.line_start:
            raise ValueError("line_end는 line_start보다 작을 수 없다")
        return self


class ChainLink(Record):
    finding_id: str = Field(pattern=FINDING_ID)
    satisfies: str = Field(min_length=1)
    gains: str = Field(min_length=1)
    verified: bool
    # 발견의 위치 밖에서 확인한 근거. 알려진 취약점을 확인된 고리로 쓸 때 필수이다 (ESC-16).
    evidence: SourceRef | None = None


class EscalationAttempt(Record):
    """ESC-08."""

    direction: str = Field(min_length=1)
    result: str = Field(min_length=1)
    failure_reason: str | None = None


class MissingLink(Record):
    """ESC-07."""

    precondition: str = Field(min_length=1)
    capability: str = Field(min_length=1)
    searched: str = Field(min_length=1)
    next_unit_ids: list[str] = Field(default_factory=list)


class DynamicCheck(Record):
    """ESC-11."""

    what: str = Field(min_length=1)
    how: str = Field(min_length=1)


class Chain(Record):
    """EVD-05."""

    id: str = Field(pattern=CHAIN_ID)
    hypothesis: str = Field(min_length=1)
    attacker_model: list[AttackerModel] = Field(min_length=1)
    # 출발점이 되는 값이 앱에 들어오는 외부 경로. 외부 경로가 아니면 빈 목록이다. 이 항목을
    # 적기 전에 만든 체인은 None이다.
    entry_surfaces: list[EntrySurface] | None = None
    links: list[ChainLink] = Field(min_length=1)
    likelihood: Graded[Likelihood]
    impact: Graded[Impact]
    escalation_attempts: list[EscalationAttempt] = Field(default_factory=list)
    missing_links: list[MissingLink] = Field(default_factory=list)
    dynamic_checks: list[DynamicCheck] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)
    repro_draft: str | None = None
    status: ChainStatus
    status_reason: str | None = None
    origin: Origin | None = None
    updated_at: str | None = None

    @model_validator(mode="after")
    def _confirmed_is_complete(self) -> Chain:
        if self.likelihood.grade is Likelihood.CONFIRMED:
            if not all(link.verified for link in self.links):
                raise ValueError("확정(정적) 등급은 모든 고리가 원문으로 확인되어야 한다")
            if not self.repro_draft:
                raise ValueError("확정(정적) 등급에는 재현 절차 초안이 있어야 한다 (ESC-13)")
            if self.missing_links:
                raise ValueError("확정(정적) 등급에는 빠진 고리가 있을 수 없다")
        return self


class Assessment(Record):
    """ESC-02: 부실 코드 하나의 단독 평가."""

    finding_id: str = Field(pattern=FINDING_ID)
    likelihood: Graded[Likelihood]
    impact: Graded[Impact]
    origin: Origin
    # ESC-22: 원문을 열지 않는 선별 평가에서 나온 것인지. 체인 구성에 든 부실 코드는 묶음 작업이
    # 원문을 따라가며 다시 평가해 이 값을 지운다.
    triage: bool = False
    # 선별 평가가 본, 다른 발견과 이어 붙일 재료인지와 그 사유.
    chainable: bool | None = None
    triage_reason: str | None = None


class CandidateVerdict(Record):
    """ESC-03: 연결 후보 하나의 가설과 판정."""

    from_id: str = Field(pattern=FINDING_ID)
    to_id: str = Field(pattern=FINDING_ID)
    hypothesis: str = Field(min_length=1)
    holds: bool
    reason: str = Field(min_length=1)


class OpenMissingLink(Record):
    """빠진 고리와, 그것이 막고 있는 체인."""

    chain_id: str | None = Field(default=None, pattern=CHAIN_ID)
    link: MissingLink


class EscalationRecord(Record):
    """취약점 키우기 작업 단위 하나의 기록 (ESC-05, ESC-19)."""

    work_unit_id: str = Field(min_length=1)
    kind: str = Field(min_length=1)
    round: int = Field(ge=1)
    session_id: str = Field(min_length=1)
    finding_ids: list[str] = Field(default_factory=list)
    assessed_ids: list[str] = Field(default_factory=list)
    new_finding_ids: list[str] = Field(default_factory=list)
    chain_ids: list[str] = Field(default_factory=list)
    replaced_chain_ids: list[str] = Field(default_factory=list)
    merged_chain_ids: list[str] = Field(default_factory=list)
    changed: bool = False
    candidate_verdicts: list[CandidateVerdict] = Field(default_factory=list)
    missing_links: list[OpenMissingLink] = Field(default_factory=list)
    opened: list[SourceRef] = Field(default_factory=list)
    tool_calls: int = Field(default=0, ge=0)
    started_at: str
    finished_at: str


# ---------------------------------------------------------------- A.4 그 밖의 레코드


class ReviewUnit(Record):
    """EXT-12."""

    id: str = Field(pattern=UNIT_ID)
    kind: UnitKind
    code_kind: CodeKind
    bundle_path: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    symbol: str = Field(min_length=1)
    container_path: str = Field(min_length=1)
    line_count: int = Field(ge=1)
    scope: Scope = Scope.IN_SCOPE
    exclusion_reason: ExclusionReason | None = None
    scope_evidence: str | None = None
    review_state: ReviewState = ReviewState.NOT_REVIEWED
    calls: list[str] | None = None
    layer: int | None = Field(default=None, ge=0)
    boundary: bool = False
    native: NativeLocation | None = None
    byte_offset: int | None = Field(default=None, ge=0)

    _relative = field_validator("bundle_path", "container_path")(check_relative_path)

    @model_validator(mode="after")
    def _consistent(self) -> ReviewUnit:
        if self.line_end < self.line_start:
            raise ValueError("line_end는 line_start보다 작을 수 없다")
        if self.scope is Scope.EXCLUDED and self.exclusion_reason is None:
            raise ValueError("제외된 단위에는 사유가 있어야 한다 (COV-06)")
        if self.scope is not Scope.EXCLUDED and self.exclusion_reason is not None:
            raise ValueError("제외되지 않은 단위에 제외 사유가 있다")
        if self.code_kind is CodeKind.NATIVE and self.native is None:
            raise ValueError("네이티브 단위에는 주소와 오프셋이 있어야 한다 (EVD-03)")
        return self


class CallCheck(Record):
    """REV-22의 대조 결과."""

    passed: bool
    missed_ratio: float = Field(ge=0, le=1)
    unknown_calls: list[str] = Field(default_factory=list)
    skipped: bool = False


class ReviewRecord(Record):
    unit_id: str = Field(pattern=UNIT_ID)
    work_unit_id: str = Field(min_length=1)
    session_id: str = Field(min_length=1)
    # REV-05: 조각으로 나뉜 단위는 조각마다 기록이 하나씩 생긴다.
    part: int = Field(default=1, ge=1)
    verdict: Verdict
    summary: str = Field(min_length=1)
    calls_reported: list[str] = Field(default_factory=list)
    call_check: CallCheck
    finding_ids: list[str] = Field(default_factory=list)
    # REV-20: 재검토에서 첫 검토가 놓쳐 새로 등록된 부실 코드.
    new_finding_ids: list[str] = Field(default_factory=list)
    started_at: str
    finished_at: str


class UserRequest(Record):
    """REQ-05."""

    id: str = Field(pattern=REQUEST_ID)
    type: RequestType
    blocking: bool
    reason: str = Field(min_length=1)
    todo: str = Field(min_length=1)
    options: list[str] = Field(min_length=1)
    affected_units: list[str] = Field(default_factory=list)
    affected_work_units: list[str] = Field(default_factory=list)
    error_text: str | None = None
    response: str | None = None
    response_note: str | None = None
    created_at: str
    responded_at: str | None = None


class Run(Record):
    """OPS-04."""

    run_id: str = Field(min_length=1)
    target_sha256: list[str]
    model: str
    reasoning_effort: str
    cyber_access_program: str | None = None
    codex_cli_version: str | None = None
    codex_config_sha256: str | None = None
    prompt_version: str | None = None
    tool_versions: dict[str, str] = Field(default_factory=dict)
    config: dict
    started_at: str


class EvalItem(Record):
    answer_id: str = Field(min_length=1)
    title: str | None = None
    outcome: EvalOutcome
    matched_ids: list[str] = Field(default_factory=list)


class Evaluation(Record):
    """EVL-03."""

    run_id: str = Field(min_length=1)
    results: list[EvalItem]
    extra_findings: int = Field(ge=0)
    # EVL-04: 판본끼리 비교할 수 있게 함께 남기는 것.
    label: str | None = None
    project: str | None = None
    app: str | None = None
    answers_sha256: str | None = None
    model: str | None = None
    reasoning_effort: str | None = None
    prompt_versions: dict[str, str] = Field(default_factory=dict)
    config: dict = Field(default_factory=dict)
    created_at: str | None = None
