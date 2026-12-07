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
    """요구 명세서 6.3절. 오케스트레이터가 정한다 (ESC-26)."""

    ESTABLISHED = "성립"
    CONDITIONAL = "조건부"
    TRUSTED_PREMISE = "신뢰 주체 전제"
    NOT_ESTABLISHED = "미성립"
    NEEDS_REEVALUATION = "재평가 필요"


class AttackerModel(StrEnum):
    """SRF-03의 공격자 전제."""

    REMOTE_INPUT = "원격 입력 제공자"
    ADJACENT = "인접 네트워크의 기기"
    MITM = "네트워크 중간자"
    LOCAL_PROCESS = "같은 기기의 낮은 권한 프로세스"
    APP_LAYER = "앱 계층에서 값을 넘기는 쪽"
    PHYSICAL = "물리 접근"
    UNPRIVILEGED_USERSPACE = "권한 없는 사용자 공간 프로세스"
    DEVICE_ACCESS = "장치 접근 권한을 가진 프로세스"
    PERIPHERAL = "연결된 주변 장치"


class AttackerStanding(StrEnum):
    """요구 명세서 6.4절. 오케스트레이터가 정한다 (SRF-17)."""

    REPORTABLE = "보고할 만한 공격자"
    OTHER = "그 밖의 공격자"


class Controller(StrEnum):
    """SRF-05: 체인의 출발 값을 정하는 쪽."""

    OUTSIDER = "외부인"
    TRUSTED = "신뢰 주체"
    UNKNOWN = "미상"


class AssumptionKind(StrEnum):
    """SRF-07: 호출자 가정의 종류."""

    UNCONFIRMED_CONTROL = "통제 미확인"
    CONTRACT_VIOLATION = "계약 위반"


class ResolutionKind(StrEnum):
    """SRF-08: 호출자 가정을 푼 근거의 종류."""

    GIVEN_PREMISE = "주어진 전제"
    CONFIRMED_CALLER = "확인된 호출자"


class PolicyScope(StrEnum):
    """SRF-14: 제보 범위 문서에 견준 판정."""

    IN = "범위 안"
    OUT = "범위 밖"
    UNKNOWN = "불명"


class Tier(StrEnum):
    """부록 B.4: 분류의 갈래. 오케스트레이터가 분류에서 정한다 (REV-31)."""

    DIRECT = "직접 치명"
    ASSIST = "조력"
    OTHER = "그 밖"


class FlowTarget(StrEnum):
    """REV-31: `조력` 갈래의 값이나 상태가 흘러가는 곳."""

    LENGTH = "길이"
    INDEX = "인덱스"
    POINTER = "포인터"
    ALLOC_SIZE = "할당 크기"
    FREE_TIMING = "해제 시점"
    COMMAND = "명령 문자열"
    PATH = "경로"
    AUTH = "인증·권한 판단"
    SECRET = "비밀값"
    UNKNOWN = "미상"


class InputKind(StrEnum):
    """REV-30: 전제가 기대는 값의 출처."""

    ARGUMENT = "인자"
    ARGUMENT_MEMORY = "인자가 가리키는 메모리"
    GLOBAL = "전역 변수"
    EXTERNAL_READ = "읽어 들인 외부 데이터"
    RETURN_VALUE = "다른 함수의 반환값"
    UNKNOWN = "미상"


class CrossResult(StrEnum):
    """REV-27: 교차 확인의 결과."""

    MATCH = "일치"
    MISMATCH = "어긋남"
    UNDECIDED = "가릴 수 없음"


class MemoryRegion(StrEnum):
    """ESC-27: 오염되는 대상의 종류."""

    STACK = "스택"
    HEAP = "힙"
    GLOBAL = "전역"
    UNKNOWN = "미상"


class CodeKind(StrEnum):
    """검토 단위가 든 코드의 종류. SAT의 대상은 네이티브 바이너리뿐이다."""

    NATIVE = "네이티브 코드"


class UnitKind(StrEnum):
    """COV-01: 검토 단위는 함수와 데이터 단위이다."""

    NATIVE_FUNCTION = "함수"
    # EXT-07: 함수 포인터를 담은 전역 표와 초기화·종료 배열.
    DATA = "데이터 단위"


class SourceKind(StrEnum):
    """네이티브 검토 단위의 원문이 무엇인지 (부록 A.3)."""

    PSEUDO = "의사코드"
    ASM_FALLBACK = "디스어셈블리 대체"
    DATA = "데이터"


class Scope(StrEnum):
    """EXT-03의 분류 상태."""

    IN_SCOPE = "검토 대상"
    EXCLUDED = "제외"
    UNOBTAINED = "미확보"
    UNREVIEWABLE = "검토 불가"


class ExclusionReason(StrEnum):
    """COV-06: 분모에서 제외되는 범주는 이것뿐이다."""

    OPEN_SOURCE = "식별된 오픈소스"
    RUNTIME = "런타임 코드"
    THUNK = "연결용 함수"
    DUPLICATE = "중복"
    ABI_DUPLICATE = "ABI 중복"
    UNOBTAINED = "미확보"
    EXEMPTED = "검토 불가(면제 승인됨)"
    # SCP-14: 사용자가 설정으로 좁힌 범위 밖의 단위. 읽지 않은 코드이므로 보고서의 한계에 남는다.
    NOT_SELECTED = "검토하지 않기로 한 범위"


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


# 검토 단위의 표시. 추출기가 내보내기 기록에서 읽어 붙인다.
FLAG_THUNK = "thunk"  # 다른 함수로 건너뛰기만 하는 연결용 함수
FLAG_LIBRARY = "library"  # 디컴파일러가 라이브러리 함수로 표시함
FLAG_WARNED = "warned"  # 디컴파일러의 경고가 붙음 (EXT-23)
FLAG_SWITCH_ON_TABLE = "switch-on-table"  # switch의 표가 포인터 칸의 무리와 겹침
FLAG_AUTO_NAME = "auto-name"  # 이름이 지워져 디컴파일러가 지은 이름임
UNIT_FLAGS = (FLAG_THUNK, FLAG_LIBRARY, FLAG_WARNED, FLAG_SWITCH_ON_TABLE, FLAG_AUTO_NAME)

FINDING_ID = r"^F-\d{6}$"
CHAIN_ID = r"^C-\d{6}$"
UNIT_ID = r"^U-\d{6,}$"
REQUEST_ID = r"^R-\d{6}$"
BINARY_ID = r"^B-\d{6}$"
SHA256_HEX = r"^[0-9a-f]{64}$"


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
    # 아래는 추출이 끝난 뒤 바이너리 지도가 채운다 (EXT-17, EXT-22, EXT-25).
    extractor: str | None = None
    functions: int | None = Field(default=None, ge=0)
    unit_counts: dict[str, int] = Field(default_factory=dict)
    exec_bytes: int | None = Field(default=None, ge=0)
    code_outside_functions: int | None = Field(default=None, ge=0)
    language: str | None = None
    # 정적으로 확인하지 못한 것 (SRF-01: 실행 중에 만드는 등록 표 따위).
    static_unknowns: list[str] = Field(default_factory=list)

    _relative = field_validator("container_path")(check_relative_path)


class EntryCandidate(Record):
    """진입점 후보 하나 (SRF-01, 부록 A.4). 보조 인덱스이며 검토 범위를 줄이지 않는다."""

    binary_id: str = Field(pattern=BINARY_ID)
    unit_id: str = Field(pattern=UNIT_ID)
    symbol: str = Field(min_length=1)
    # 종류는 여럿일 수 있다. 무리는 그 가운데 앞선 것으로 정한다.
    kinds: list[str] = Field(min_length=1)
    group: str = Field(min_length=1)
    routes: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(min_length=1)


class Component(Record):
    """대상 바이너리 안의 구성요소, 또는 통째로 식별된 라이브러리 (SCP-01, SCP-16, 부록 A.4)."""

    binary_id: str = Field(pattern=BINARY_ID)
    # 대응표의 식별자이다. 자유 문자열로 적으면 알려진 취약점 조회가 조용히 빈다.
    name: str = Field(min_length=1)
    label: str = Field(min_length=1)
    version: str | None = None
    version_evidence: str | None = None
    whole_binary: bool = False
    evidence: list[str] = Field(min_length=1)
    functions: int = Field(ge=0)
    # `조회만`, `전수 검토`. 사용자가 정하기 전에는 비어 있고 검토 대상에 남는다 (SCP-02).
    treatment: str | None = None
    approved: bool = False
    # SCP-10: 알려진 취약점 조회의 상태와 그 설명.
    vuln_lookup: str = "조회하지 않음"
    vuln_lookup_detail: str | None = None


# ---------------------------------------------------------------- A.3 위치


class NativeLocation(Record):
    """EVD-03, 부록 A.3.

    `library` 뒤의 셋은 AAA에서 온 것이다. 그 아래는 SAT의 추출기가 채운다. 추출기가 만든
    단위에는 모두 있어야 한다(`UnitDraft`가 강제한다). 앞서 만든 레코드를 읽을 수 있도록
    여기서는 없어도 받는다.
    """

    library: str = Field(min_length=1)
    virtual_address: int = Field(ge=0)
    file_offset: int = Field(ge=0)
    binary_sha256: str | None = Field(default=None, pattern=SHA256_HEX)
    size: int | None = Field(default=None, ge=0)
    # 재배치 가능 오브젝트에서는 가상 주소가 정해지지 않았으므로 이것이 위치이다.
    section: str | None = None
    section_offset: int | None = Field(default=None, ge=0)
    # ARM32의 명령 모드 (`arm`, `thumb`). 그 밖에는 비운다 (EXT-05).
    mode: str | None = None
    # 그 함수의 디스어셈블리가 있는 파일과 줄 범위 (EXT-18). 데이터 단위에는 없다.
    asm_path: str | None = None
    asm_line_start: int | None = Field(default=None, ge=1)
    asm_line_end: int | None = Field(default=None, ge=1)
    source_kind: SourceKind | None = None

    _relative = field_validator("library")(check_relative_path)

    @field_validator("asm_path")
    @classmethod
    def _asm_relative(cls, value: str | None) -> str | None:
        return None if value is None else check_relative_path(value)

    @property
    def complete(self) -> bool:
        """부록 A.3이 요구하는 것이 다 있는지."""
        if self.binary_sha256 is None or self.size is None or self.source_kind is None:
            return False
        if self.source_kind is SourceKind.DATA:
            return True
        return None not in (self.asm_path, self.asm_line_start, self.asm_line_end)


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


class FlowsTo(Record):
    """REV-31: `조력` 갈래의 발견이 닿는 곳과 그렇게 본 근거."""

    target: FlowTarget
    basis: str = Field(min_length=1)


class InputSource(Record):
    """REV-30: 전제가 기대는 값 하나의 출처.

    `index`는 인자의 번호(1부터)이고 `인자`, `인자가 가리키는 메모리`에 적는다. `name`은 전역
    변수의 이름이거나, 값을 돌려준 함수 또는 외부 데이터를 읽어 들인 함수의 이름이다.
    """

    kind: InputKind
    index: int | None = Field(default=None, ge=1)
    name: str | None = None
    note: str | None = None

    @model_validator(mode="after")
    def _shape(self) -> InputSource:
        if self.kind in (InputKind.ARGUMENT, InputKind.ARGUMENT_MEMORY) and self.index is None:
            raise ValueError(
                "인자에서 오는 값에는 인자의 번호(index, 1부터)를 적어야 한다 (REV-30)"
            )
        return self


class CrossCheck(Record):
    """REV-27: 발견 하나를 디스어셈블리로 교차 확인한 결과."""

    result: CrossResult
    # 근거가 된 명령의 주소. `가릴 수 없음`이면 없을 수 있다.
    address: int | None = Field(default=None, ge=0)
    reason: str = Field(min_length=1)
    work_unit_id: str = Field(min_length=1)


class KnownVuln(Record):
    """SCP-11."""

    library: str = Field(min_length=1)
    version: str = Field(min_length=1)
    vuln_id: str = Field(min_length=1)
    version_evidence: str = Field(min_length=1)
    # 어느 대상 바이너리의 어느 구성요소인지, 어느 저장소 주소로 조회했는지.
    binary_id: str | None = None
    component: str | None = None
    repo: str | None = None
    # 수정이 들어갔는지를 원문으로 확인했는가 (ESC-27). 버전 표기만으로 대조한 것은 false이다.
    patch_checked: bool = False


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
    # 부록 A.1: 부실 코드의 갈래. 오케스트레이터가 분류에서 정한다 (REV-31).
    tier: Tier | None = None
    flows_to: FlowsTo | None = None
    # REV-30: 전제가 기대는 값의 출처.
    inputs: list[InputSource] = Field(default_factory=list)
    # 진입점의 종류 (SRF-01의 경로나 종류).
    entry_kind: str | None = None
    cross_check: CrossCheck | None = None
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


class AddressRange(Record):
    """EVD-10: 디스어셈블리로 확인한 명령 주소의 범위. 끝은 포함한다."""

    start: int = Field(ge=0)
    end: int = Field(ge=0)

    @model_validator(mode="after")
    def _ordered(self) -> AddressRange:
        if self.end < self.start:
            raise ValueError("end는 start보다 작을 수 없다")
        return self


class ChainLink(Record):
    finding_id: str = Field(pattern=FINDING_ID)
    satisfies: str = Field(min_length=1)
    gains: str = Field(min_length=1)
    verified: bool
    # 발견의 위치 밖에서 확인한 근거. 알려진 취약점을 확인된 고리로 쓸 때 필수이다 (ESC-16).
    evidence: SourceRef | None = None
    # 메모리 오염을 다루는 고리에서 디스어셈블리로 확인한 주소의 범위 (ESC-05, EVD-10).
    asm_range: AddressRange | None = None


class ControllerClaim(Record):
    """SRF-05: 출발 값을 정하는 쪽과 그렇게 본 근거."""

    who: Controller
    basis: str = Field(min_length=1)


class CallerAssumption(Record):
    """SRF-07, SRF-08: 호출자 가정 하나."""

    kind: AssumptionKind
    function: str = Field(min_length=1)
    # 값의 자리. `인자 2`, `인자 1이 가리키는 메모리`처럼 적는다.
    position: str = Field(min_length=1)
    # 가정한 통제의 범위.
    extent: str = Field(min_length=1)
    resolved: bool = False
    resolution: ResolutionKind | None = None
    # 확인된 호출자로 풀었을 때의 근거 위치 (증적 묶음 안).
    resolution_evidence: SourceRef | None = None
    resolution_note: str | None = None


class Mitigation(Record):
    """ESC-25: 관련 보호 기법 하나와 그것이 고리에 미치는 영향."""

    name: str = Field(min_length=1)
    state: str = Field(min_length=1)
    effect: str = Field(min_length=1)


class MemoryNote(Record):
    """ESC-27: 메모리 오염을 다루는 체인의 기록."""

    region: MemoryRegion
    # 공격자가 정할 수 있는 범위 (위치, 길이, 값).
    control: str = Field(min_length=1)
    # 오염이 닿는 곳에 무엇이 있는지를 확인했는가와 그 내용.
    reach_checked: bool
    reach: str = Field(min_length=1)


class PolicyRef(Record):
    """범위 문서 안의 한 구간."""

    path: str = Field(min_length=1)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)


class PolicyVerdict(Record):
    """SRF-14: 체인의 범위 판정."""

    scope: PolicyScope
    # `범위 안`, `범위 밖`에는 근거가 된 문서의 위치를, `불명`에는 사유를 적는다.
    ref: PolicyRef | None = None
    reason: str = Field(min_length=1)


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
    # 출발 값이 대상 바이너리로 들어오는 경로 (SRF-11). 신뢰 주체만이 값을 정하면 빈 목록이다.
    entry_surfaces: list[EntrySurface] | None = None
    # 부록 A.2. 워커가 적는다.
    controller: ControllerClaim | None = None
    caller_assumptions: list[CallerAssumption] = Field(default_factory=list)
    attack_scenario: str | None = None
    mitigations: list[Mitigation] = Field(default_factory=list)
    mitigations_note: str | None = None
    memory: MemoryNote | None = None
    affected_api: list[str] = Field(default_factory=list)
    policy_scope: PolicyVerdict | None = None
    cwe: str | None = None
    # 오케스트레이터가 6.4절로 정한다 (SRF-17).
    attacker_standing: AttackerStanding | None = None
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
    # WRK-13: 검증에 실패해 그 항목만 버린 보조 필드. 무엇을 왜 버렸는지 적는다.
    dropped_fields: list[str] = Field(default_factory=list)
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
    # 추출기가 기계적으로 붙인 표시 (`UNIT_FLAGS`). 분류와 교차 확인의 대상 선정에 쓴다.
    flags: list[str] = Field(default_factory=list)
    # EXT-16: 대상을 알 수 없는 호출(간접 호출)의 수.
    indirect_calls: int = Field(default=0, ge=0)
    # SCP-16: 이 단위가 속한 구성요소의 식별자. 후보일 때에도 적는다.
    component: str | None = None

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


class EntryVerdict(Record):
    """REV-29: 진입점 후보인 함수를 진입점으로 보는지와 그 사유."""

    is_entry: bool
    reason: str = Field(min_length=1)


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
    # REV-28: 의사코드가 미덥지 않다고 적은 곳. 있으면 교차 확인의 대상이 된다.
    decompiler_doubts: list[str] = Field(default_factory=list)
    # REV-29: 진입점 후보에 대한 판정. 후보가 아니면 없다.
    entry_candidate: EntryVerdict | None = None
    # REV-31: `그 밖` 갈래의 분류로 적혀 등록하지 않은 발견의 분류별 수.
    skipped_categories: dict[str, int] = Field(default_factory=dict)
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
