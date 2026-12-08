"""프로젝트 설정 로더와 기본값.

요구 명세서에 적힌 기본값은 모두 이 파일에만 둔다 (구현 계획 4장 규칙 8).
"""

from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from sat.attack_surface import ATTACK_SURFACES

CONFIG_FILENAME = "sat.toml"

# DSH-14: 대시보드는 이 기기의 로컬 주소에서만 연다. 설정으로 바꿀 수 없다.
DASHBOARD_HOST = "127.0.0.1"


# 워커의 웹 검색 방식 (WRK-06). `cached`는 LLM 제공자가 관리하는 색인만 조회한다.
WEB_SEARCH_OFF = "disabled"
WEB_SEARCH_CACHED = "cached"


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class WorkerConfig(_Section):
    """WRK-09, WRK-10."""

    model: str = "gpt-6-sol"
    # 단계마다 따로 정하지 않았을 때 쓰는 추론 강도. 보고서 작성과 점검용 호출이 이 값을 쓴다.
    reasoning_effort: str = "high"
    # 계정이 가입한 Cyber access program의 이름. 적었을 때만 Codex CLI에 넘긴다.
    cyber_access_program: str | None = None
    concurrency: int = Field(default=4, ge=1)
    timeout_seconds: int = Field(default=1800, ge=30)
    # OPS-05: 사용량 한도나 일시적 오류일 때의 재시도.
    transient_retries: int = Field(default=5, ge=0)
    retry_delay_seconds: int = Field(default=60, ge=0)
    retry_delay_max_seconds: int = Field(default=900, ge=0)


class ReviewConfig(_Section):
    """REV-04, REV-05, REV-14, REV-15, REV-20, REV-22, REV-25."""

    # WRK-09: 이 단계의 추론 강도. 읽고 적는 일이어서 낮게 둔다. 비우면 worker의 값을 쓴다.
    reasoning_effort: str | None = "medium"
    chunk_max_lines: int = Field(default=400, ge=1)
    chunk_max_chars: int = Field(default=24_000, ge=1)
    reference_max_chars: int = Field(default=8_000, ge=0)
    split_overlap_lines: int = Field(default=20, ge=0)
    # REV-15: 청크 하나를 시도하는 횟수. 2이면 한 번만 다시 시킨다. 실제 앱에서 재시도가 살린
    # 청크는 적었고, 같은 사유로 거듭 불합격하는 것이 대부분이었다.
    max_attempts: int = Field(default=2, ge=1)
    call_miss_threshold: float = Field(default=0.20, ge=0, le=1)
    # 정적으로 얻을 수 없는 코드의 자료 공급 요청에 이 시간(초) 동안 응답이 없으면
    # `공급하지 않음`으로 닫는다. 비우면 사용자의 응답을 끝까지 기다린다.
    unobtained_default_seconds: int | None = Field(default=60, ge=0)
    # REV-04: 디스어셈블리를 함께 싣는 청크와 디스어셈블리 대체 단위의 상한.
    asm_chunk_max_lines: int = Field(default=600, ge=1)
    asm_chunk_max_chars: int = Field(default=36_000, ge=1)
    # REV-27: 디스어셈블리를 처음부터 모든 청크에 싣는다. 기본은 교차 확인이며 꺼짐이다.
    attach_asm: bool = False
    # REV-27: 의사코드에 기댄 판정을 디스어셈블리와 대조하는 교차 확인을 돌린다. 기본은 끔이다.
    # 대상이 많아(발견이 없어도 의심이나 경고가 붙은 함수는 모두 대상이다) 본 검토보다 호출이
    # 많이 들 수 있다. 끄면 건너뛴 대상의 수를 기록에 남기고 G2는 교차 확인을 기다리지 않는다.
    crosscheck: bool = False
    # REV-27: 교차 확인 작업 하나에 싣는 원문(의사코드와 디스어셈블리)의 줄 수 상한.
    crosscheck_max_lines: int = Field(default=1500, ge=1)
    # REV-31: 분류의 갈래를 바꾼다. 분류 이름 → `직접 치명`, `조력`, `그 밖`.
    tier_overrides: dict[str, str] = Field(default_factory=dict)

    @field_validator("tier_overrides")
    @classmethod
    def _known_tiers(cls, value: dict[str, str]) -> dict[str, str]:
        unknown = sorted({tier for tier in value.values() if tier not in TIERS})
        if unknown:
            raise ValueError(
                f"모르는 갈래이다: {', '.join(unknown)}. 쓸 수 있는 값은 {', '.join(TIERS)}이다"
            )
        return value

    pilot_ratio: float = Field(default=0.01, gt=0, le=1)
    recheck_ratio: float = Field(default=0.05, ge=0, le=1)
    miss_rate_threshold: float = Field(default=0.10, ge=0, le=1)


# SRF-03: 공격자 전제. `sat.models.records.AttackerModel`과 같아야 한다 (시험이 대조한다).
ATTACKER_MODELS = (
    "원격 입력 제공자",
    "인접 네트워크의 기기",
    "네트워크 중간자",
    "같은 기기의 낮은 권한 프로세스",
    "앱 계층에서 값을 넘기는 쪽",
    "물리 접근",
    "권한 없는 사용자 공간 프로세스",
    "장치 접근 권한을 가진 프로세스",
    "연결된 주변 장치",
)
TIERS = ("직접 치명", "조력", "그 밖")
# SRF-17: 보고할 만한 공격자의 기본 목록.
DEFAULT_REPORTABLE_ATTACKERS = (
    "원격 입력 제공자",
    "인접 네트워크의 기기",
    "네트워크 중간자",
    "같은 기기의 낮은 권한 프로세스",
    "권한 없는 사용자 공간 프로세스",
    "연결된 주변 장치",
)
# SRF-06: 신뢰 주체의 기본 목록.
DEFAULT_TRUSTED_PARTIES = (
    "제작사의 서버(업데이트 서버 포함)",
    "서명이 검증된 구성요소",
    "관리자 권한의 프로세스",
    "계약대로 부르는 호출자",
)


class EscalateConfig(_Section):
    """ESC-09, ESC-18."""

    # WRK-09: 이 단계의 추론 강도. 고리를 따라가며 성립을 판단하는 일이어서 높게 둔다.
    reasoning_effort: str | None = "xhigh"
    # 작업 하나를 시도하는 횟수. 불합격 사유를 알려 다시 시키는 것이 이 단계에서는 잘 듣는다.
    max_attempts: int = Field(default=3, ge=1)
    max_rounds: int = Field(default=3, ge=1)
    bundle_max_findings: int = Field(default=30, ge=1)
    # 묶음을 만들 때 컴포넌트나 진입점에서 호출 관계를 따라가는 걸음 수의 상한.
    reach_depth: int = Field(default=4, ge=1)
    # ESC-22: 선별 평가. 원문을 열지 않는 값싼 작업으로 부실 코드마다 먼저 등급을 매기고,
    # 체인의 재료가 될 만한 것만 원문을 따라가는 체인 구성으로 보낸다. `auto`이면 부실 코드가
    # `triage_auto_threshold`건 이상일 때만 쓴다.
    triage: Literal["auto", "on", "off"] = "auto"
    triage_auto_threshold: int = Field(default=1000, ge=1)
    triage_batch: int = Field(default=30, ge=1)
    triage_reasoning_effort: str | None = "medium"
    # 선별 평가의 영향 등급이 이 이상이면 체인 구성에 넣는다. 그보다 낮아도 이어 붙일 재료로
    # 본 것은 넣는다.
    chain_min_impact: Literal["치명", "높음", "중간", "낮음"] = "중간"
    # 프롬프트 하나에 싣는 연결 후보와, 빠진 고리 하나에 찾아볼 검토 단위의 상한.
    candidates_max: int = Field(default=60, ge=1)
    missing_units_max: int = Field(default=20, ge=1)
    # 탐색 라운드 하나에서 만드는 영향 확대 작업과 빠진 고리 탐색 작업의 상한.
    # 등급이 높은 체인부터 고르고, 넘는 것은 하지 않고 이력에 남긴다.
    escalate_max_per_round: int = Field(default=12, ge=0)
    missing_max_per_round: int = Field(default=12, ge=0)
    # ESC-28: 발견 하나가 묶음에 실린 평균 횟수가 이것을 넘으면 시작하기 전에 묻는다.
    bundle_repeat_threshold: float = Field(default=2.0, ge=1)
    # SRF-17: 보고할 만한 공격자의 목록. SRF-03의 공격자 전제 가운데 고른다.
    reportable_attackers: tuple[str, ...] = DEFAULT_REPORTABLE_ATTACKERS
    # SRF-06: 신뢰 주체의 목록. 워커의 판정 기준에 그대로 실린다.
    trusted_parties: tuple[str, ...] = DEFAULT_TRUSTED_PARTIES
    # SRF-06: 공격자로 다룰 신뢰 주체 (공급망을 위협으로 보는 경우). 보고서에 적힌다.
    trusted_as_attacker: tuple[str, ...] = ()
    # WRK-06: 이 단계의 워커만 웹 검색을 쓴다. `cached`는 OpenAI가 관리하는 색인만 보고
    # 바깥의 웹에 접속하지 않으므로, 앱에서 나온 주소로 요청이 나가지 않는다.
    # 바깥에 접속하는 방식(`live`, `indexed`)은 고를 수 없게 둔다 (P-8, NFR-07).
    web_search: Literal["disabled", "cached"] = "cached"

    @field_validator("reportable_attackers")
    @classmethod
    def _known_attackers(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        unknown = [name for name in value if name not in ATTACKER_MODELS]
        if unknown:
            raise ValueError(
                f"모르는 공격자 전제이다: {', '.join(unknown)}. "
                f"쓸 수 있는 값은 {', '.join(ATTACKER_MODELS)}이다"
            )
        return value


class ReportConfig(_Section):
    """RPT-02."""

    # WRK-09: 이 단계의 추론 강도. 비우면 worker의 값을 쓴다.
    reasoning_effort: str | None = None
    # 보고서 하나를 쓰게 하는 횟수. 대조에서 어긋난 사유를 알려 다시 쓰게 한다 (RPT-10).
    max_attempts: int = Field(default=3, ge=1)
    # `유력` 등급의 체인도 따로 취약점 보고서를 쓸지.
    include_likely: bool = False
    # RPT-11: 보고서를 쓰기 전에 같은 취약점을 다루는 체인을 워커가 묶게 할지.
    group_chains: bool = True
    # 종합 보고서의 자료에 레코드를 통째로 싣는, 단독 평가가 높은 부실 코드의 상한.
    notable_findings_max: int = Field(default=40, ge=0)
    # 종합 보고서의 자료에 통째로 싣는 체인의 상한. 성립한 것과 성립하지 못한 것에 따로 적용한다.
    # 전체는 기계적으로 만든 체인 목록에 있다.
    notable_chains_max: int = Field(default=20, ge=0)
    # 새 세션 질의 점검(AC-04)에서 물어볼 발견의 수.
    query_check_count: int = Field(default=3, ge=1)


class ScopeConfig(_Section):
    """검토 범위 (TGT-08, SCP-07, SCP-08, SCP-13, SCP-14, SRF-10)."""

    representative_abi: str = "arm64-v8a"
    # SCP-07: 검토에서 뺄 함수 이름의 패턴. `검토하지 않기로 한 범위`로 제외하고 보고서에 남는다.
    exclude_patterns: tuple[str, ...] = ()
    # SCP-13: 통째로 공개 라이브러리인 대상의 파일 이름 패턴. 기본 목록에 더하거나 덮어쓴다.
    third_party_native: tuple[str, ...] = ()
    own_native: tuple[str, ...] = ()
    # SCP-05, SCP-13: 런타임 코드의 이름 패턴. 기본 목록에 더한다.
    runtime_names: tuple[str, ...] = ()
    # SCP-17: 승인한 구성요소 가운데 검토에서 빼지 않고 모두 읽을 것의 식별자.
    full_review_components: tuple[str, ...] = ()
    # SCP-08: 분류의 재정의. 이 패턴의 함수는 런타임 코드나 구성요소로 보이더라도 자체 코드로 둔다.
    own_functions: tuple[str, ...] = ()
    # SCP-08: 주소 범위의 재정의. `대상 이름:0x시작-0x끝`으로 적는다 (끝은 포함하지 않는다).
    own_ranges: tuple[str, ...] = ()
    exclude_ranges: tuple[str, ...] = ()
    # SCP-14: 검토할 범위를 좁힌다. 비우면 모두 검토한다. 고르지 않은 단위는 읽지 않고
    # `검토하지 않기로 한 범위`로 제외하며, 단위 수와 줄 수를 보고서의 한계에 밝힌다.
    only_binaries: tuple[str, ...] = ()
    only_functions: tuple[str, ...] = ()
    only_ranges: tuple[str, ...] = ()
    # S2에서는 모든 코드를 읽되, 선택한 경로를 진입점 조사와 S3 체인 구성에서 우선한다 (SRF-10).
    # all, exported-api, jni, file-parse, network, ipc, device, cli-env.
    attack_surfaces: tuple[str, ...] = ("all",)

    @field_validator("own_ranges", "exclude_ranges", "only_ranges")
    @classmethod
    def _ranges(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for item in value:
            parse_range(item)
        return value

    @field_validator("attack_surfaces")
    @classmethod
    def _known_surfaces(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        unknown = [surface for surface in value if surface not in ATTACK_SURFACES]
        if unknown:
            raise ValueError(
                f"모르는 공격 표면이다: {', '.join(unknown)}. "
                f"쓸 수 있는 값은 {', '.join(ATTACK_SURFACES)}이다"
            )
        if not value or ("all" in value and len(value) > 1):
            raise ValueError("공격 표면은 하나 이상 고르고, all은 다른 값과 함께 쓸 수 없다")
        if len(set(value)) != len(value):
            raise ValueError("같은 공격 표면을 두 번 고를 수 없다")
        return value


def parse_range(text: str) -> tuple[str, int, int]:
    """`libfoo.so:0x1000-0x2000` → (대상 이름, 시작, 끝). 끝은 포함하지 않는다."""
    name, _, span = text.rpartition(":")
    start, _, end = span.partition("-")
    try:
        first, last = int(start, 16), int(end, 16)
    except ValueError:
        first = last = -1
    if not name or first < 0 or last <= first:
        raise ValueError(f"주소 범위를 읽을 수 없다: {text!r}. `대상 이름:0x시작-0x끝`으로 적는다")
    return name, first, last


class ExtractConfig(_Section):
    """코드 추출의 기준값."""

    # 칸이 이보다 많은 함수 포인터 표는 콜백 후보의 근거로 쓰지 않는다. 런타임이 모든 메서드를
    # 한 표에 담는 바이너리(IL2CPP 따위)에서 모든 함수가 후보가 되는 것을 막는다. 후보는 조사의
    # 순서에만 쓰이므로 검토 범위는 줄지 않는다. 쓰지 않은 표의 수는 추출 요약에 남는다.
    callback_table_max_slots: int = Field(default=256, ge=1)
    # EXT-22: 실행 영역 가운데 함수에 속하지 않는 코드의 비율이 이것을 넘으면 판단 요청을 만든다.
    unrecognized_code_ratio: float = Field(default=0.05, ge=0, le=1)
    # 칸이 이보다 많은 데이터 단위(함수 포인터 표)는 검토에 넣을지를 사용자에게 묻는다.
    big_table_slots: int = Field(default=2000, ge=1)


class ToolsConfig(_Section):
    """REQ-07의 상시 선호와 외부 도구의 위치."""

    native_backend: Literal["ida", "ghidra"] = "ida"
    when_ida_unavailable: Literal["ask", "use_ghidra"] = "ask"
    ida_mcp_url: str | None = None
    ghidra_headless: str | None = None
    ida_dir: str | None = None
    # EXT-21: 함수 하나의 디컴파일에 주는 시간(초). 넘기면 디스어셈블리로 대체한다.
    decompile_seconds: float = Field(default=600, gt=0)
    # 내보내는 중에 IDA 데이터베이스를 보관하는 간격(초). 0이면 함수마다 보관한다.
    ida_checkpoint_seconds: float = Field(default=600, ge=0)
    # IDA의 사용자 폴더를 따로 두어 사용자 플러그인이 올라오지 않게 한다.
    ida_isolate_user_dir: bool = True
    vuln_data: str | None = None
    # SCP-10: 로컬 파일이 없을 때 OSV 서버에 물을지(`online`), 사용자에게 요청할지(`local`).
    vuln_lookup: Literal["online", "local"] = "online"


class LimitsConfig(_Section):
    """NFR-04."""

    token_budget: int | None = Field(default=None, ge=1)


class DashboardConfig(_Section):
    port: int = Field(default=8765, ge=1, le=65535)


# 선별 평가(ESC-22)의 워커를 가리키는 이름. 취약점 키우기 단계 안에서 강도만 따로 쓴다.
TRIAGE_STAGE = "S3-triage"
# 단계 → 그 단계의 설정이 든 절.
STAGE_SECTIONS = {"S2": "review", "S3": "escalate", "S4": "report"}


class Config(_Section):
    worker: WorkerConfig = WorkerConfig()
    review: ReviewConfig = ReviewConfig()
    escalate: EscalateConfig = EscalateConfig()
    report: ReportConfig = ReportConfig()
    scope: ScopeConfig = ScopeConfig()
    extract: ExtractConfig = ExtractConfig()
    tools: ToolsConfig = ToolsConfig()
    limits: LimitsConfig = LimitsConfig()
    dashboard: DashboardConfig = DashboardConfig()

    def reasoning_effort_for(self, stage: str | None) -> str:
        """WRK-09: 단계(`S2`, `S3`, `S4`)의 워커가 쓸 추론 강도."""
        if stage == TRIAGE_STAGE:
            return self.escalate.triage_reasoning_effort or self.worker.reasoning_effort
        section = STAGE_SECTIONS.get(stage or "")
        chosen = getattr(self, section).reasoning_effort if section else None
        return chosen or self.worker.reasoning_effort

    def reasoning_efforts(self) -> dict[str, str]:
        return {stage: self.reasoning_effort_for(stage) for stage in STAGE_SECTIONS}


class ConfigError(ValueError):
    """설정 파일을 읽을 수 없거나 값이 잘못되었다."""


def load_config(project_dir: Path) -> Config:
    """프로젝트 디렉터리의 설정 파일을 읽는다. 파일이 없으면 기본값을 쓴다."""
    path = Path(project_dir) / CONFIG_FILENAME
    if not path.exists():
        return Config()
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path.name}의 형식이 잘못되었다: {exc}") from exc
    try:
        return Config.model_validate(raw)
    except ValueError as exc:
        raise ConfigError(f"{path.name}의 값이 잘못되었다: {exc}") from exc


_TABLE = re.compile(r"\s*\[\[?[\w.\"' -]+\]\]?\s*(#.*)?$")
_SCOPE_TABLE = re.compile(r"\s*\[scope\]\s*(#.*)?$")


def _reason(exc: Exception) -> str:
    """검증 오류에서 사람이 읽을 사유만 꺼낸다."""
    if isinstance(exc, ValidationError):
        return exc.errors()[0]["msg"].removeprefix("Value error, ")
    return str(exc)


def _value_end(lines: list[str], start: int, end: int) -> int:
    """`start` 줄에서 시작한 설정값이 끝나는 줄. 값이 여러 줄에 걸친 배열일 수 있다."""
    for last in range(start, end):
        try:
            tomllib.loads("".join(lines[start : last + 1]))
        except tomllib.TOMLDecodeError:
            continue
        return last
    return start


def set_attack_surfaces(project_dir: Path, selected: tuple[str, ...]) -> Config:
    """선택값을 sat.toml에 보존한다. 다음 CLI 실행과 자동 재개에서도 같은 값을 쓴다.

    다른 설정과 주석은 그대로 둔다. 고친 내용을 통째로 다시 읽어 확인한 뒤에만 파일을 바꾼다.
    """
    try:
        ScopeConfig.model_validate({"attack_surfaces": selected})
    except ValidationError as exc:
        raise ConfigError(f"공격 표면 선택값이 잘못되었다: {_reason(exc)}") from exc
    path = Path(project_dir) / CONFIG_FILENAME
    # 설정 파일이 없으면 기본값으로 읽는 것과 같으므로, 기본 설정에서 시작한다.
    text = path.read_text(encoding="utf-8") if path.exists() else default_config_toml()
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    scope = next((i for i, line in enumerate(lines) if _SCOPE_TABLE.match(line)), None)
    if scope is None:
        if lines and lines[-1].strip():
            lines.append("\n")
        lines.append("[scope]\n")
        scope = len(lines) - 1
    end = next(
        (i for i in range(scope + 1, len(lines)) if _TABLE.match(lines[i])),
        len(lines),
    )
    setting = f"attack_surfaces = {_toml_value(selected)}\n"
    existing = next(
        (i for i in range(scope + 1, end) if re.match(r"\s*attack_surfaces\s*=", lines[i])),
        None,
    )
    if existing is None:
        lines.insert(scope + 1, setting)
    else:
        lines[existing : _value_end(lines, existing, end) + 1] = [setting]
    candidate = "".join(lines)
    try:
        config = Config.model_validate(tomllib.loads(candidate))
    except (ValueError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"{path.name}의 값이 잘못되었다: {_reason(exc)}") from exc
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(candidate, encoding="utf-8")
    os.replace(temporary, path)
    return config


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, str):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    if isinstance(value, dict):
        items = ", ".join(f"{_toml_value(str(k))} = {_toml_value(v)}" for k, v in value.items())
        return "{" + (f" {items} " if items else "") + "}"
    raise TypeError(f"TOML로 쓸 수 없는 값: {value!r}")


def default_config_toml() -> str:
    """기본값을 담은 설정 파일 본문. 새 프로젝트를 만들 때 쓴다."""
    lines = ["# SAT 프로젝트 설정. 값을 바꾸면 다음 실행부터 반영된다.", ""]
    for section, values in Config().model_dump().items():
        lines.append(f"[{section}]")
        for key, value in values.items():
            if value is None:
                lines.append(f"# {key} = (설정하지 않음)")
            else:
                lines.append(f"{key} = {_toml_value(value)}")
        lines.append("")
    return "\n".join(lines)
