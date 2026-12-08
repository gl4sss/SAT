"""코드 검토 단계(S2)의 실행 (요구 명세서 5.4절).

사전 점검 → 시험 실행과 사용자 확인 → 층마다 청크를 할당해 검토 → 실패 처리 순서로 돈다.
LLM은 주입받은 워커 함수만 부른다. 이 모듈은 LLM을 직접 호출하지 않는다.
"""

from __future__ import annotations

import hashlib
import json
import random
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol

from sat.extract.base import CACHE_DIR
from sat.models import worker_schema
from sat.models.records import (
    FLAG_SWITCH_ON_TABLE,
    FLAG_WARNED,
    ExclusionReason,
    FindingStatus,
    RequestType,
    ReviewState,
    Run,
    Scope,
    SourceKind,
    UnitKind,
)
from sat.orchestrator import stages
from sat.orchestrator.queue import DONE, FAILED, Validation, WorkUnit, run_stage
from sat.project import EVIDENCE_DIR, META_TARGETS, Project
from sat.review import crosscheck
from sat.review.apply import MODE_PILOT, MODE_RECHECK, MODE_REVIEW, apply_review
from sat.review.chunker import STAGE, SourceCache, build_chunks, plan_work_units
from sat.review.prompt import build_review_prompt, prompt_version
from sat.review.validate import validate_review
from sat.userreq.requests import (
    OPTION_EXEMPT,
    OPTION_PROCEED,
    OPTION_RETRY,
    OPTION_SKIP,
    OPTION_STOP,
    UNOBTAINED_KEY,
)

PILOT_STAGE = "S2-pilot"
RECHECK_STAGE = "S2-recheck"
META_RECHECK = "recheck_result"
META_CROSSCHECK = crosscheck.META_RESULT
CROSS_STAGE = crosscheck.CROSS_STAGE
# 교차 확인을 설정으로 꺼서 돌리지 않았을 때의 상태 이름.
SKIPPED = "건너뜀"
MAX_PASSES = 8
META_RUN_ID = "current_run_id"
META_USAGE = "usage_totals"
META_PILOT = "pilot_result"
# 시험 실행을 시작할 때의 누적 사용량. 시험 실행이 쓴 양을 재는 기준이다.
META_PILOT_USAGE = "pilot_usage_before"
PILOT_KEY = "pilot"
PREFLIGHT_KEY = "tool:codex"
BUDGET_KEY = "budget"

PREFLIGHT_PROMPT = "점검용 호출이다. `ok` 항목에 true를 넣어 답한다. 다른 일은 하지 않는다."
PREFLIGHT_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["ok"],
    "properties": {"ok": {"type": "boolean"}},
}


class Worker(Protocol):
    """워커가 갖춰야 할 호출 형태. 실제 구현은 sat.worker.codex.CodexRunner이다."""

    def call(self, prompt: str, schema: dict): ...


@dataclass
class ReviewSummary:
    status: str = "완료"
    message: str = ""
    planned: int = 0
    completed: int = 0
    failed_attempts: int = 0
    findings: int = 0
    split: int = 0
    unreviewable: list[str] = field(default_factory=list)
    recheck: dict | None = None
    crosscheck: dict | None = None
    stage: str = "S2"


def review_schema() -> dict:
    return worker_schema("worker_review_output")


# ---------------------------------------------------------------- 사용량 (NFR-04)


def add_usage(project: Project, result, calls: int = 1) -> dict:
    totals = project.store.get_meta(
        META_USAGE,
        {"calls": 0, "input_tokens": 0, "output_tokens": 0, "seconds": 0.0, "failed_calls": 0},
    )
    totals["calls"] += calls
    totals["input_tokens"] += result.usage.input_tokens
    # 입력 토큰 가운데 캐시에서 읽은 것. 같은 세션에서 문맥을 거듭 보내는 몫이 여기 잡힌다.
    cached = getattr(result.usage, "cached_input_tokens", 0)
    totals["cached_input_tokens"] = totals.get("cached_input_tokens", 0) + cached
    totals["output_tokens"] += result.usage.output_tokens
    totals["seconds"] = round(totals["seconds"] + result.seconds, 1)
    if not result.ok:
        totals["failed_calls"] += 1
    project.store.set_meta(META_USAGE, totals)
    return totals


def failed_call(
    result, project: Project | None = None, wu: WorkUnit | None = None, prompt: str | None = None
) -> Validation:
    """워커 호출이 실패했을 때의 검증 결과.

    사용량 한도로 실패한 것은 작업 단위의 탓이 아니다. 시도로 세지 않고 단계를 멈춘다 (OPS-05).
    워커 도구가 일을 시작하지 못한 것도 같다. 그대로 두면 모든 청크가 시도를 다 쓰고 쪼개져
    검토 불가로 넘어간다.

    프로젝트와 작업 단위를 주면 실패한 사유를 이력에 남긴다. 다시 시도해 성공하면 작업 단위의
    오류가 지워져 원인을 알 수 없게 되기 때문이다. 제공자의 안전 필터에 막힌 호출은 사람이 직접
    볼 수 있게 기록을 따로 남긴다.
    """
    if project is not None and wu is not None:
        blocked = bool(getattr(result, "blocked", False))
        record = save_blocked(project, wu, result, prompt) if blocked else None
        project.store.log_event(
            "worker_call_failed",
            {
                "work_unit": wu.id,
                "attempt": wu.attempts,
                "error": (result.error or "워커 호출 실패")[:500],
                "blocked": blocked,
                "record": record,
            },
        )
    halt = bool(getattr(result, "limited", False) or getattr(result, "unavailable", False))
    return Validation(False, result.error or "워커 호출 실패", halt=halt)


def over_budget(project: Project) -> bool:
    budget = project.config.limits.token_budget
    if budget is None:
        return False
    totals = project.store.get_meta(META_USAGE, {})
    return totals.get("input_tokens", 0) + totals.get("output_tokens", 0) >= budget


# ---------------------------------------------------------------- 실행 기록 (OPS-04)


def start_run(
    project: Project,
    codex_cli_version: str | None,
    codex_config: str | None,
    prompts: str | None = None,
    stage: str = "S2",
) -> str:
    store = project.store
    worker = project.config.worker
    run_id = store.next_id("RUN")
    run = Run(
        run_id=run_id,
        target_sha256=[t["sha256"] for t in store.get_meta(META_TARGETS, [])],
        model=worker.model,
        reasoning_effort=project.config.reasoning_effort_for(stage),
        cyber_access_program=worker.cyber_access_program,
        codex_cli_version=codex_cli_version,
        codex_config_sha256=codex_config,
        prompt_version=prompts or prompt_version(),
        config=project.config.model_dump(),
        started_at=store.now(),
    )
    with store.transaction():
        store.execute(
            "INSERT INTO runs (run_id, data, created_at) VALUES (?, ?, ?)",
            [run_id, run.model_dump_json(), run.started_at],
        )
        store.set_meta(META_RUN_ID, run_id)
    return run_id


def stage_worker(worker, stage: str):
    """WRK-09: 그 단계의 추론 강도로 호출하는 워커. 그런 구분이 없는 워커는 그대로 쓴다."""
    bind = getattr(worker, "for_stage", None)
    return bind(stage) if callable(bind) else worker


# ---------------------------------------------------------------- 사전 점검 (WRK-11)


def preflight(project: Project, worker: Worker) -> str | None:
    """워커를 쓸 수 있는지 짧은 호출로 확인한다. 문제가 있으면 오류 내용을 돌려준다."""
    result = worker.call(PREFLIGHT_PROMPT, PREFLIGHT_SCHEMA)
    add_usage(project, result)
    if result.ok and isinstance(result.output, dict) and result.output.get("ok") is True:
        return None
    return result.error or "점검용 호출의 응답이 기대와 다르다"


def _preflight_request(project: Project, error: str) -> None:
    worker = project.config.worker
    project.requests.create(
        type=RequestType.TOOL,
        reason=(
            "코드 검토에 필요한 Codex CLI 워커를 쓸 수 없다. 로그인 상태, 모델 "
            f"`{worker.model}`, Cyber access program "
            f"`{worker.cyber_access_program or '설정하지 않음'}`을 확인해야 한다."
        ),
        todo=f"오류 내용을 보고 고친 뒤 `{OPTION_RETRY}`를 고르고 검토를 다시 실행한다.",
        options=[OPTION_RETRY, OPTION_STOP],
        error_text=error,
        dedupe_key=PREFLIGHT_KEY,
    )


# ---------------------------------------------------------------- 검토 실행


def _decision(project: Project, key: str) -> str | None:
    data = project.store.scalar(
        "SELECT data FROM requests WHERE dedupe_key = ? AND state = 'responded' "
        "ORDER BY request_id DESC LIMIT 1",
        [key],
    )
    return json.loads(data)["response"] if data else None


def _expected_calls(project: Project, payload: dict) -> dict[str, list[str] | None]:
    expected = {}
    for unit in payload["units"]:
        value = project.store.scalar(
            "SELECT json_extract(data, '$.calls') FROM units WHERE unit_id = ?", [unit["unit_id"]]
        )
        expected[unit["unit_id"]] = None if value is None else json.loads(value)
    return expected


def _candidates(project: Project, payload: dict) -> set[str]:
    """REV-29: 이 작업에 든 단위 가운데 진입점 후보인 것. 후보마다 판정이 있어야 한다."""
    ids = [unit["unit_id"] for unit in payload["units"]]
    marks = ",".join("?" for _ in ids)
    rows = project.store.query(
        f"SELECT unit_id FROM entry_candidates WHERE unit_id IN ({marks})", ids
    )
    return {row["unit_id"] for row in rows}


def _process(
    project: Project,
    worker: Worker,
    stage: str,
    *,
    run_id: str,
    mode: str,
    should_stop: Callable[[], bool],
    round: int | None = None,
):
    """한 단계(또는 한 층)의 작업 단위를 처리한다."""
    store = project.store
    source = SourceCache(project.directory / EVIDENCE_DIR)
    schema = review_schema()
    threshold = project.config.review.call_miss_threshold
    checks: dict[str, object] = {}
    started: dict[str, str] = {}
    sent: dict[str, str] = {}  # 막힌 호출의 기록에 남길, 보낸 프롬프트
    counters = Counter()

    def prepare(wu: WorkUnit) -> str:
        started[wu.id] = store.now()
        return build_review_prompt(project, wu.payload, source)

    def call(wu: WorkUnit, prompt: str):
        sent[wu.id] = prompt
        return worker.call(prompt, schema)

    def validate(wu: WorkUnit, result) -> Validation:
        add_usage(project, result)
        default_unanswered(project)
        prompt = sent.pop(wu.id, None)
        if not result.ok:
            return failed_call(result, project, wu, prompt)
        check = validate_review(
            wu.payload,
            result.output,
            source,
            _expected_calls(project, wu.payload),
            threshold,
            candidates=_candidates(project, wu.payload),
            config=project.config,
        )
        checks[wu.id] = check
        if not check.ok:
            # 다시 시도해 성공하면 작업 단위의 오류가 지워지므로, 불합격 사유를 따로 남긴다.
            store.log_event("review_rejected", {"work_unit": wu.id, "error": check.error})
            save_rejected(project, wu, result.output, check.error)
        return Validation(check.ok, check.error)

    def apply(wu: WorkUnit, result) -> None:
        check = checks.pop(wu.id)
        stats = apply_review(
            project,
            wu.id,
            wu.payload,
            check.output,
            check.call_checks,
            source,
            run_id=run_id,
            session_id=result.session_id or "unknown",
            started_at=started.pop(wu.id, store.now()),
            mode=mode,
        )
        counters.update(stats)

    queue = project.queue
    stats = run_stage(
        queue,
        stage,
        worker=call,
        validate=validate,
        apply=apply,
        concurrency=project.config.worker.concurrency,
        should_stop=lambda: should_stop() or over_budget(project),
        round=round,
        prepare=prepare,
    )
    return stats, counters


def _handle_failures(project: Project, summary: ReviewSummary) -> None:
    """REV-15: 시도 횟수를 다 쓴 청크는 더 작게 나누고, 단위 하나짜리는 검토 불가로 돌린다."""
    queue = project.queue
    for wu in queue.list(STAGE, FAILED):
        units = wu.payload["units"]
        if len(units) > 1:
            # 단위 하나씩의 청크로 나눈다.
            ids = {u["unit_id"] for u in units}
            chunks = build_chunks(project, ids, one_per_chunk=True)
            queue.plan(plan_work_units(project, chunks))
            note = f"더 작은 청크 {len(chunks)}개로 나눔. 마지막 오류: {wu.last_error}"
            queue.retire(wu.id, note)
            summary.split += 1
            continue
        unit_id = units[0]["unit_id"]
        project.store.set_unit_scope(
            unit_id, Scope.UNREVIEWABLE, evidence=f"검토에 반복 실패함: {wu.last_error}"
        )
        queue.retire(wu.id, f"검토 불가로 전환. 마지막 오류: {wu.last_error}")
        project.requests.create(
            type=RequestType.DECISION,
            reason=(
                f"검토 단위 {unit_id}({units[0]['symbol']})의 검토가 "
                f"{project.config.review.max_attempts}회 실패해 `검토 불가`로 돌렸다."
            ),
            todo=(
                f"다시 시도하려면 `{OPTION_RETRY}`를, 이 단위를 검토에서 빼려면 "
                f"`{OPTION_EXEMPT}`를 고른다."
            ),
            options=[OPTION_RETRY, OPTION_EXEMPT],
            affected_units=[unit_id],
            error_text=wu.last_error,
            dedupe_key=f"{FAILED_UNIT_KEY}{unit_id}",
        )
        summary.unreviewable.append(unit_id)


def _restore_retries(project: Project) -> None:
    """사용자가 다시 시도를 고른 검토 불가 단위를 검토 대상으로 되돌린다."""
    rows = project.store.query(
        "SELECT unit_id FROM units WHERE scope = ? AND review_state = ?",
        [Scope.UNREVIEWABLE, ReviewState.NOT_REVIEWED],
    )
    for row in rows:
        if _decision(project, f"review-failed:{row['unit_id']}") == OPTION_RETRY:
            pending = project.store.scalar(
                "SELECT COUNT(*) FROM requests WHERE dedupe_key = ? AND state = 'pending'",
                [f"review-failed:{row['unit_id']}"],
            )
            if not pending:
                project.store.set_unit_scope(row["unit_id"], Scope.IN_SCOPE)


def plan_review(project: Project) -> int:
    """아직 작업 단위가 없는 검토 대상 단위를 청크로 계획한다 (WRK-02)."""
    planned = set()
    for wu in project.queue.list(STAGE):
        if wu.state not in ("done", "retired"):
            planned |= {u["unit_id"] for u in wu.payload["units"]}
    rows = project.store.query(
        "SELECT unit_id FROM units WHERE scope = ? AND review_state = ?",
        [Scope.IN_SCOPE, ReviewState.NOT_REVIEWED],
    )
    todo = {row["unit_id"] for row in rows} - planned
    if not todo:
        return 0
    chunks = build_chunks(project, todo)
    return project.queue.plan(plan_work_units(project, chunks))


# ---------------------------------------------------------------- 시험 실행 (REV-25)


# 표본의 층: 대상 바이너리와 원문 종류 (REV-14). 미탐률은 원문 종류별로 낸다 (REV-20).
_STRATA = (
    "SELECT unit_id, COALESCE(json_extract(data, '$.native.binary_sha256'), '') AS sha, "
    "COALESCE(json_extract(data, '$.native.source_kind'), '미상') AS source FROM units "
)


def pilot_sample(project: Project) -> set[str]:
    """검토 대상의 일정 비율을 대상 바이너리와 원문 종류의 비율을 유지해 고정 시드로 뽑는다."""
    ratio = project.config.review.pilot_ratio
    rows = project.store.query(
        _STRATA + "WHERE scope = ? AND review_state = ? ORDER BY unit_id",
        [Scope.IN_SCOPE, ReviewState.NOT_REVIEWED],
    )
    by_kind: dict[str, list[str]] = {}
    for row in rows:
        by_kind.setdefault(f"{row['sha']}:{row['source']}", []).append(row["unit_id"])
    seed = ",".join(t["sha256"] for t in project.store.get_meta(META_TARGETS, []))
    chosen: set[str] = set()
    for kind, ids in sorted(by_kind.items()):
        count = max(1, round(len(ids) * ratio))
        chosen |= set(random.Random(f"{seed}:{kind}").sample(ids, min(count, len(ids))))
    return chosen


def run_pilot(project: Project, worker: Worker, run_id: str) -> dict:
    """시험 실행. 검토 대상의 일부를 먼저 검토해 전체의 비용과 시간을 어림한다.

    결과는 버리지 않는다. 본 검토와 같은 프롬프트와 검증을 거친 검토이므로 발견, 검토 기록,
    완료 상태가 그대로 남고, 본 검토는 남은 단위만 한다. 끝내 실패한 청크의 단위는 미검토로
    남아 본 검토에서 다시 한다.
    """
    store = project.store
    queue = project.queue
    empty = {"calls": 0, "input_tokens": 0, "output_tokens": 0, "seconds": 0.0, "failed_calls": 0}
    if not queue.list(PILOT_STAGE):
        chunks = build_chunks(project, pilot_sample(project))
        queue.plan(plan_work_units(project, chunks, prefix=PILOT_STAGE))
        # 중단했다가 이어서 하더라도 처음 시작할 때의 사용량과 견준다.
        store.set_meta(META_PILOT_USAGE, store.get_meta(META_USAGE, empty))
    before = store.get_meta(META_PILOT_USAGE, empty)
    planned = queue.list(PILOT_STAGE)
    # 표본은 계획해 둔 작업 단위에서 읽는다. 검토가 진행되면 미검토 단위가 줄어 다시 뽑을 수 없다.
    sample = {u["unit_id"] for wu in planned for u in wu.payload["units"]}
    chunks = planned

    _process(
        project,
        worker,
        PILOT_STAGE,
        run_id=run_id,
        mode=MODE_PILOT,
        should_stop=lambda: False,
    )
    pilot_findings = store.scalar(
        "SELECT COUNT(*) FROM findings WHERE json_extract(data, '$.origin.work_unit_id') LIKE ?",
        [f"{PILOT_STAGE}-%"],
    )
    counts = queue.counts(PILOT_STAGE)
    attempts = store.scalar(
        "SELECT COALESCE(SUM(attempts), 0) FROM work_units WHERE stage = ?", [PILOT_STAGE]
    )
    after = store.get_meta(META_USAGE, before)
    # 여기부터의 "남은"은 시험 실행 뒤에도 미검토인 단위이다. 본 검토가 할 몫이다.
    all_units = store.scalar(
        "SELECT COUNT(*) FROM units WHERE scope = ? AND review_state = ?",
        [Scope.IN_SCOPE, ReviewState.NOT_REVIEWED],
    )
    all_lines = store.scalar(
        "SELECT COALESCE(SUM(line_count), 0) FROM units WHERE scope = ? AND review_state = ?",
        [Scope.IN_SCOPE, ReviewState.NOT_REVIEWED],
    )
    sample_lines = store.scalar(
        f"SELECT COALESCE(SUM(line_count), 0) FROM units WHERE unit_id IN "
        f"({','.join('?' for _ in sample)})",
        sorted(sample),
    )
    calls = after["calls"] - before["calls"]
    tokens = (after["input_tokens"] + after["output_tokens"]) - (
        before["input_tokens"] + before["output_tokens"]
    )
    seconds = after["seconds"] - before["seconds"]
    scale = all_lines / sample_lines if sample_lines else 0
    concurrency = project.config.worker.concurrency
    result = {
        "sample_units": len(sample),
        "sample_lines": sample_lines,
        "chunks": len(chunks),
        "calls": calls,
        "completed_chunks": counts[DONE],
        "failed_attempts": attempts - counts[DONE],
        "given_up_chunks": counts[FAILED],
        "reviewed_units": store.scalar(
            f"SELECT COUNT(*) FROM units WHERE review_state = ? AND unit_id IN "
            f"({','.join('?' for _ in sample)})",
            [ReviewState.REVIEWED, *sorted(sample)],
        ),
        "findings": pilot_findings,
        "tokens": tokens,
        "seconds": round(seconds, 1),
        "all_units": all_units,
        "all_lines": all_lines,
        "estimated_tokens": int(tokens * scale),
        "estimated_hours": round(seconds * scale / 3600 / concurrency, 1),
        "estimated_findings": int(pilot_findings * scale),
    }
    store.set_meta(META_PILOT, result)
    return result


def _extra_work_note(project: Project) -> str:
    """예상치에 들지 않은 일(표본 재검토, 교차 확인)의 크기를 알린다."""
    flagged = project.store.scalar(
        "SELECT COUNT(*) FROM units WHERE scope = ? AND json_extract(data, '$.kind') = ? "
        "AND json_extract(data, '$.native.source_kind') = ? "
        "AND (json_extract(data, '$.flags') LIKE ? OR json_extract(data, '$.flags') LIKE ?)",
        [
            Scope.IN_SCOPE,
            UnitKind.NATIVE_FUNCTION,
            SourceKind.PSEUDO,
            f'%"{FLAG_WARNED}"%',
            f'%"{FLAG_SWITCH_ON_TABLE}"%',
        ],
    )
    ratio = project.config.review.recheck_ratio
    return (
        f"\n이 예상에 들지 않은 일: 표본 재검토(검토한 단위의 {ratio:.0%})와 교차 확인. 교차 "
        f"확인은 부실 코드가 등록된 함수와, 디컴파일러의 경고가 붙었거나 switch의 표가 포인터 "
        f"칸과 겹치는 함수 {flagged:,}개를 디스어셈블리와 함께 다시 본다."
    )


def _pilot_request(project: Project, result: dict) -> None:
    project.requests.create(
        type=RequestType.DECISION,
        reason=(
            f"시험 실행을 마쳤다. 검토 대상 가운데 {result['sample_units']:,}개 단위"
            f"({result['sample_lines']:,}줄)를 청크 {result['chunks']}개로 검토했다. "
            f"이 가운데 {result['reviewed_units']:,}개가 검토 완료로 남았고, 본 검토는 남은 "
            f"{result['all_units']:,}개 단위({result['all_lines']:,}줄)만 한다. "
            f"호출 {result['calls']}회, 토큰 {result['tokens']:,}개, "
            f"{result['seconds']:.0f}초가 "
            f"들었고, 실패한 시도는 {result['failed_attempts']}회, 끝내 실패한 청크는 "
            f"{result['given_up_chunks']}개, 발견은 {result['findings']}건이었다.\n"
            f"남은 검토의 예상: 토큰 약 {result['estimated_tokens']:,}개, 워커 "
            f"{project.config.worker.concurrency}개로 약 {result['estimated_hours']}시간, "
            f"발견 약 {result['estimated_findings']}건. "
            "줄 수에 비례한다고 보고 낸 값이며, 사용량 한도로 인한 대기는 넣지 않았다."
            + _extra_work_note(project)
        ),
        todo=(
            f"본 검토를 시작하려면 `{OPTION_PROCEED}`을 고르고 검토를 다시 실행한다. "
            "청크 크기나 워커 수를 바꾸려면 프로젝트 설정을 고친 뒤 고른다."
        ),
        options=[OPTION_PROCEED, OPTION_STOP],
        dedupe_key=PILOT_KEY,
    )


# ---------------------------------------------------------------- 표본 재검토 (REV-14, REV-20)


def recheck_sample(project: Project) -> set[str]:
    """재검토할 단위를 고른다.

    단위마다 고정된 값(대상의 해시와 단위 ID에서 계산)이 표본 비율보다 작으면 고른다.
    같은 프로젝트에서는 항상 같은 표본이 나오고, 나중에 단위가 늘어도 이미 고른 단위는
    그대로이다. 대상 바이너리와 원문 종류의 짝마다 적어도 하나는 고른다.
    """
    ratio = project.config.review.recheck_ratio
    if ratio <= 0:
        return set()
    seed = ",".join(t["sha256"] for t in project.store.get_meta(META_TARGETS, []))
    rows = project.store.query(
        _STRATA + "WHERE scope = ? AND review_state = ? ORDER BY unit_id",
        [Scope.IN_SCOPE, ReviewState.REVIEWED],
    )
    by_kind: dict[str, list[tuple[float, str]]] = {}
    for row in rows:
        digest = hashlib.sha256(f"{seed}:recheck:{row['unit_id']}".encode()).hexdigest()
        by_kind.setdefault(f"{row['sha']}:{row['source']}", []).append(
            (int(digest[:8], 16) / 0xFFFFFFFF, row["unit_id"])
        )
    chosen: set[str] = set()
    for scored in by_kind.values():
        picked = {unit_id for score, unit_id in scored if score < ratio}
        chosen |= picked or {min(scored)[1]}
    return chosen


def _recheck_records(project: Project) -> dict[str, bool]:
    """재검토 기록이 있는 단위 → 첫 검토가 놓친 부실 코드가 나왔는지."""
    rows = project.store.query(
        "SELECT unit_id, json_array_length(json_extract(data, '$.new_finding_ids')) AS fresh "
        "FROM reviews WHERE work_unit_id LIKE ?",
        [f"{RECHECK_STAGE}-%"],
    )
    result: dict[str, bool] = {}
    for row in rows:
        result[row["unit_id"]] = result.get(row["unit_id"], False) or bool(row["fresh"])
    return result


def miss_rates(project: Project, sample: set[str]) -> dict[str, dict]:
    """REV-20: 원문 종류별 미탐률. 표본에 든 단위만 센다."""
    records = _recheck_records(project)
    result: dict[str, dict] = {}
    if not sample:
        return result
    marks = ",".join("?" for _ in sample)
    rows = project.store.query(
        _STRATA + f"WHERE unit_id IN ({marks}) ORDER BY unit_id", sorted(sample)
    )
    for row in rows:
        entry = result.setdefault(
            row["source"], {"sampled": 0, "rechecked": 0, "missed": 0, "miss_rate": 0.0}
        )
        entry["sampled"] += 1
        if row["unit_id"] in records:
            entry["rechecked"] += 1
            entry["missed"] += int(records[row["unit_id"]])
    for entry in result.values():
        if entry["rechecked"]:
            entry["miss_rate"] = round(entry["missed"] / entry["rechecked"], 4)
    return result


def _plan_recheck(project: Project, wanted: set[str]) -> int:
    queue = project.queue
    planned: set[str] = set()
    for wu in queue.list(RECHECK_STAGE):
        if wu.state not in ("done", "retired"):
            planned |= {u["unit_id"] for u in wu.payload["units"]}
    todo = wanted - set(_recheck_records(project)) - planned
    if not todo:
        return 0
    chunks = build_chunks(project, todo, include_reviewed=True)
    return queue.plan(plan_work_units(project, chunks, prefix=RECHECK_STAGE))


def _drain_recheck(
    project: Project, worker: Worker, run_id: str, should_stop: Callable[[], bool]
) -> bool:
    """재검토 작업 단위를 처리한다. 남김없이 끝났으면 참을 돌려준다."""
    queue = project.queue
    for layer in queue.pending_rounds(RECHECK_STAGE):
        if should_stop() or over_budget(project):
            break
        _process(
            project,
            worker,
            RECHECK_STAGE,
            run_id=run_id,
            mode=MODE_RECHECK,
            should_stop=should_stop,
            round=layer,
        )
    for wu in queue.list(RECHECK_STAGE, FAILED):
        # 이미 한 번 검토한 단위이므로 검토 불가로 돌리지 않는다. 재지 못한 것으로 남긴다.
        queue.retire(wu.id, f"재검토 실패. 미탐률 계산에서 뺌. 마지막 오류: {wu.last_error}")
    return not queue.pending_rounds(RECHECK_STAGE)


def run_recheck(
    project: Project, worker: Worker, run_id: str, should_stop: Callable[[], bool]
) -> dict:
    """검토가 끝난 단위의 표본을 독립된 세션으로 다시 검토해 미탐률을 잰다.

    재검토의 프롬프트에는 그 단위의 첫 검토 결과가 들어가지 않는다. 새로 나온 부실 코드는
    등록한다. 미탐률이 기준을 넘는 원문 종류는 그 종류 전체를 다시 검토한다.
    """
    store = project.store
    threshold = project.config.review.miss_rate_threshold
    sample = recheck_sample(project)
    _plan_recheck(project, sample)
    finished = _drain_recheck(project, worker, run_id, should_stop)
    rates = miss_rates(project, sample)
    previous = store.get_meta(META_RECHECK, {})
    widened = list(previous.get("full_recheck_kinds", []))
    result = {
        "status": "완료" if finished else "진행 중",
        "sample_units": len(sample),
        "threshold": threshold,
        "by_kind": rates,
        "full_recheck_kinds": widened,
    }
    if finished:
        over = sorted(
            kind
            for kind, entry in rates.items()
            if entry["rechecked"] and entry["miss_rate"] > threshold and kind not in widened
        )
        if over:
            marks = ",".join("?" for _ in over)
            rows = store.query(
                f"SELECT unit_id FROM units WHERE scope = ? AND review_state = ? "
                f"AND COALESCE(json_extract(data, '$.native.source_kind'), '미상') IN ({marks})",
                [Scope.IN_SCOPE, ReviewState.REVIEWED, *over],
            )
            _plan_recheck(project, {row["unit_id"] for row in rows})
            finished = _drain_recheck(project, worker, run_id, should_stop)
            if finished:
                widened += over
            result["status"] = "완료" if finished else "진행 중"
            result["full_recheck_kinds"] = widened
    with store.transaction():
        store.set_meta(META_RECHECK, result)
        if finished:
            store.set_meta(stages.META_RECHECK_DONE, True)
            store.log_event("recheck_finished", {"sample_units": len(sample), "widened": widened})
    return result


def skip_recheck(project: Project) -> dict:
    """표본 재검토를 돌리지 않고 넘어간다 (`review.recheck_ratio`가 0이다).

    재지 않은 것의 수를 남긴다 (조용히 줄이지 않는다). 앞서 끝난 재검토의 결과와 거기서 등록된
    부실 코드는 그대로 두고, 대기 중인 작업도 지우지 않는다. 미탐률은 재검토를 마친 단위만으로
    낸다. G2의 표본 재검토 조건은 채운 것으로 둔다. 단계가 S2에 머무는 동안 비율을 올리고
    `recheck_done`을 되돌려 검토를 다시 실행하면 남은 작업을 이어서 본다.
    """
    store = project.store
    waiting = [
        wu for wu in project.queue.list(RECHECK_STAGE) if wu.state not in ("done", "retired")
    ]
    rechecked = set(_recheck_records(project))
    left = {u["unit_id"] for wu in waiting for u in wu.payload["units"]} - rechecked
    result = {
        "status": SKIPPED,
        "sample_units": len(rechecked),
        "threshold": project.config.review.miss_rate_threshold,
        "by_kind": miss_rates(project, rechecked),
        "full_recheck_kinds": list(store.get_meta(META_RECHECK, {}).get("full_recheck_kinds", [])),
        "remaining_work_units": len(waiting),
        "remaining_units": len(left),
    }
    previous = store.get_meta(META_RECHECK)
    with store.transaction():
        store.set_meta(META_RECHECK, result)
        store.set_meta(stages.META_RECHECK_DONE, True)
        if previous != result:
            store.log_event("recheck_skipped", result)
    return result


# ---------------------------------------------------------------- 교차 확인 (REV-27, REV-28)


def run_crosscheck(
    project: Project, worker: Worker, run_id: str, should_stop: Callable[[], bool]
) -> dict:
    """의사코드에 기댄 판정을 디스어셈블리와 함께 다시 본다.

    대상은 `crosscheck.select_targets`가 기계적으로 고른다. 재검토가 발견을 더하면 그 함수가
    새 대상이 되므로, 남은 대상이 없을 때까지 계획과 처리를 되풀이한다. 끝내 실패한 작업의
    발견은 `가릴 수 없음`으로 남긴다.
    """
    store = project.store
    queue = project.queue
    source = SourceCache(project.directory / EVIDENCE_DIR)
    schema = worker_schema("worker_crosscheck_output")
    checks: dict[str, object] = {}
    sent: dict[str, str] = {}

    def prepare(wu: WorkUnit) -> str:
        return crosscheck.build_crosscheck_prompt(project, wu.payload, source)

    def call(wu: WorkUnit, prompt: str):
        sent[wu.id] = prompt
        return worker.call(prompt, schema)

    def validate(wu: WorkUnit, result) -> Validation:
        add_usage(project, result)
        prompt = sent.pop(wu.id, None)
        if not result.ok:
            return failed_call(result, project, wu, prompt)
        check = crosscheck.validate_crosscheck(project, wu.payload, result.output, source)
        checks[wu.id] = check
        if not check.ok:
            store.log_event("crosscheck_rejected", {"work_unit": wu.id, "error": check.error})
            save_rejected(project, wu, result.output, check.error)
        return Validation(check.ok, check.error)

    def apply(wu: WorkUnit, result) -> None:
        crosscheck.apply_crosscheck(
            project,
            wu,
            checks.pop(wu.id),
            source,
            run_id=run_id,
            session_id=result.session_id or "unknown",
        )

    def halted() -> bool:
        return should_stop() or over_budget(project)

    def settle() -> None:
        # 앞선 실행이 정리하기 전에 끊겼어도 남지 않게, 돌리기 전과 뒤에 모두 정리한다.
        for wu in queue.list(CROSS_STAGE, FAILED):
            with store.transaction():
                crosscheck.settle_failed(project, wu)
            queue.retire(
                wu.id, f"교차 확인 실패. `가릴 수 없음`으로 남김. 마지막 오류: {wu.last_error}"
            )

    for _ in range(MAX_PASSES):
        settle()
        crosscheck.plan_crosscheck(project)
        if not queue.pending_rounds(CROSS_STAGE) or halted():
            break
        run_stage(
            queue,
            CROSS_STAGE,
            worker=call,
            validate=validate,
            apply=apply,
            concurrency=project.config.worker.concurrency,
            should_stop=halted,
            prepare=prepare,
        )
        settle()
    remaining = crosscheck.pending_targets(project)
    result = crosscheck.summary(project) | {
        "status": "완료" if not remaining else "진행 중",
        "remaining": remaining,
    }
    with store.transaction():
        store.set_meta(META_CROSSCHECK, result)
        store.set_meta(stages.META_CROSSCHECK_DONE, not remaining)
        if not remaining:
            store.log_event("crosscheck_finished", result)
    return result


def skip_crosscheck(project: Project) -> dict:
    """교차 확인을 돌리지 않고 넘어간다 (`review.crosscheck`가 꺼져 있다).

    확인하지 않은 대상과 발견의 수를 남긴다 (조용히 줄이지 않는다). 앞서 끝난 교차 확인의 결과는
    그대로 두고 대기 중인 작업도 지우지 않는다. G2의 교차 확인 조건은 채운 것으로 둔다. 단계가
    S2에 머무는 동안 설정을 켜고 검토를 다시 실행하면 남은 대상을 이어서 본다.
    """
    store = project.store
    result = crosscheck.summary(project) | {
        "status": SKIPPED,
        "remaining": crosscheck.pending_targets(project),
        "unchecked_findings": crosscheck.unchecked_finding_count(project),
    }
    previous = store.get_meta(META_CROSSCHECK)
    with store.transaction():
        store.set_meta(META_CROSSCHECK, result)
        store.set_meta(stages.META_CROSSCHECK_DONE, True)
        if previous != result:
            store.log_event("crosscheck_skipped", result)
    return result


# ---------------------------------------------------------------- 면제 철회 (OPS-03)


class RestartError(ValueError):
    pass


def retry_failed_pilot(project: Project) -> int:
    """시험 실행에서 끝내 실패한 청크를 다시 시도하게 돌린다. 돌린 청크의 수를 돌려준다.

    검증 규칙을 고친 뒤에 그 규칙 때문에 실패한 청크만 다시 돌려 보려고 쓴다. 시험 실행의
    결과에 대한 요청은 거둔다. 다시 실행하면 돌린 청크만 처리하고 예상치를 새로 낸다.
    본 검토가 이미 시작된 뒤에는 쓸 일이 없다. 그 단위들은 본 검토가 검토한다.
    """
    store = project.store
    if stages.read_snapshot(store).stage is not stages.Stage.S2:
        raise RestartError("코드 검토 단계에서만 할 수 있다")
    if _decision(project, PILOT_KEY) is not None:
        raise RestartError(
            "시험 실행의 결과에 이미 응답했다. 실패한 청크의 단위는 본 검토에서 검토한다"
        )
    with store.transaction():
        count = project.queue.retry_failed(PILOT_STAGE)
        if count:
            request_id = project.requests.pending_keys().get(PILOT_KEY)
            if request_id is not None:
                project.requests.withdraw(request_id)
            store.execute("DELETE FROM meta WHERE key = ?", [META_PILOT])
            store.log_event("review_retry_failed", {"stage": PILOT_STAGE, "work_units": count})
    return count


DEFAULTED_NOTE = "응답이 없어 기본값으로 처리함"


def default_unanswered(project: Project, now: datetime | None = None) -> list[str]:
    """응답이 없는 미확보 코드의 자료 공급 요청을 `공급하지 않음`으로 닫는다. 닫은 요청의 ID.

    사용자가 그렇게 하도록 설정으로 정한 것이다(`review.unobtained_default_seconds`). 사용자의
    응답이 아니므로 메모와 이력에 기본값으로 처리했다는 것을 남긴다.
    """
    wait = project.config.review.unobtained_default_seconds
    if wait is None:
        return []
    now = now or datetime.now(UTC)
    closed = []
    for key, request_id in sorted(project.requests.pending_keys().items()):
        if not key.startswith(UNOBTAINED_KEY):
            continue
        request = project.requests.get(request_id)
        if OPTION_SKIP not in request.options:
            continue
        try:
            created = datetime.fromisoformat(request.created_at)
        except ValueError:
            continue
        if (now - created).total_seconds() < wait:
            continue
        project.requests.respond(request.id, OPTION_SKIP, DEFAULTED_NOTE)
        project.store.log_event("request_defaulted", {"id": request.id, "choice": OPTION_SKIP})
        closed.append(request.id)
    return closed


REJECTED_DIR = "rejected"


def save_rejected(project: Project, wu: WorkUnit, output, error: str | None) -> None:
    """검증에 불합격한 응답을 프로젝트의 캐시 폴더에 남긴다.

    불합격의 원인이 워커인지 검증 규칙인지는 응답을 보아야 가릴 수 있다. 증적이 아니므로
    증적 묶음 밖에 둔다. 남기지 못해도 실행을 막지 않는다.
    """
    try:
        folder = project.directory / CACHE_DIR / REJECTED_DIR
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{wu.id}-{wu.attempts}-{project.store.now().replace(':', '')}.json"
        record = {"work_unit": wu.id, "stage": wu.stage, "error": error, "output": output}
        path.write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")
    except (OSError, TypeError, ValueError):
        pass


BLOCKED_DIR = "blocked"


def save_blocked(project: Project, wu: WorkUnit, result, prompt: str | None) -> str | None:
    """제공자의 안전 필터에 막힌 호출을 프로젝트의 캐시 폴더에 남긴다. 파일 이름을 돌려준다.

    맡긴 일(작업 단위의 내용과 보낸 프롬프트)과 워커가 막히기 전까지 한 일을 함께 적는다.
    막힌 작업은 다시 시켜도 막히기 쉬우므로, 사용자가 이것을 보고 직접 검토한다. 증적이 아니므로
    증적 묶음 밖에 둔다. 남기지 못해도 실행을 막지 않는다.
    """
    try:
        folder = project.directory / CACHE_DIR / BLOCKED_DIR
        folder.mkdir(parents=True, exist_ok=True)
        at = project.store.now()
        name = f"{wu.id}-{wu.attempts}-{at.replace(':', '')}.json"
        record = {
            "work_unit": wu.id,
            "stage": wu.stage,
            "attempt": wu.attempts,
            "at": at,
            "error": result.error,
            "session_id": getattr(result, "session_id", None),
            "tool_calls": getattr(result, "tool_calls", 0),
            "seconds": getattr(result, "seconds", 0.0),
            "payload": wu.payload,
            "prompt": prompt,
            "transcript": list(getattr(result, "transcript", ())),
        }
        (folder / name).write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")
        return name
    except (OSError, TypeError, ValueError):
        return None


RESTART_STAGES = (STAGE, PILOT_STAGE, RECHECK_STAGE, CROSS_STAGE)
RESTART_REQUEST_KEYS = (PILOT_KEY, BUDGET_KEY, PREFLIGHT_KEY)
RESTARTED_SUFFIX = ":되돌리기 전"
FAILED_UNIT_KEY = "review-failed:"


def restart_counts(project: Project) -> dict[str, int]:
    """처음부터 다시 하면 지워지는 것의 수."""
    store = project.store
    marks = ",".join("?" for _ in RESTART_STAGES)
    return {
        "work_units": store.scalar(
            f"SELECT COUNT(*) FROM work_units WHERE stage IN ({marks})", list(RESTART_STAGES)
        ),
        "reviews": store.scalar("SELECT COUNT(*) FROM reviews"),
        "findings": store.scalar(
            "SELECT COUNT(*) FROM findings WHERE json_extract(data, '$.origin.stage') = ?", [STAGE]
        ),
        "reviewed_units": store.scalar(
            "SELECT COUNT(*) FROM units WHERE review_state = ?", [ReviewState.REVIEWED]
        ),
    }


def restart_review(project: Project) -> dict[str, int]:
    """코드 검토 단계를 처음 상태로 되돌린다. 지운 것의 수를 돌려준다.

    검토 범위나 설정을 바꾼 뒤에 시험 실행부터 다시 하려고 쓴다. 시험 실행의 표본은 한 번
    정해지면 범위가 바뀌어도 그대로이기 때문이다. 검토 기록, 이 단계의 발견, 작업 단위, 시험
    실행과 표본 재검토와 교차 확인의 결과를 지우고 모든 단위를 미검토로 돌린다. 반복 실패로
    검토 불가가 된 단위도 검토 대상으로 돌아온다. 추출 결과, 사용자가 면제한 단위, 누적
    사용량은 그대로 둔다.
    취약점 키우기로 넘어간 뒤에는 쓸 수 없다. 체인이 이 단계의 발견에 기대고 있기 때문이다.
    """
    store = project.store
    stage = stages.read_snapshot(store).stage
    if stage not in (stages.Stage.S1, stages.Stage.S2):
        raise RestartError(
            f"현재 단계는 {stage}이다. 코드 검토를 처음부터 다시 하는 것은 코드 추출과 "
            "코드 검토 단계에서만 할 수 있다"
        )
    counts = restart_counts(project)
    marks = ",".join("?" for _ in RESTART_STAGES)
    with store.transaction():
        store.execute(f"DELETE FROM work_units WHERE stage IN ({marks})", list(RESTART_STAGES))
        store.execute("DELETE FROM reviews")
        store.execute(
            "DELETE FROM findings WHERE json_extract(data, '$.origin.stage') = ?", [STAGE]
        )
        store.execute(
            "UPDATE units SET review_state = ?, data = json_set(data, '$.review_state', ?) "
            "WHERE review_state = ?",
            [ReviewState.NOT_REVIEWED, ReviewState.NOT_REVIEWED, ReviewState.REVIEWED],
        )
        failed = store.query(
            "SELECT unit_id FROM units WHERE scope = ? AND "
            "json_extract(data, '$.scope_evidence') LIKE ?",
            [Scope.UNREVIEWABLE, "검토에 반복 실패함%"],
        )
        for row in failed:
            store.set_unit_scope(row["unit_id"], Scope.IN_SCOPE)
        for key, request_id in sorted(project.requests.pending_keys().items()):
            if key in RESTART_REQUEST_KEYS or key.startswith(FAILED_UNIT_KEY):
                project.requests.withdraw(request_id)
        # 시험 실행에 이미 한 응답은 지난 판의 것이다. 이력에는 남기되 다시 쓰이지 않게 열쇠를
        # 바꾼다. 그대로 두면 시험 실행과 예상치의 확인 없이 본 검토로 넘어간다 (REV-25).
        store.execute(
            "UPDATE requests SET dedupe_key = dedupe_key || ? "
            "WHERE dedupe_key = ? AND state = 'responded'",
            [RESTARTED_SUFFIX, PILOT_KEY],
        )
        for key in (META_PILOT, META_PILOT_USAGE, META_RECHECK, META_CROSSCHECK):
            store.execute("DELETE FROM meta WHERE key = ?", [key])
        store.execute("DELETE FROM meta WHERE key = ?", [crosscheck.META_PARTIAL])
        store.set_meta(stages.META_RECHECK_DONE, False)
        store.set_meta(stages.META_CROSSCHECK_DONE, False)
        counts["restored_units"] = len(failed)
        store.log_event("review_restarted", counts)
    return counts


class ExemptionError(ValueError):
    pass


def withdraw_exemption(project: Project, unit_id: str, reason: str) -> None:
    """면제했던 검토 단위를 다시 검토 대상으로 되돌린다.

    분모가 늘어나므로 재진입 규칙을 적용한다. 코드 검토 뒤의 단계에 있었으면 코드 검토로
    되돌아가고, 이미 만든 체인은 다시 평가하게 된다.
    """
    store = project.store
    unit = store.get_unit(unit_id)
    if unit is None:
        raise ExemptionError(f"없는 검토 단위이다: {unit_id}")
    if unit.exclusion_reason is not ExclusionReason.EXEMPTED:
        raise ExemptionError(f"면제된 단위가 아니다: {unit_id} ({unit.scope})")
    with store.transaction():
        store.set_unit_scope(unit_id, Scope.IN_SCOPE, evidence=f"면제를 거두었다: {reason}")
        store.log_event("exemption_withdrawn", {"unit": unit_id, "reason": reason})
        stages.on_denominator_grew(store, 1)


# ---------------------------------------------------------------- 진입점


def run_review(
    project: Project,
    worker: Worker,
    *,
    codex_cli_version: str | None = None,
    codex_config: str | None = None,
    should_stop: Callable[[], bool] = lambda: False,
) -> ReviewSummary:
    """코드 검토 단계를 실행한다. 멈춘 곳에서 다시 부르면 이어서 진행한다 (OPS-01)."""
    store = project.store
    summary = ReviewSummary()
    snapshot = stages.read_snapshot(store)
    if snapshot.stage is stages.Stage.S1:
        # 확인을 먼저 해 두고 요청을 나중에 푼 경우, G1이 열려 있어도 단계는 S1에 머문다.
        stages.try_advance(store)
        snapshot = stages.read_snapshot(store)
    summary.stage = snapshot.stage
    if snapshot.stage is stages.Stage.S1:
        gate = stages.gate_g1(snapshot)
        summary.status = "시작할 수 없음"
        summary.message = "코드 추출 단계가 끝나지 않았다: " + "; ".join(gate.reasons)
        return summary
    if snapshot.stage is not stages.Stage.S2:
        summary.status = "해당 없음"
        summary.message = f"현재 단계는 {snapshot.stage}이다"
        return summary

    project.queue.recover()  # OPS-09
    worker = stage_worker(worker, "S2")
    run_id = start_run(project, codex_cli_version, codex_config)

    error = preflight(project, worker)
    if error is not None:
        _preflight_request(project, error)
        summary.status = "도구 문제"
        summary.message = error
        return summary

    answer = _decision(project, PILOT_KEY)
    if answer is None:
        if store.scalar(
            "SELECT COUNT(*) FROM requests WHERE dedupe_key = ? AND state = 'pending'", [PILOT_KEY]
        ):
            summary.status = "사용자 확인 대기"
            summary.message = "시험 실행 결과에 대한 응답을 기다리고 있다"
            return summary
        result = run_pilot(project, worker, run_id)
        _pilot_request(project, result)
        summary.status = "사용자 확인 대기"
        summary.message = "시험 실행을 마쳤다. 예상치를 확인하고 응답해야 본 검토를 시작한다"
        return summary
    if answer != OPTION_PROCEED:
        summary.status = "중단됨"
        summary.message = "사용자가 본 검토를 시작하지 않기로 했다"
        return summary

    _restore_retries(project)
    summary.planned = plan_review(project)
    findings_before = store.scalar(
        "SELECT COUNT(*) FROM findings WHERE status = ?", [FindingStatus.REGISTERED]
    )
    # 실패한 청크를 나누면 새 작업 단위가 생기므로, 남은 것이 없을 때까지 돈다.
    # 나누기는 단위 하나짜리 청크에서 끝나므로 몇 번 안에 끝난다. 그 이상 돌면 결함이다.
    for _ in range(MAX_PASSES):
        rounds = project.queue.pending_rounds(STAGE)
        if not rounds or should_stop() or over_budget(project):
            break
        for layer in rounds:  # REV-23: 아래쪽 층부터
            stats, _ = _process(
                project,
                worker,
                STAGE,
                run_id=run_id,
                mode=MODE_REVIEW,
                should_stop=should_stop,
                round=layer,
            )
            summary.completed += stats.completed
            summary.failed_attempts += stats.failed_attempts
            if should_stop() or over_budget(project):
                break
        _handle_failures(project, summary)

    summary.findings = (
        store.scalar("SELECT COUNT(*) FROM findings WHERE status = ?", [FindingStatus.REGISTERED])
        - findings_before
    )
    idle = not project.queue.pending_rounds(STAGE) and not should_stop()
    if idle and not over_budget(project):
        snapshot = stages.read_snapshot(store)
        if stages.coverage(snapshot).complete:
            if not snapshot.recheck_done:
                if project.config.review.recheck_ratio > 0:
                    summary.recheck = run_recheck(project, worker, run_id, should_stop)
                else:
                    summary.recheck = skip_recheck(project)
            # 교차 확인은 재검토가 더한 발견까지 보아야 하므로 재검토 뒤에 한다 (REV-27).
            if stages.read_snapshot(store).recheck_done:
                if project.config.review.crosscheck:
                    summary.crosscheck = run_crosscheck(project, worker, run_id, should_stop)
                else:
                    summary.crosscheck = skip_crosscheck(project)
            # 재검토와 교차 확인에서 새로 등록된 발견도 이번 실행의 발견으로 센다.
            summary.findings = (
                store.scalar(
                    "SELECT COUNT(*) FROM findings WHERE status = ?", [FindingStatus.REGISTERED]
                )
                - findings_before
            )
    if over_budget(project):
        project.requests.create(
            type=RequestType.DECISION,
            reason="누적 토큰 사용량이 설정한 한도(limits.token_budget)에 도달해 검토를 멈추었다.",
            todo=f"한도를 올린 뒤 `{OPTION_PROCEED}`을 고르고 검토를 다시 실행한다.",
            options=[OPTION_PROCEED, OPTION_STOP],
            dedupe_key=BUDGET_KEY,
        )
        summary.status = "한도 도달"
    elif project.queue.pending_rounds(STAGE):
        summary.status = "일시 정지"
    summary.stage = stages.try_advance(store)
    if summary.status == "완료" and summary.stage is stages.Stage.S2:
        # 검토는 돌았으나 게이트가 열리지 않았다(재검토나 교차 확인이 남았거나, 요청이 대기 중이다).
        gate = stages.gate_g2(stages.read_snapshot(store))
        summary.status = "진행 중"
        summary.message = "코드 검토가 끝나지 않았다: " + "; ".join(gate.reasons)
    return summary
