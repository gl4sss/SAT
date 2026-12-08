"""보고서 작성 단계(S4)의 실행 (요구 명세서 5.6절).

증적 묶음을 내보내고, 종합 보고서 하나와 체인별 취약점 보고서를 워커에게 쓰게 한 뒤,
대조를 통과한 것만 묶음에 넣는다. LLM은 주입받은 워커 함수만 부른다.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

from sat.config import WEB_SEARCH_OFF
from sat.models import worker_schema
from sat.models.records import RequestType
from sat.orchestrator import stages
from sat.orchestrator.queue import (
    BLOCKED,
    FAILED,
    PENDING,
    RETIRED,
    RUNNING,
    Validation,
    WorkUnit,
    run_stage,
)
from sat.project import EVIDENCE_DIR, Project
from sat.report.export import REPORTS_DIR, export_evidence
from sat.report.facts import (
    CHAINS_MD,
    FINDINGS_MD,
    META_GROUPS,
    THIRD_PARTY_MD,
    Facts,
    chains_markdown,
    findings_markdown,
    group_candidates,
    grouping_version,
    report_chains,
    stored_groups,
    summary_facts,
    third_party_markdown,
    vuln_facts,
    vuln_report_name,
)
from sat.report.group import (
    KIND_GROUP,
    build_group_prompt,
    singletons,
    validate_groups,
)
from sat.report.prompt import KIND_SUMMARY, KIND_VULN, build_report_prompt, prompt_version
from sat.report.validate import validate_report
from sat.review.chunker import SourceCache
from sat.review.run import (
    BUDGET_KEY,
    _decision,
    _preflight_request,
    add_usage,
    failed_call,
    over_budget,
    preflight,
    save_rejected,
    stage_worker,
    start_run,
)
from sat.userreq.requests import OPTION_EXEMPT, OPTION_PROCEED, OPTION_RETRY, OPTION_STOP

STAGE = "S4"
SUMMARY_MD = "summary.md"
META_STATE = "report_state"
META_HANDLED = "report_failed_handled"
FAILED_KEY = "report-failed:"
ACTIVE = (PENDING, RUNNING, BLOCKED, FAILED)
MAX_PASSES = 8
# 체인을 묶고, 취약점 보고서를 쓰고, 그것을 가리키는 종합 보고서를 마지막에 쓴다.
ROUND_GROUP = 0
ROUND_VULN = 1
ROUND_SUMMARY = 2
ROUNDS = {KIND_GROUP: ROUND_GROUP, KIND_VULN: ROUND_VULN, KIND_SUMMARY: ROUND_SUMMARY}
GROUP_FILE = "(체인 묶기)"


class Worker(Protocol):
    def call(self, prompt: str, schema: dict, *, web_search: str, cwd): ...


@dataclass
class ReportSummary:
    status: str = "완료"
    message: str = ""
    planned: int = 0
    completed: int = 0
    failed_attempts: int = 0
    given_up: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    stage: str = "S4"


def report_schema() -> dict:
    return worker_schema("worker_report_output")


def group_schema() -> dict:
    return worker_schema("worker_group_output")


def _facts(project: Project, payload: dict, today: str | None = None) -> Facts:
    today = payload["date"] if today is None else today
    if payload["kind"] == KIND_SUMMARY:
        return summary_facts(project, today)
    chain = project.store.get_chain(payload["chain_id"])
    return vuln_facts(project, chain, today)


def _version(project: Project, payload: dict) -> str:
    """자료의 판본. 작성일은 넣지 않아, 날이 바뀌어도 같은 자료면 같은 값이다."""
    return _facts(project, payload, today="").version()


def _held(project: Project) -> list[WorkUnit]:
    pending = project.requests.pending_keys()
    return [wu for wu in project.queue.list(STAGE, RETIRED) if f"{FAILED_KEY}{wu.id}" in pending]


def plan_grouping(project: Project) -> list[str] | None:
    """RPT-11: 같은 취약점을 다루는 체인을 묶는 작업을 계획한다.

    묶을 것이 없거나 지금의 대상으로 이미 묶었으면 None을 돌려준다. 묶는 작업이 남아 있으면
    새로 만든 작업 단위의 ID를 돌려주며(없으면 빈 목록), 그동안은 보고서를 계획하지 않는다.
    """
    store = project.store
    queue = project.queue
    candidates = group_candidates(project)
    if stored_groups(project, candidates) is not None:
        return None
    version = grouping_version(candidates)
    if not project.config.report.group_chains or len(candidates) < 2:
        store.set_meta(META_GROUPS, {"version": version, "groups": singletons(candidates)})
        return None
    units = [wu for wu in queue.list(STAGE) if wu.payload["kind"] == KIND_GROUP]
    for wu in units:
        if wu.payload["version"] != version and wu.state in (PENDING, FAILED):
            queue.retire(wu.id, "묶을 체인이 바뀌어 다시 계획함")
    if any(wu.payload["version"] == version and wu.state in ACTIVE for wu in units):
        return []
    payload = {
        "kind": KIND_GROUP,
        "chain_id": None,
        "file": GROUP_FILE,
        "version": version,
        "date": store.now()[:10],
        "chain_ids": [chain.id for chain in candidates],
    }
    return _plan(project, [payload])


def plan_reports(project: Project) -> list[str]:
    """종합 보고서 하나와 체인별 취약점 보고서를 계획한다 (RPT-01, RPT-02, WRK-02).

    자료가 바뀌지 않은 보고서는 다시 계획하지 않는다. 체인을 묶는 작업이 남아 있으면 그것만
    계획하고, 보고서는 묶은 뒤에 계획한다.
    """
    store = project.store
    queue = project.queue
    grouping = plan_grouping(project)
    if grouping is not None:
        return grouping
    today = store.now()[:10]
    wanted = [{"kind": KIND_SUMMARY, "chain_id": None, "file": SUMMARY_MD}]
    wanted += [
        {"kind": KIND_VULN, "chain_id": chain.id, "file": vuln_report_name(chain.id)}
        for chain in report_chains(project)
    ]
    handled = set(store.get_meta(META_HANDLED, []))
    held = {wu.id for wu in _held(project)}
    existing = [wu for wu in queue.list(STAGE) if wu.payload["kind"] != KIND_GROUP]
    payloads = []
    for target in wanted:
        version = _version(project, target)
        same = [wu for wu in existing if wu.payload["file"] == target["file"]]
        current = [
            wu
            for wu in same
            if wu.payload["version"] == version
            and (wu.state != RETIRED or wu.id in handled or wu.id in held)
        ]
        if current:
            continue
        for wu in same:
            if wu.state in (PENDING, FAILED):
                queue.retire(wu.id, "자료가 바뀌어 다시 계획함")
        payloads.append({**target, "version": version, "date": today})

    # 더는 대상이 아닌 체인의 취약점 보고서는 지운다.
    folder = project.directory / EVIDENCE_DIR / REPORTS_DIR
    keep = {target["file"] for target in wanted}
    keep |= {FINDINGS_MD, THIRD_PARTY_MD, CHAINS_MD}
    if folder.is_dir():
        for path in sorted(folder.glob("*.md")):
            if path.name not in keep:
                path.unlink()
    return _plan(project, payloads)


def _plan(project: Project, payloads: list[dict]) -> list[str]:
    if not payloads:
        return []
    last = project.store.scalar("SELECT COUNT(*) FROM work_units WHERE stage = ?", [STAGE])
    units = [
        WorkUnit(
            id=f"{STAGE}-{last + n:06d}",
            stage=STAGE,
            kind=payload["kind"],
            payload=payload,
            round=ROUNDS[payload["kind"]],
        )
        for n, payload in enumerate(payloads, start=1)
    ]
    project.queue.plan(units)
    return [wu.id for wu in units]


def _footer(project: Project, wu: WorkUnit, run_id: str) -> str:
    return (
        "\n\n---\n\n"
        f"이 보고서의 본문은 LLM 워커가 썼고, 오케스트레이터가 수치, ID, 인용을 상태 저장소 및 "
        f"원문과 대조했다. 작성일 {wu.payload['date']}, 실행 {run_id}, 작업 {wu.id}.\n"
    )


def _process(
    project: Project, worker: Worker, run_id: str, should_stop: Callable[[], bool], round: int
):
    store = project.store
    evidence = project.directory / EVIDENCE_DIR
    source = SourceCache(evidence)
    schema = report_schema()
    facts_of: dict[str, Facts] = {}
    checks: dict[str, object] = {}
    sent: dict[str, str] = {}  # 막힌 호출의 기록에 남길, 보낸 프롬프트

    def grouped_chains(wu: WorkUnit) -> list:
        chains = [store.get_chain(chain_id) for chain_id in wu.payload["chain_ids"]]
        return [chain for chain in chains if chain is not None]

    def prepare(wu: WorkUnit) -> str:
        if wu.payload["kind"] == KIND_GROUP:
            return build_group_prompt(project, grouped_chains(wu), feedback=wu.last_error)
        facts = facts_of[wu.id] = _facts(project, wu.payload)
        return build_report_prompt(wu.payload["kind"], facts, feedback=wu.last_error)

    def call(wu: WorkUnit, prompt: str):
        sent[wu.id] = prompt
        # WRK-06: 증적 묶음을 읽기 전용으로 열고, 웹 검색은 끈다.
        wanted = group_schema() if wu.payload["kind"] == KIND_GROUP else schema
        return worker.call(prompt, wanted, web_search=WEB_SEARCH_OFF, cwd=evidence)

    def validate(wu: WorkUnit, result) -> Validation:
        add_usage(project, result)
        prompt = sent.pop(wu.id, None)
        if not result.ok:
            return failed_call(result, project, wu, prompt)
        if wu.payload["kind"] == KIND_GROUP:
            check = validate_groups(grouped_chains(wu), result.output)
        else:
            check = validate_report(
                project, wu.payload["kind"], facts_of[wu.id], result.output, source
            )
        checks[wu.id] = check
        if not check.ok:
            store.log_event("report_rejected", {"work_unit": wu.id, "error": check.error})
            save_rejected(project, wu, result.output, check.error)
        return Validation(check.ok, check.error)

    def apply(wu: WorkUnit, result) -> None:
        check = checks.pop(wu.id)
        if wu.payload["kind"] == KIND_GROUP:
            store.set_meta(
                META_GROUPS,
                {
                    "version": wu.payload["version"],
                    "groups": check.groups,
                    "reasons": check.reasons,
                    "work_unit": wu.id,
                    "session_id": result.session_id,
                },
            )
            merged = [ids for ids in check.groups if len(ids) > 1]
            store.log_event(
                "chains_grouped",
                {"work_unit": wu.id, "chains": len(wu.payload["chain_ids"]), "merged": merged},
            )
            return
        path = evidence / REPORTS_DIR / wu.payload["file"]
        path.parent.mkdir(parents=True, exist_ok=True)
        text = check.output.markdown.strip() + _footer(project, wu, run_id)
        path.write_text(text, encoding="utf-8")
        state = store.get_meta(META_STATE, {"files": {}})
        state["files"][wu.payload["file"]] = {
            "work_unit": wu.id,
            "version": wu.payload["version"],
            "chain_id": wu.payload["chain_id"],
            "session_id": result.session_id,
            "written_at": store.now(),
        }
        store.set_meta(META_STATE, state)

    return run_stage(
        project.queue,
        STAGE,
        worker=call,
        validate=validate,
        apply=apply,
        concurrency=project.config.worker.concurrency,
        should_stop=lambda: should_stop() or over_budget(project),
        round=round,
        prepare=prepare,
    )


def _handle_failures(project: Project, summary: ReportSummary) -> None:
    queue = project.queue
    for wu in queue.list(STAGE, FAILED):
        if wu.payload["kind"] == KIND_GROUP:
            # 묶기는 보고서의 수를 줄이는 일일 뿐이다. 실패하면 묶지 않고 체인마다 쓴다.
            queue.retire(wu.id, f"체인 묶기에 반복해서 실패함. 마지막 사유: {wu.last_error}")
            chains = [project.store.get_chain(chain_id) for chain_id in wu.payload["chain_ids"]]
            chains = [chain for chain in chains if chain is not None]
            with project.store.transaction():
                project.store.set_meta(
                    META_GROUPS, {"version": wu.payload["version"], "groups": singletons(chains)}
                )
                project.store.log_event(
                    "chain_grouping_skipped", {"work_unit": wu.id, "error": wu.last_error}
                )
            continue
        queue.retire(wu.id, f"대조에 반복해서 불합격함. 마지막 사유: {wu.last_error}")
        project.requests.create(
            type=RequestType.DECISION,
            reason=(
                f"보고서 `{wu.payload['file']}`이 {queue.attempts_for(STAGE)}회 대조에 불합격했다. "
                "대조를 통과하지 못한 보고서는 증적 묶음에 넣지 않는다."
            ),
            todo=(
                f"다시 쓰게 하려면 `{OPTION_RETRY}`를, 이 보고서 없이 끝내려면 "
                f"`{OPTION_EXEMPT}`를 고르고 다시 실행한다."
            ),
            options=[OPTION_RETRY, OPTION_EXEMPT],
            error_text=wu.last_error,
            dedupe_key=f"{FAILED_KEY}{wu.id}",
        )
        summary.given_up.append(wu.id)


def _restore_failed(project: Project) -> None:
    """실패한 보고서에 대한 사용자의 응답을 반영한다."""
    store = project.store
    handled = set(store.get_meta(META_HANDLED, []))
    for wu in project.queue.list(STAGE, RETIRED):
        if wu.id in handled:
            continue
        answer = _decision(project, f"{FAILED_KEY}{wu.id}")
        if answer is None:
            continue
        if answer == OPTION_RETRY:
            _plan(project, [wu.payload])
        handled.add(wu.id)  # 면제한 것은 그 판본의 보고서를 다시 계획하지 않는다.
    store.set_meta(META_HANDLED, sorted(handled))


def write_lists(project: Project) -> None:
    """상태 저장소에서 기계적으로 만드는 전체 목록."""
    folder = project.directory / EVIDENCE_DIR / REPORTS_DIR
    folder.mkdir(parents=True, exist_ok=True)
    (folder / FINDINGS_MD).write_text(findings_markdown(project), encoding="utf-8")
    (folder / THIRD_PARTY_MD).write_text(third_party_markdown(project), encoding="utf-8")
    (folder / CHAINS_MD).write_text(chains_markdown(project), encoding="utf-8")


def run_report(
    project: Project,
    worker: Worker,
    *,
    codex_cli_version: str | None = None,
    codex_config: str | None = None,
    should_stop: Callable[[], bool] = lambda: False,
) -> ReportSummary:
    """보고서 작성 단계를 실행한다. 멈춘 곳에서 다시 부르면 이어서 진행한다 (OPS-01)."""
    store = project.store
    summary = ReportSummary()
    snapshot = stages.read_snapshot(store)
    summary.stage = snapshot.stage
    if snapshot.stage is stages.Stage.DONE:
        summary.status = "해당 없음"
        summary.message = "보고서 작성까지 끝난 프로젝트이다"
        return summary
    if snapshot.stage is not stages.Stage.S4:
        gate = stages.current_gate(snapshot)
        summary.status = "시작할 수 없음"
        summary.message = "앞 단계가 끝나지 않았다: " + "; ".join(gate.reasons)
        return summary

    project.queue.recover()  # OPS-09
    worker = stage_worker(worker, STAGE)
    run_id = start_run(project, codex_cli_version, codex_config, prompt_version(), STAGE)
    error = preflight(project, worker)
    if error is not None:
        _preflight_request(project, error)
        summary.status = "도구 문제"
        summary.message = error
        return summary

    # 워커가 레코드를 열어 볼 수 있게 먼저 내보낸다 (EVD-09).
    export_evidence(project)
    write_lists(project)
    _restore_failed(project)

    for _ in range(MAX_PASSES):
        # 체인을 묶는 작업이 끝나야 보고서를 계획할 수 있으므로, 돌 때마다 계획을 다시 본다.
        summary.planned += len(plan_reports(project))
        rounds = project.queue.pending_rounds(STAGE)
        if not rounds or should_stop() or over_budget(project):
            break
        for number in rounds:
            stats = _process(project, worker, run_id, should_stop, number)
            summary.completed += stats.completed
            summary.failed_attempts += stats.failed_attempts
            if should_stop() or over_budget(project):
                break
        _handle_failures(project, summary)

    # 체인을 묶은 결과가 목록에 반영되게 다시 쓴다.
    write_lists(project)
    waiting = [wu for state in ACTIVE for wu in project.queue.list(STAGE, state)]
    if over_budget(project) and waiting:
        project.requests.create(
            type=RequestType.DECISION,
            reason=(
                "누적 토큰 사용량이 설정한 한도(limits.token_budget)에 도달해 "
                "보고서 작성을 멈추었다."
            ),
            todo=f"한도를 올린 뒤 `{OPTION_PROCEED}`을 고르고 다시 실행한다.",
            options=[OPTION_PROCEED, OPTION_STOP],
            dedupe_key=BUDGET_KEY,
        )
        summary.status = "한도 도달"
    elif waiting:
        summary.status = "일시 정지"
    elif _held(project):
        summary.status = "사용자 확인 대기"
        summary.message = "대조에 불합격한 보고서에 대한 응답을 기다리고 있다"
    else:
        # 보고서까지 담아 묶음을 다시 내보낸다 (EVD-01).
        export_evidence(project)
        with store.transaction():
            store.set_meta(stages.META_REPORTS_DONE, True)
            store.log_event("reports_finished", {"run_id": run_id})
    folder = project.directory / EVIDENCE_DIR / REPORTS_DIR
    summary.files = sorted(p.name for p in folder.glob("*.md")) if folder.is_dir() else []
    summary.stage = stages.try_advance(store)
    return summary
