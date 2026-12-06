"""재개 (OPS-07, AC-14).

프로젝트의 현재 단계부터, 사용자의 응답이 필요해지거나 끝날 때까지 단계를 차례로 실행한다.
LLM은 주입받은 워커로만 부른다.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from sat.escalate.prompt import prompt_version as escalate_version
from sat.escalate.run import run_escalate
from sat.extract.pipeline import run_extraction
from sat.ops.checks import ResumeCheck, pre_resume_check
from sat.orchestrator import stages
from sat.orchestrator.stages import Stage
from sat.project import META_TARGETS, Project
from sat.report.prompt import prompt_version as report_version
from sat.report.run import run_report
from sat.review.prompt import prompt_version as review_version
from sat.review.run import run_review

RUNNERS = {Stage.S2: run_review, Stage.S3: run_escalate, Stage.S4: run_report}
PROMPT_VERSIONS = {Stage.S2: review_version, Stage.S3: escalate_version, Stage.S4: report_version}


@dataclass
class ResumeOutcome:
    check: ResumeCheck | None = None
    steps: list[tuple[str, str, str]] = field(default_factory=list)  # (단계, 결과, 설명)
    stage: Stage = Stage.S1


def resume(
    project: Project,
    worker,
    *,
    should_stop: Callable[[], bool] = lambda: False,
    codex_cli_version: str | None = None,
    codex_config: str | None = None,
    single_stage: bool = False,
) -> ResumeOutcome:
    store = project.store
    outcome = ResumeOutcome(stage=stages.read_snapshot(store).stage)
    for _ in range(len(RUNNERS) + 2):
        snapshot = stages.read_snapshot(store)
        stage = outcome.stage = snapshot.stage
        if stage is Stage.DONE or should_stop():
            break
        version = PROMPT_VERSIONS[stage]() if stage in PROMPT_VERSIONS else None
        outcome.check = pre_resume_check(
            project,
            stage,
            prompt_version=version,
            codex_cli_version=codex_cli_version,
            codex_config=codex_config,
        )
        if not outcome.check.ok:
            outcome.steps.append((stage, "점검에서 멈춤", "재개 전의 점검을 통과하지 못했다"))
            break
        if stage is Stage.S1:
            # 처음이거나, 요청에 모두 응답했는데 아직 반영되지 않은 파일이 남았으면 추출한다.
            answered = snapshot.unclassified_files and not snapshot.blocking_requests
            if store.get_meta(META_TARGETS, []) and (snapshot.total_units == 0 or answered):
                summary = run_extraction(project)
                added = sum(summary.units_added.values())
                outcome.steps.append((stage, "추출함", f"새 검토 단위 {added}개"))
            after = stages.try_advance(store)
            if after is Stage.S1:
                gate = stages.gate_g1(stages.read_snapshot(store))
                outcome.steps.append((stage, "대기", "; ".join(gate.reasons)))
                break
        else:
            summary = RUNNERS[stage](
                project,
                worker,
                codex_cli_version=codex_cli_version,
                codex_config=codex_config,
                should_stop=should_stop,
            )
            outcome.steps.append((stage, summary.status, summary.message))
            after = Stage(summary.stage)
        outcome.stage = after
        if after is stage or single_stage:
            break
    return outcome
