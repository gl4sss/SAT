"""평가 (EVL-01 ~ EVL-04, AC-18).

사용자가 공급한 정답 파일의 항목마다, 이 프로젝트의 실행 결과가 그것을 체인으로 성립시켰는지,
부실 코드로만 기록했는지, 놓쳤는지를 기계적으로 가른다. LLM을 쓰지 않으며, 정답이나 대상을
내려받지 않는다 (EVL-02).

정답 파일은 JSON이다.

    {
      "app": "앱 이름",
      "source": "정답의 출처 (선택)",
      "answers": [
        {
          "id": "A1",
          "title": "WebView가 임의의 URL을 연다",
          "locations": [
            {"path": "a/WebHost.java", "symbol": "WebHost.open", "line_start": 10, "line_end": 15}
          ]
        }
      ]
    }

위치의 `path`와 `symbol`은 발견의 경로와 식별자에 들어 있는지를 보고(부분 일치), 줄 범위를
적으면 겹치는지도 본다. `path`와 `symbol` 가운데 하나는 있어야 한다.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from pydantic import Field, ValidationError, model_validator

from sat.escalate.prompt import prompt_version as escalate_version
from sat.models.records import (
    ChainStatus,
    EvalItem,
    EvalOutcome,
    Evaluation,
    Finding,
    FindingKind,
    FindingStatus,
    Record,
)
from sat.project import Project
from sat.report.prompt import prompt_version as report_version
from sat.review.prompt import prompt_version as review_version

META_EVALUATIONS = "evaluations"


class EvaluationError(ValueError):
    """정답 파일을 읽을 수 없거나 형식이 잘못되었다."""


class AnswerLocation(Record):
    path: str | None = None
    symbol: str | None = None
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def _usable(self) -> AnswerLocation:
        if not self.path and not self.symbol:
            raise ValueError("위치에는 path나 symbol 가운데 하나가 있어야 한다")
        if (self.line_start is None) != (self.line_end is None):
            raise ValueError("line_start와 line_end는 함께 적는다")
        if self.line_start is not None and self.line_end < self.line_start:
            raise ValueError("line_end는 line_start보다 작을 수 없다")
        return self


class Answer(Record):
    id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    locations: list[AnswerLocation] = Field(min_length=1)


class AnswerFile(Record):
    app: str = Field(min_length=1)
    # 정답의 출처. 대조에는 쓰지 않는다.
    source: str | None = None
    answers: list[Answer] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique(self) -> AnswerFile:
        ids = [answer.id for answer in self.answers]
        if len(ids) != len(set(ids)):
            raise ValueError("정답 항목의 id가 겹친다")
        return self


def load_answers(path: Path) -> tuple[AnswerFile, str]:
    """정답 파일과 그 해시."""
    try:
        data = Path(path).read_bytes()
        answers = AnswerFile.model_validate(json.loads(data))
    except OSError as exc:
        raise EvaluationError(f"정답 파일을 읽을 수 없다: {exc}") from exc
    except (ValueError, ValidationError) as exc:
        raise EvaluationError(f"정답 파일의 형식이 잘못되었다: {exc}") from exc
    return answers, hashlib.sha256(data).hexdigest()


def location_matches(finding: Finding, wanted: AnswerLocation) -> bool:
    for location in finding.location:
        if wanted.path and wanted.path not in location.bundle_path:
            continue
        if wanted.symbol and wanted.symbol not in location.symbol:
            continue
        if wanted.line_start is not None and not (
            location.line_start <= wanted.line_end and wanted.line_start <= location.line_end
        ):
            continue
        return True
    return False


def evaluate(project: Project, answers_path: Path, *, label: str | None = None) -> Evaluation:
    """실행 결과를 정답과 대조하고, 결과를 프로젝트에 기록한다."""
    store = project.store
    answers, digest = load_answers(answers_path)
    findings = [
        f
        for f in store.list_findings()
        if f.status is FindingStatus.REGISTERED and f.kind is not FindingKind.KNOWN_VULN
    ]
    chained = {
        link.finding_id
        for chain in store.list_chains(ChainStatus.ESTABLISHED)
        for link in chain.links
    }
    matched_any: set[str] = set()
    results = []
    for answer in answers.answers:
        matched = sorted(
            f.id for f in findings if any(location_matches(f, loc) for loc in answer.locations)
        )
        matched_any |= set(matched)
        if any(finding_id in chained for finding_id in matched):
            outcome = EvalOutcome.CHAINED
        elif matched:
            outcome = EvalOutcome.RECORDED_ONLY
        else:
            outcome = EvalOutcome.MISSED
        results.append(
            EvalItem(answer_id=answer.id, title=answer.title, outcome=outcome, matched_ids=matched)
        )
    sloppy = [f for f in findings if f.kind is FindingKind.SLOPPY]
    run = store.scalar("SELECT data FROM runs ORDER BY run_id DESC LIMIT 1")
    run = json.loads(run) if run else {}
    worker = project.config.worker
    evaluation = Evaluation(
        run_id=run.get("run_id", "(실행 기록 없음)"),
        results=results,
        # EVL-03: 정답 어느 항목에도 맞지 않는 부실 코드.
        extra_findings=sum(1 for f in sloppy if f.id not in matched_any),
        label=label or f"{project.name} {store.now()}",
        project=project.name,
        app=answers.app,
        answers_sha256=digest,
        model=worker.model,
        # 단계마다 다를 수 있어 모두 적는다.
        reasoning_effort=", ".join(
            f"{stage} {effort}" for stage, effort in project.config.reasoning_efforts().items()
        ),
        prompt_versions={
            "S2": review_version(),
            "S3": escalate_version(),
            "S4": report_version(),
        },
        config=json.loads(json.dumps(project.config.model_dump())),
        created_at=store.now(),
    )
    history = store.get_meta(META_EVALUATIONS, [])
    history.append(json.loads(evaluation.model_dump_json()))
    with store.transaction():
        store.set_meta(META_EVALUATIONS, history)
        store.log_event("evaluated", {"label": evaluation.label, "answers": len(results)})
    return evaluation


def list_evaluations(project: Project) -> list[Evaluation]:
    return [Evaluation.model_validate(e) for e in project.store.get_meta(META_EVALUATIONS, [])]


def counts(evaluation: Evaluation) -> dict[str, int]:
    result = {outcome.value: 0 for outcome in EvalOutcome}
    for item in evaluation.results:
        result[item.outcome.value] += 1
    return result


def compare(evaluations: list[Evaluation]) -> dict:
    """EVL-04: 여러 평가를 정답 항목별로 나란히 놓는다."""
    order: list[str] = []
    titles: dict[str, str] = {}
    for evaluation in evaluations:
        for item in evaluation.results:
            if item.answer_id not in titles:
                order.append(item.answer_id)
                titles[item.answer_id] = item.title or ""
    rows = []
    for answer_id in order:
        cells = []
        for evaluation in evaluations:
            found = next((i for i in evaluation.results if i.answer_id == answer_id), None)
            cells.append(found.outcome.value if found else "-")
        rows.append({"answer_id": answer_id, "title": titles[answer_id], "outcomes": cells})
    return {
        "labels": [e.label for e in evaluations],
        "rows": rows,
        "counts": [counts(e) for e in evaluations],
        "extra": [e.extra_findings for e in evaluations],
    }
