"""재개 요약 (OPS-10, DSH-10).

프로젝트를 다시 열었을 때 어디까지 했고 다음에 무엇을 할지 보여 준다. 상태 저장소만 읽는다.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from sat.models.records import UserRequest
from sat.orchestrator import stages
from sat.orchestrator.stages import STAGE_NAMES, Coverage, GateResult, Stage
from sat.project import META_TARGETS, Project

# 이력의 종류 → 사람이 읽을 말.
EVENT_NAMES = {
    "project_created": "프로젝트를 만듦",
    "target_added": "대상 파일을 등록함",
    "inventory": "대상의 파일 목록을 만듦",
    "extractor_started": "추출기를 시작함",
    "extractor_finished": "추출기가 끝남",
    "units_classified": "검토 단위를 분류함",
    "call_graph_built": "호출 그래프를 만듦",
    "boundary_selected": "경계 코드를 고름",
    "stage_changed": "단계가 바뀜",
    "request_created": "사용자 요청이 생김",
    "request_responded": "사용자가 요청에 응답함",
    "request_defaulted": "응답이 없어 요청을 기본값으로 닫음",
    "request_withdrawn": "요청을 거둠",
    "recovered": "중단된 작업 단위를 되돌림",
    "denominator_grew": "검토할 단위가 늘어 앞 단계로 되돌아감",
    "recheck_finished": "표본 재검토가 끝남",
    "recheck_skipped": "표본 재검토를 건너뜀",
    "worker_call_failed": "워커 호출이 실패함",
    "escalate_finished": "취약점 키우기의 탐색이 끝남",
    "escalate_lost_found": "결과가 버려진 영향 확대를 다시 계획함",
    "triage_finished": "부실 코드의 선별 평가가 끝남",
    "escalate_rejected": "취약점 키우기의 응답이 검증에 불합격함",
    "escalate_skipped": "탐색 작업을 건너뜀",
    "finding_rejected": "발견을 오탐으로 표시함",
    "finding_restored": "오탐 표시를 되돌림",
    "report_rejected": "보고서가 대조에 불합격함",
    "chains_grouped": "같은 취약점을 다루는 체인을 묶음",
    "chain_grouping_skipped": "체인 묶기에 실패해 묶지 않고 진행함",
    "reports_finished": "보고서 작성이 끝남",
    "evidence_exported": "증적 묶음을 내보냄",
    "evidence_checked": "새 세션 질의 점검을 함",
    "exemption_withdrawn": "면제를 거둠",
    "review_rejected": "코드 검토의 응답이 검증에 불합격함",
    "review_restarted": "코드 검토를 처음부터 다시 하게 되돌림",
    "review_retry_failed": "실패한 시험 실행 청크를 다시 시도하게 돌림",
    "run_started": "실행을 시작함",
    "run_stopped": "실행이 멈춤",
    "pause_requested": "일시 정지를 요청함",
    "network_checked": "통신 점검을 함",
    "evaluated": "정답과 대조해 평가함",
}
# 단계 → 그 단계를 진행하는 명령.
STAGE_COMMANDS = {
    Stage.S1: "extract",
    Stage.S2: "review",
    Stage.S3: "escalate",
    Stage.S4: "report",
}


@dataclass
class ResumeSummary:
    name: str
    stage: Stage
    stage_name: str
    coverage: Coverage
    gate: GateResult | None
    last_event_at: str | None
    last_event: str | None
    # OPS-10: 마지막으로 실행이 멈춘 시각과 사유.
    last_stop_at: str | None = None
    last_stop_reason: str | None = None
    work_units: dict[str, int] = field(default_factory=dict)
    pending_requests: list[UserRequest] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)


def _last_event(project: Project) -> tuple[str | None, str | None]:
    row = project.store.conn.execute(
        "SELECT at, kind, data FROM events ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if row is None:
        return None, None
    text = EVENT_NAMES.get(row["kind"], row["kind"])
    data = json.loads(row["data"] or "{}")
    if row["kind"] == "run_stopped" and data.get("reason"):
        text += f" ({data['reason']})"
    if row["kind"] in ("extractor_started", "extractor_finished") and data.get("extractor"):
        # 추출기는 여럿이 차례로 돈다. 어느 것인지 밝히지 않으면 추출이 다 끝난 것으로 읽힌다.
        text += f" ({data['extractor']})"
    return row["at"], text


def next_steps(project: Project, snapshot, gate: GateResult | None) -> list[str]:
    """다음에 할 일. 단계와 게이트의 상태에서 기계적으로 정한다."""
    name = project.name
    steps = []
    pending = project.requests.pending()
    blocking = [r for r in pending if r.blocking]
    if blocking:
        steps.append(
            f"차단 요청 {len(blocking)}건에 응답한다: `sat requests {name}`, "
            f"`sat respond {name} <요청 ID> --choice <선택지>`"
        )
    stage = snapshot.stage
    if stage is Stage.DONE:
        steps.append("끝났다. 보고서는 프로젝트의 `evidence/reports/`에 있다.")
        return steps
    if stage is Stage.S1:
        if not project.store.get_meta(META_TARGETS, []):
            steps.append(f"대상 파일을 등록한다: `sat add {name} <파일>`")
        elif snapshot.total_units == 0:
            steps.append(f"코드를 추출한다: `sat extract {name}`")
        elif snapshot.unclassified_files and not blocking:
            steps.append(
                f"요청에 대한 응답을 반영하고 남은 추출을 한다: `sat extract {name}` "
                f"(분류되지 않은 파일 {snapshot.unclassified_files}개)"
            )
        elif not snapshot.review_start_confirmed and not blocking:
            steps.append(f"추출 결과를 확인하고 검토 시작을 승인한다: `sat confirm {name}`")
        elif gate is not None and gate.open:
            steps.append(f"코드 검토를 시작한다: `sat review {name}`")
        return steps
    if not blocking:
        command = f"sat {STAGE_COMMANDS[stage]} {name}"
        steps.append(f"{STAGE_NAMES[stage]} 단계를 이어서 실행한다: `{command}`")
    return steps


def resume_summary(project: Project) -> ResumeSummary:
    store = project.store
    snapshot = stages.read_snapshot(store)
    gate = stages.current_gate(snapshot)
    at, text = _last_event(project)
    stop = store.conn.execute(
        "SELECT at, data FROM events WHERE kind = 'run_stopped' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    # 현재 단계의 작업 단위. 코드 검토는 시험 실행과 재검토의 것도 함께 센다.
    rows = store.query(
        "SELECT state, COUNT(*) AS n FROM work_units WHERE stage LIKE ? GROUP BY state",
        [f"{snapshot.stage}%"],
    )
    return ResumeSummary(
        name=project.name,
        stage=snapshot.stage,
        stage_name=STAGE_NAMES[snapshot.stage],
        coverage=stages.coverage(snapshot),
        gate=gate,
        last_event_at=at,
        last_event=text,
        last_stop_at=stop["at"] if stop else None,
        last_stop_reason=json.loads(stop["data"]).get("reason") if stop else None,
        work_units={row["state"]: row["n"] for row in rows},
        pending_requests=project.requests.pending(),
        next_steps=next_steps(project, snapshot, gate),
    )
