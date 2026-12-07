"""레코드 정의와 JSON 스키마 내보내기 (EVD-09)."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel

from sat.models.records import (
    Assessment,
    Binary,
    Chain,
    Component,
    EntryCandidate,
    EscalationRecord,
    Evaluation,
    Finding,
    Location,
    ReviewRecord,
    ReviewUnit,
    Run,
    UserRequest,
)
from sat.models.worker_io import (
    CrossCheckOutput,
    EscalateOutput,
    GroupOutput,
    PolicyOutput,
    ReportOutput,
    ReviewOutput,
    TriageOutput,
)

# 파일 이름 → 모델. 증적 묶음과 워커의 출력 스키마 지정에 함께 쓴다.
SCHEMAS: dict[str, type[BaseModel]] = {
    "finding": Finding,
    "chain": Chain,
    "assessment": Assessment,
    "escalation_record": EscalationRecord,
    "location": Location,
    "review_unit": ReviewUnit,
    "review_record": ReviewRecord,
    "user_request": UserRequest,
    "run": Run,
    "evaluation": Evaluation,
    "binary": Binary,
    "entry_candidate": EntryCandidate,
    "component": Component,
    "worker_review_output": ReviewOutput,
    "worker_crosscheck_output": CrossCheckOutput,
    "worker_escalate_output": EscalateOutput,
    "worker_report_output": ReportOutput,
    "worker_group_output": GroupOutput,
    "worker_triage_output": TriageOutput,
    "worker_policy_output": PolicyOutput,
}


WORKER_PREFIX = "worker_"


def strict_schema(schema: dict) -> dict:
    """출력 스키마를 LLM 쪽의 엄격한 형식에 맞춘다.

    엄격한 형식은 객체마다 모든 속성을 `required`에 적고 그 밖의 속성을 막으라고 요구한다.
    그렇지 않으면 요청이 거절되는 일이 있다. 선택 항목은 빼는 대신 `null`을 적게 된다.
    """

    def fix(node):
        if isinstance(node, list):
            return [fix(item) for item in node]
        if not isinstance(node, dict):
            return node
        fixed = {key: fix(value) for key, value in node.items() if key != "default"}
        if isinstance(fixed.get("properties"), dict):
            fixed["required"] = list(fixed["properties"])
            fixed["additionalProperties"] = False
        return fixed

    return fix(schema)


def worker_schema(name: str) -> dict:
    """워커 호출에 주는 출력 스키마 (WRK-07)."""
    return strict_schema(SCHEMAS[name].model_json_schema())


def schema_text(model: type[BaseModel], *, strict: bool = False) -> str:
    schema = model.model_json_schema()
    if strict:
        schema = strict_schema(schema)
    return json.dumps(schema, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def export_schemas(out_dir: Path) -> list[Path]:
    """모든 레코드의 JSON 스키마 파일을 쓴다. 같은 정의에서는 항상 같은 파일이 나온다."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for name, model in SCHEMAS.items():
        path = out_dir / f"{name}.schema.json"
        # 워커의 출력 스키마는 워커에 실제로 주는 꼴 그대로 내보낸다.
        text = schema_text(model, strict=name.startswith(WORKER_PREFIX))
        path.write_text(text, encoding="utf-8")
        written.append(path)
    return written
