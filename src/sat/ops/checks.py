"""재개 전의 점검 (OPS-08).

대상 파일과 추출 산출물이 그대로인지, 설정·모델·프롬프트 판본이 바뀌었는지 본다. 대상이나
산출물이 달라졌으면 진행을 막고, 그 밖의 변경은 내용을 보여 준 뒤 사용자의 판단을 받는다.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

from sat.models.records import RequestType, UserRequest
from sat.orchestrator.stages import Stage
from sat.project import EVIDENCE_DIR, INPUT_DIR, META_TARGETS, Project
from sat.userreq.requests import OPTION_PROCEED, OPTION_STOP

CHANGE_KEY = "resume-change:"
LIST_LIMIT = 10
# 단계 → 그 단계의 실행 기록에 남는 프롬프트 판본의 머리말.
PROMPT_PREFIXES = {Stage.S2: "review-", Stage.S3: "escalate-", Stage.S4: "report-"}


@dataclass
class ResumeCheck:
    blockers: list[str] = field(default_factory=list)
    changes: list[str] = field(default_factory=list)
    request: UserRequest | None = None
    stopped_by_user: bool = False

    @property
    def ok(self) -> bool:
        """이어서 진행해도 되는지."""
        return not self.blockers and self.request is None and not self.stopped_by_user


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def check_targets(project: Project) -> list[str]:
    """등록한 대상 파일이 그대로인지 본다."""
    problems = []
    for target in project.store.get_meta(META_TARGETS, []):
        path = project.directory / INPUT_DIR / target["name"]
        if not path.is_file():
            problems.append(f"대상 파일이 없다: {target['name']}")
        elif _sha256(path) != target["sha256"]:
            problems.append(f"대상 파일이 등록할 때와 다르다: {target['name']}")
    return problems


def check_artifacts(project: Project) -> list[str]:
    """추출 산출물이 기록한 해시와 같은지 본다."""
    evidence = project.directory / EVIDENCE_DIR
    missing: list[str] = []
    changed: list[str] = []
    for row in project.store.list_artifacts():
        path = evidence / row["bundle_path"]
        if not path.is_file():
            missing.append(row["bundle_path"])
        elif _sha256(path) != row["sha256"]:
            changed.append(row["bundle_path"])
    problems = []
    for label, paths in (("없어진", missing), ("내용이 바뀐", changed)):
        if paths:
            shown = ", ".join(paths[:LIST_LIMIT])
            more = f" 외 {len(paths) - LIST_LIMIT}개" if len(paths) > LIST_LIMIT else ""
            problems.append(f"{label} 추출 산출물이 {len(paths)}개 있다: {shown}{more}")
    return problems


def _flatten(config: dict, prefix: str = "") -> dict[str, object]:
    flat = {}
    for key, value in config.items():
        if isinstance(value, dict):
            flat.update(_flatten(value, f"{prefix}{key}."))
        else:
            flat[f"{prefix}{key}"] = list(value) if isinstance(value, tuple) else value
    return flat


def config_changes(
    project: Project,
    stage: Stage,
    *,
    prompt_version: str | None = None,
    codex_cli_version: str | None = None,
    codex_config: str | None = None,
) -> list[str]:
    """이 단계를 마지막으로 실행했을 때와 달라진 설정, 모델, 프롬프트 판본, 도구 버전."""
    prefix = PROMPT_PREFIXES.get(stage)
    if prefix is None:
        return []
    previous = None
    for row in project.store.query("SELECT data FROM runs ORDER BY run_id DESC"):
        run = json.loads(row["data"])
        if (run.get("prompt_version") or "").startswith(prefix):
            previous = run
            break
    if previous is None:
        return []
    changes = []
    before = _flatten(previous.get("config", {}))
    after = _flatten(json.loads(json.dumps(project.config.model_dump())))
    for key in sorted(set(before) | set(after)):
        old, new = before.get(key), after.get(key)
        if json.loads(json.dumps(old)) != new:
            changes.append(f"설정 `{key}`: {old!r} → {new!r}")
    pairs = (
        ("프롬프트 판본", previous.get("prompt_version"), prompt_version),
        ("Codex CLI 버전", previous.get("codex_cli_version"), codex_cli_version),
        ("로컬 Codex 설정의 해시", previous.get("codex_config_sha256"), codex_config),
    )
    for label, old, new in pairs:
        if new is not None and old != new:
            changes.append(f"{label}: {old} → {new}")
    return changes


def pre_resume_check(project: Project, stage: Stage, **versions) -> ResumeCheck:
    """재개해도 되는지 점검한다. 바뀐 것이 있으면 판단 요청을 만든다."""
    check = ResumeCheck()
    check.blockers += check_targets(project)
    check.blockers += check_artifacts(project)
    check.changes = config_changes(project, stage, **versions)
    if check.blockers or not check.changes:
        return check
    text = "\n".join(check.changes)
    key = CHANGE_KEY + hashlib.sha256(text.encode()).hexdigest()[:12]
    answer = project.store.scalar(
        "SELECT json_extract(data, '$.response') FROM requests WHERE dedupe_key = ? "
        "AND state = 'responded' ORDER BY request_id DESC LIMIT 1",
        [key],
    )
    if answer == OPTION_PROCEED:
        return check
    if answer == OPTION_STOP:
        check.stopped_by_user = True
        return check
    check.request = project.requests.create(
        type=RequestType.DECISION,
        reason=(
            "이 단계를 마지막으로 실행했을 때와 달라진 것이 있다. 결과가 앞의 것과 섞이게 된다.\n"
            + text
        ),
        todo=(
            f"그대로 이어서 진행하려면 `{OPTION_PROCEED}`을, 멈추려면 `{OPTION_STOP}`을 고르고 "
            "다시 재개한다."
        ),
        options=[OPTION_PROCEED, OPTION_STOP],
        dedupe_key=key,
    )
    return check
