"""프로젝트 관리 (OPS-06, OPS-12).

대상 하나에 프로젝트 하나를 둔다. 설정, 상태 저장소, 증적 묶음이 프로젝트 디렉터리
하나에 들어 있고, 그 안의 경로는 모두 상대 경로이다. 디렉터리를 옮겨도 그대로 열린다.
"""

from __future__ import annotations

import os
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from sat.config import CONFIG_FILENAME, Config, ConfigError, default_config_toml, load_config
from sat.orchestrator.queue import WorkQueue
from sat.orchestrator.stages import (
    Coverage,
    GateResult,
    Snapshot,
    Stage,
    all_gates,
    coverage,
    read_snapshot,
)
from sat.store import Store
from sat.userreq.requests import RequestService

STATE_FILENAME = "state.sqlite"
INPUT_DIR = "input"
EVIDENCE_DIR = "evidence"
# 제보 범위 문서를 넣는 곳 (SRF-12). 비어 있어도 된다.
POLICY_DIR = "policy"
PROJECTS_ENV = "SAT_PROJECTS_DIR"

META_NAME = "project_name"
META_TARGETS = "targets"

_NAME_PATTERN = re.compile(r"^[0-9A-Za-z가-힣][0-9A-Za-z가-힣._-]*$")


class ProjectError(RuntimeError):
    pass


def projects_root(root: Path | None = None) -> Path:
    if root is not None:
        return Path(root)
    env = os.environ.get(PROJECTS_ENV)
    return Path(env) if env else Path.cwd() / "projects"


@dataclass
class Project:
    directory: Path
    config: Config
    store: Store

    @property
    def name(self) -> str:
        return self.store.get_meta(META_NAME, self.directory.name)

    @property
    def queue(self) -> WorkQueue:
        config = self.config
        return WorkQueue(
            self.store,
            max_attempts=config.review.max_attempts,
            per_stage={
                "S2": config.review.max_attempts,
                "S3": config.escalate.max_attempts,
                "S4": config.report.max_attempts,
            },
        )

    @property
    def requests(self) -> RequestService:
        return RequestService(self.store, self.queue)

    def close(self) -> None:
        self.store.close()

    def __enter__(self) -> Project:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def create_project(root: Path, name: str) -> Project:
    if not _NAME_PATTERN.match(name):
        raise ProjectError(f"프로젝트 이름에는 글자, 숫자, 점, 밑줄, 붙임표만 쓸 수 있다: {name!r}")
    directory = Path(root) / name
    if directory.exists():
        raise ProjectError(f"이미 있는 프로젝트이다: {name}")
    directory.mkdir(parents=True)
    (directory / INPUT_DIR).mkdir()
    (directory / EVIDENCE_DIR).mkdir()
    (directory / POLICY_DIR).mkdir()
    (directory / CONFIG_FILENAME).write_text(default_config_toml(), encoding="utf-8")
    store = Store(directory / STATE_FILENAME)
    store.set_meta(META_NAME, name)
    store.set_meta(META_TARGETS, [])
    store.log_event("project_created", {"name": name})
    return Project(directory, load_config(directory), store)


def open_project(root: Path, name: str) -> Project:
    directory = Path(root) / name
    if not (directory / STATE_FILENAME).is_file():
        raise ProjectError(f"프로젝트를 찾을 수 없다: {name}")
    return Project(directory, load_config(directory), Store(directory / STATE_FILENAME))


@dataclass(frozen=True)
class ProjectSummary:
    """OPS-06의 목록 항목."""

    name: str
    targets: tuple[str, ...]
    stage: Stage
    coverage: Coverage
    last_activity: str | None
    pending_requests: int
    # 프로젝트를 읽지 못한 사유. 설정 파일이 지금의 형식과 다르거나 상태 저장소가 깨진 때이다.
    error: str | None = None


@dataclass(frozen=True)
class ProjectStatus:
    summary: ProjectSummary
    snapshot: Snapshot
    gates: tuple[GateResult, ...]
    exclusions: dict[str, int]
    work_units: dict[str, int]


def summarize(project: Project) -> ProjectSummary:
    snapshot = read_snapshot(project.store)
    targets = tuple(t["name"] for t in project.store.get_meta(META_TARGETS, []))
    return ProjectSummary(
        name=project.name,
        targets=targets,
        stage=snapshot.stage,
        coverage=coverage(snapshot),
        last_activity=project.store.last_event_at(),
        pending_requests=len(project.requests.pending()),
    )


def status(project: Project) -> ProjectStatus:
    snapshot = read_snapshot(project.store)
    return ProjectStatus(
        summary=summarize(project),
        snapshot=snapshot,
        gates=tuple(all_gates(snapshot)),
        exclusions=project.store.exclusion_counts(),
        work_units=project.queue.counts(),
    )


def list_projects(root: Path) -> list[ProjectSummary]:
    root = Path(root)
    if not root.is_dir():
        return []
    summaries = []
    for directory in sorted(root.iterdir()):
        if not (directory / STATE_FILENAME).is_file():
            continue
        try:
            with open_project(root, directory.name) as project:
                summaries.append(summarize(project))
        except (ConfigError, ProjectError, sqlite3.Error, ValueError, KeyError) as exc:
            # 읽지 못하는 프로젝트 하나 때문에 목록 전체가 막히면 안 된다. 사유와 함께 올린다.
            summaries.append(
                ProjectSummary(
                    name=directory.name,
                    targets=(),
                    stage=Stage.S1,
                    coverage=Coverage(percent=0.0, done_units=0, total_units=0),
                    last_activity=None,
                    pending_requests=0,
                    error=str(exc).splitlines()[0],
                )
            )
    return summaries
