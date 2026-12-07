"""SQLite 상태 저장소 (EVD-09, DSH-09).

오케스트레이터의 모든 상태는 프로젝트 디렉터리의 저장소 파일 하나에 있다.
쓰기는 트랜잭션으로 묶어, 도중에 프로세스가 죽어도 일관된 상태로 다시 열린다.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sat.models.records import (
    Assessment,
    Binary,
    Chain,
    Component,
    EntryCandidate,
    ExclusionReason,
    Finding,
    ReviewState,
    ReviewUnit,
    Scope,
)

SCHEMA_VERSION = 5

_DDL_CALL_EDGES = """
CREATE TABLE IF NOT EXISTS call_edges (
    caller TEXT NOT NULL,
    callee TEXT NOT NULL,
    PRIMARY KEY (caller, callee)
);
CREATE INDEX IF NOT EXISTS call_edges_callee ON call_edges (callee);
"""
_DDL_ESCALATE = """
CREATE TABLE IF NOT EXISTS assessments (
    finding_id TEXT PRIMARY KEY,
    likelihood TEXT NOT NULL,
    impact     TEXT NOT NULL,
    data       TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS escalations (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    work_unit_id TEXT NOT NULL,
    data         TEXT NOT NULL,
    created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS escalations_work_unit ON escalations (work_unit_id);
"""
_DDL_BINARIES = """
CREATE TABLE IF NOT EXISTS binaries (
    binary_id      TEXT PRIMARY KEY,
    container_path TEXT NOT NULL UNIQUE,
    sha256         TEXT NOT NULL,
    data           TEXT NOT NULL,
    created_at     TEXT NOT NULL
);
"""
_DDL_SURFACE = """
CREATE TABLE IF NOT EXISTS entry_candidates (
    unit_id   TEXT PRIMARY KEY,
    binary_id TEXT NOT NULL,
    grp       TEXT NOT NULL,
    data      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS components (
    binary_id TEXT NOT NULL,
    name      TEXT NOT NULL,
    data      TEXT NOT NULL,
    PRIMARY KEY (binary_id, name)
);
"""
# 판본을 하나 올릴 때 실행할 것. 판본 N의 저장소는 N번째부터 차례로 적용한다.
_UPGRADES = {1: _DDL_CALL_EDGES, 2: _DDL_ESCALATE, 3: _DDL_BINARIES, 4: _DDL_SURFACE}

_DDL = """
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE sequences (
    name  TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
CREATE TABLE events (
    id   INTEGER PRIMARY KEY AUTOINCREMENT,
    at   TEXT NOT NULL,
    kind TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE TABLE runs (
    run_id     TEXT PRIMARY KEY,
    data       TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE files (
    container_path TEXT PRIMARY KEY,
    sha256         TEXT NOT NULL,
    file_type      TEXT,
    bundle_path    TEXT,
    size           INTEGER NOT NULL DEFAULT 0,
    scope          TEXT,
    reason         TEXT
);
CREATE TABLE artifacts (
    bundle_path  TEXT PRIMARY KEY,
    sha256       TEXT NOT NULL,
    tool         TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    created_at   TEXT NOT NULL
);
CREATE TABLE units (
    unit_id          TEXT PRIMARY KEY,
    ukey             TEXT NOT NULL UNIQUE,
    scope            TEXT NOT NULL,
    exclusion_reason TEXT,
    code_kind        TEXT NOT NULL,
    line_count       INTEGER NOT NULL,
    review_state     TEXT NOT NULL,
    data             TEXT NOT NULL
);
CREATE INDEX units_scope ON units (scope, review_state);
CREATE TABLE work_units (
    id         TEXT PRIMARY KEY,
    stage      TEXT NOT NULL,
    kind       TEXT NOT NULL,
    round      INTEGER NOT NULL DEFAULT 0,
    state      TEXT NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    payload    TEXT NOT NULL,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX work_units_state ON work_units (stage, state, id);
CREATE TABLE reviews (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    unit_id      TEXT NOT NULL REFERENCES units (unit_id),
    work_unit_id TEXT NOT NULL,
    data         TEXT NOT NULL,
    created_at   TEXT NOT NULL
);
CREATE INDEX reviews_unit ON reviews (unit_id);
CREATE TABLE findings (
    finding_id TEXT PRIMARY KEY,
    kind       TEXT NOT NULL,
    status     TEXT NOT NULL,
    group_id   TEXT,
    data       TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE chains (
    chain_id   TEXT PRIMARY KEY,
    status     TEXT NOT NULL,
    likelihood TEXT NOT NULL,
    impact     TEXT NOT NULL,
    data       TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE requests (
    request_id   TEXT PRIMARY KEY,
    type         TEXT NOT NULL,
    blocking     INTEGER NOT NULL,
    state        TEXT NOT NULL,
    dedupe_key   TEXT,
    data         TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    responded_at TEXT
);
CREATE TABLE request_blocks (
    request_id  TEXT NOT NULL REFERENCES requests (request_id),
    target_kind TEXT NOT NULL,
    target_id   TEXT NOT NULL,
    PRIMARY KEY (request_id, target_kind, target_id)
);
"""


class StoreError(RuntimeError):
    pass


def unit_key(container_path: str, kind: str, symbol: str) -> str:
    """검토 단위의 동일성 키. 같은 대상을 다시 추출해도 단위가 중복되지 않게 한다."""
    return f"{container_path}|{kind}|{symbol}"


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class Store:
    """상태 저장소 하나에 대한 연결."""

    def __init__(self, path: Path, *, clock: Callable[[], str] = _utc_now) -> None:
        self.path = Path(path)
        self.now = clock
        self.conn = sqlite3.connect(self.path, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.execute("PRAGMA synchronous = FULL")
        self.conn.execute("PRAGMA foreign_keys = ON")
        self._depth = 0
        self._migrate()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _migrate(self) -> None:
        version = self.conn.execute("PRAGMA user_version").fetchone()[0]
        if version == SCHEMA_VERSION:
            return
        if version > SCHEMA_VERSION:
            raise StoreError(
                f"상태 저장소의 판본({version})이 이 프로그램의 판본({SCHEMA_VERSION})과 다르다"
            )
        # 새 저장소는 판본 1의 표를 만든 뒤, 그 뒤의 판본에서 더한 것을 차례로 적용한다.
        script = _DDL if version == 0 else ""
        for step in range(max(version, 1), SCHEMA_VERSION):
            script += _UPGRADES[step]
        set_version = f"PRAGMA user_version = {SCHEMA_VERSION};"
        self.conn.executescript("BEGIN IMMEDIATE;" + script + set_version + "COMMIT;")

    # ------------------------------------------------------------ 기본 연산

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """쓰기 트랜잭션. 안쪽에서 다시 열어도 바깥 트랜잭션에 합쳐진다."""
        if self._depth > 0:
            self._depth += 1
            try:
                yield
            finally:
                self._depth -= 1
            return
        self.conn.execute("BEGIN IMMEDIATE")
        self._depth = 1
        try:
            yield
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        else:
            self.conn.execute("COMMIT")
        finally:
            self._depth = 0

    def execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        return self.conn.execute(sql, tuple(params))

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        return self.conn.execute(sql, tuple(params)).fetchall()

    def scalar(self, sql: str, params: Iterable[Any] = ()) -> Any:
        row = self.conn.execute(sql, tuple(params)).fetchone()
        return None if row is None else row[0]

    # ------------------------------------------------------------ 메타, 일련번호, 이력

    def get_meta(self, key: str, default: Any = None) -> Any:
        value = self.scalar("SELECT value FROM meta WHERE key = ?", [key])
        return default if value is None else json.loads(value)

    def set_meta(self, key: str, value: Any) -> None:
        with self.transaction():
            self.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) "
                "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                [key, json.dumps(value, ensure_ascii=False)],
            )

    def next_ids(self, prefix: str, count: int, width: int = 6) -> list[str]:
        """ID 여러 개를 한 번에 내준다."""
        if count <= 0:
            return []
        with self.transaction():
            self.execute(
                "INSERT INTO sequences (name, value) VALUES (?, ?) "
                "ON CONFLICT (name) DO UPDATE SET value = value + ?",
                [prefix, count, count],
            )
            last = self.scalar("SELECT value FROM sequences WHERE name = ?", [prefix])
        return [f"{prefix}-{n:0{width}d}" for n in range(last - count + 1, last + 1)]

    def next_id(self, prefix: str, width: int = 6) -> str:
        """`F-000001` 형식의 ID를 내준다. 한 번 내준 번호는 다시 쓰지 않는다 (EVD-08)."""
        with self.transaction():
            self.execute(
                "INSERT INTO sequences (name, value) VALUES (?, 1) "
                "ON CONFLICT (name) DO UPDATE SET value = value + 1",
                [prefix],
            )
            value = self.scalar("SELECT value FROM sequences WHERE name = ?", [prefix])
        return f"{prefix}-{value:0{width}d}"

    def log_event(self, kind: str, data: dict[str, Any] | None = None) -> None:
        with self.transaction():
            self.execute(
                "INSERT INTO events (at, kind, data) VALUES (?, ?, ?)",
                [self.now(), kind, json.dumps(data or {}, ensure_ascii=False)],
            )

    def last_event_at(self) -> str | None:
        return self.scalar("SELECT at FROM events ORDER BY id DESC LIMIT 1")

    # ------------------------------------------------------------ 파일 (EXT-03)

    def upsert_file(
        self,
        container_path: str,
        sha256: str,
        file_type: str | None = None,
        scope: Scope | None = None,
        reason: str | None = None,
    ) -> None:
        with self.transaction():
            self.execute(
                "INSERT INTO files (container_path, sha256, file_type, scope, reason) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT (container_path) DO UPDATE SET "
                "sha256 = excluded.sha256, file_type = excluded.file_type, "
                "scope = excluded.scope, reason = excluded.reason",
                [container_path, sha256, file_type, scope, reason],
            )

    def count_unclassified_files(self) -> int:
        return self.scalar("SELECT COUNT(*) FROM files WHERE scope IS NULL")

    def record_file(
        self,
        container_path: str,
        sha256: str,
        file_type: str,
        bundle_path: str,
        size: int,
    ) -> bool:
        """인벤토리 항목을 기록한다. 내용이 바뀌지 않은 파일은 분류 상태를 유지한다.

        새로 들어왔거나 내용이 바뀐 파일이면 참을 돌려준다.
        """
        with self.transaction():
            old = self.scalar("SELECT sha256 FROM files WHERE container_path = ?", [container_path])
            if old == sha256:
                self.execute(
                    "UPDATE files SET file_type = ?, bundle_path = ?, size = ? "
                    "WHERE container_path = ?",
                    [file_type, bundle_path, size, container_path],
                )
                return False
            self.execute(
                "INSERT INTO files (container_path, sha256, file_type, bundle_path, size) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT (container_path) DO UPDATE SET "
                "sha256 = excluded.sha256, file_type = excluded.file_type, "
                "bundle_path = excluded.bundle_path, size = excluded.size, "
                "scope = NULL, reason = NULL",
                [container_path, sha256, file_type, bundle_path, size],
            )
            return True

    def set_file_scope(self, container_path: str, scope: Scope, reason: str) -> None:
        with self.transaction():
            cur = self.execute(
                "UPDATE files SET scope = ?, reason = ? WHERE container_path = ?",
                [scope, reason, container_path],
            )
            if cur.rowcount != 1:
                raise StoreError(f"인벤토리에 없는 파일이다: {container_path}")

    def clear_file_scope(self, container_path: str) -> None:
        """분류를 비운다. 빼 두었던 파일이 다시 대상이 되었을 때 쓴다."""
        with self.transaction():
            self.execute(
                "UPDATE files SET scope = NULL, reason = NULL WHERE container_path = ?",
                [container_path],
            )

    def list_files(self, *, unclassified_only: bool = False) -> list[sqlite3.Row]:
        sql = "SELECT * FROM files"
        if unclassified_only:
            sql += " WHERE scope IS NULL"
        return self.query(sql + " ORDER BY container_path")

    def file_counts(self) -> list[sqlite3.Row]:
        return self.query(
            "SELECT COALESCE(scope, '미분류') AS scope, file_type, COUNT(*) AS n, "
            "SUM(size) AS bytes FROM files GROUP BY 1, 2 ORDER BY 1, 2"
        )

    # ------------------------------------------------------------ 대상 바이너리 (TGT-04)

    def save_binary(self, binary: Binary) -> None:
        with self.transaction():
            self.execute(
                "INSERT INTO binaries (binary_id, container_path, sha256, data, created_at) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT (binary_id) DO UPDATE SET "
                "container_path = excluded.container_path, sha256 = excluded.sha256, "
                "data = excluded.data",
                [
                    binary.id,
                    binary.container_path,
                    binary.sha256,
                    binary.model_dump_json(),
                    self.now(),
                ],
            )

    def list_binaries(self) -> list[Binary]:
        rows = self.query("SELECT data FROM binaries ORDER BY binary_id")
        return [Binary.model_validate_json(row["data"]) for row in rows]

    def get_binary(self, binary_id: str) -> Binary | None:
        data = self.scalar("SELECT data FROM binaries WHERE binary_id = ?", [binary_id])
        return None if data is None else Binary.model_validate_json(data)

    def delete_binary(self, binary_id: str) -> None:
        with self.transaction():
            self.execute("DELETE FROM binaries WHERE binary_id = ?", [binary_id])

    # ------------------------------------------------------------ 진입점 후보 (SRF-01)

    def replace_entry_candidates(self, candidates: Iterable[EntryCandidate]) -> int:
        """후보는 추출할 때마다 통째로 다시 만든다. 기계적으로 뽑은 것이라 이력이 없다."""
        rows = [(c.unit_id, c.binary_id, c.group, c.model_dump_json()) for c in candidates]
        with self.transaction():
            self.execute("DELETE FROM entry_candidates")
            self.conn.executemany(
                "INSERT INTO entry_candidates (unit_id, binary_id, grp, data) VALUES (?, ?, ?, ?)",
                rows,
            )
        return len(rows)

    def list_entry_candidates(self) -> list[EntryCandidate]:
        rows = self.query("SELECT data FROM entry_candidates ORDER BY unit_id")
        return [EntryCandidate.model_validate_json(row["data"]) for row in rows]

    def get_entry_candidate(self, unit_id: str) -> EntryCandidate | None:
        data = self.scalar("SELECT data FROM entry_candidates WHERE unit_id = ?", [unit_id])
        return None if data is None else EntryCandidate.model_validate_json(data)

    # ------------------------------------------------------------ 구성요소 (SCP-16)

    def save_component(self, component: Component) -> None:
        with self.transaction():
            self.execute(
                "INSERT INTO components (binary_id, name, data) VALUES (?, ?, ?) "
                "ON CONFLICT (binary_id, name) DO UPDATE SET data = excluded.data",
                [component.binary_id, component.name, component.model_dump_json()],
            )

    def list_components(self) -> list[Component]:
        rows = self.query("SELECT data FROM components ORDER BY binary_id, name")
        return [Component.model_validate_json(row["data"]) for row in rows]

    def delete_component(self, binary_id: str, name: str) -> None:
        with self.transaction():
            self.execute(
                "DELETE FROM components WHERE binary_id = ? AND name = ?", [binary_id, name]
            )

    # ------------------------------------------------------------ 산출물 (EXT-10)

    def record_artifact(self, bundle_path: str, sha256: str, tool: str, tool_version: str) -> None:
        with self.transaction():
            self.execute(
                "INSERT INTO artifacts (bundle_path, sha256, tool, tool_version, created_at) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT (bundle_path) DO UPDATE SET "
                "sha256 = excluded.sha256, tool = excluded.tool, "
                "tool_version = excluded.tool_version",
                [bundle_path, sha256, tool, tool_version, self.now()],
            )

    def forget_artifact(self, bundle_path: str) -> None:
        """증적 묶음에서 치운 산출물의 기록을 지운다."""
        with self.transaction():
            self.execute("DELETE FROM artifacts WHERE bundle_path = ?", [bundle_path])

    def list_artifacts(self) -> list[sqlite3.Row]:
        return self.query("SELECT * FROM artifacts ORDER BY bundle_path")

    # ------------------------------------------------------------ 검토 단위

    def add_units(self, units: Iterable[ReviewUnit]) -> int:
        """검토 단위를 등록한다. 이미 있는 ID는 건너뛴다. 새로 들어간 수를 돌려준다."""
        added = 0
        with self.transaction():
            for unit in units:
                cur = self.execute(
                    "INSERT OR IGNORE INTO units (unit_id, ukey, scope, exclusion_reason, "
                    "code_kind, line_count, review_state, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        unit.id,
                        unit_key(unit.container_path, unit.kind, unit.symbol),
                        unit.scope,
                        unit.exclusion_reason,
                        unit.code_kind,
                        unit.line_count,
                        unit.review_state,
                        unit.model_dump_json(),
                    ],
                )
                added += cur.rowcount
        return added

    def has_unit_key(self, ukey: str) -> bool:
        return self.scalar("SELECT 1 FROM units WHERE ukey = ?", [ukey]) is not None

    def unit_counts(self) -> list[sqlite3.Row]:
        return self.query(
            "SELECT scope, code_kind, COUNT(*) AS n, SUM(line_count) AS lines FROM units "
            "GROUP BY scope, code_kind ORDER BY scope, code_kind"
        )

    def list_unit_ids(self) -> list[str]:
        return [row[0] for row in self.query("SELECT unit_id FROM units ORDER BY unit_id")]

    def get_unit(self, unit_id: str) -> ReviewUnit | None:
        data = self.scalar("SELECT data FROM units WHERE unit_id = ?", [unit_id])
        return None if data is None else ReviewUnit.model_validate_json(data)

    def _save_unit(self, unit: ReviewUnit) -> None:
        self.execute(
            "UPDATE units SET scope = ?, exclusion_reason = ?, review_state = ?, data = ? "
            "WHERE unit_id = ?",
            [unit.scope, unit.exclusion_reason, unit.review_state, unit.model_dump_json(), unit.id],
        )

    def set_unit_scope(
        self,
        unit_id: str,
        scope: Scope,
        exclusion_reason: ExclusionReason | None = None,
        evidence: str | None = None,
    ) -> None:
        with self.transaction():
            unit = self.get_unit(unit_id)
            if unit is None:
                raise StoreError(f"없는 검토 단위이다: {unit_id}")
            fields = unit.model_dump() | {
                "scope": scope,
                "exclusion_reason": exclusion_reason,
                "scope_evidence": evidence,
            }
            self._save_unit(ReviewUnit.model_validate(fields))

    def mark_unit_reviewed(self, unit_id: str) -> None:
        with self.transaction():
            unit = self.get_unit(unit_id)
            if unit is None:
                raise StoreError(f"없는 검토 단위이다: {unit_id}")
            self._save_unit(unit.model_copy(update={"review_state": ReviewState.REVIEWED}))

    def coverage_counts(self) -> dict[str, int]:
        """분모와 완료 수. `검토 불가`는 면제 승인 전까지 분모에 남는다 (COV-07)."""
        row = self.conn.execute(
            "SELECT "
            " COUNT(*) AS total_units,"
            " COALESCE(SUM(line_count), 0) AS total_lines,"
            " COALESCE(SUM(CASE WHEN scope = :in AND review_state = :done THEN 1 ELSE 0 END), 0)"
            "   AS done_units,"
            " COALESCE(SUM(CASE WHEN scope = :in AND review_state = :done THEN line_count"
            "   ELSE 0 END), 0) AS done_lines "
            "FROM units WHERE scope IN (:in, :unreviewable)",
            {
                "in": Scope.IN_SCOPE,
                "unreviewable": Scope.UNREVIEWABLE,
                "done": ReviewState.REVIEWED,
            },
        ).fetchone()
        return dict(row)

    def add_finding(self, finding: Finding) -> None:
        with self.transaction():
            self.execute(
                "INSERT INTO findings (finding_id, kind, status, group_id, data, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [
                    finding.id,
                    finding.kind,
                    finding.status,
                    finding.group_id,
                    finding.model_dump_json(),
                    self.now(),
                ],
            )

    def list_findings(self, kind: str | None = None) -> list[Finding]:
        sql, params = "SELECT data FROM findings", []
        if kind is not None:
            sql += " WHERE kind = ?"
            params.append(kind)
        rows = self.query(sql + " ORDER BY finding_id", params)
        return [Finding.model_validate_json(row["data"]) for row in rows]

    def get_finding(self, finding_id: str) -> Finding | None:
        data = self.scalar("SELECT data FROM findings WHERE finding_id = ?", [finding_id])
        return None if data is None else Finding.model_validate_json(data)

    def save_finding(self, finding: Finding) -> None:
        """발견의 상태를 바꿔 저장한다. ID는 바꾸지 않는다 (EVD-08)."""
        with self.transaction():
            self.execute(
                "UPDATE findings SET status = ?, group_id = ?, data = ? WHERE finding_id = ?",
                [finding.status, finding.group_id, finding.model_dump_json(), finding.id],
            )

    # ------------------------------------------------------------ 체인과 단독 평가

    def save_chain(self, chain: Chain) -> None:
        """체인을 넣거나, 같은 ID의 체인을 고쳐 쓴다."""
        with self.transaction():
            self.execute(
                "INSERT INTO chains (chain_id, status, likelihood, impact, data, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (chain_id) DO UPDATE SET "
                "status = excluded.status, likelihood = excluded.likelihood, "
                "impact = excluded.impact, data = excluded.data",
                [
                    chain.id,
                    chain.status,
                    chain.likelihood.grade,
                    chain.impact.grade,
                    chain.model_dump_json(),
                    self.now(),
                ],
            )

    def get_chain(self, chain_id: str) -> Chain | None:
        data = self.scalar("SELECT data FROM chains WHERE chain_id = ?", [chain_id])
        return None if data is None else Chain.model_validate_json(data)

    def list_chains(self, status: str | None = None) -> list[Chain]:
        sql, params = "SELECT data FROM chains", []
        if status is not None:
            sql += " WHERE status = ?"
            params.append(status)
        rows = self.query(sql + " ORDER BY chain_id", params)
        return [Chain.model_validate_json(row["data"]) for row in rows]

    def save_assessment(self, assessment: Assessment) -> None:
        with self.transaction():
            self.execute(
                "INSERT INTO assessments (finding_id, likelihood, impact, data, created_at) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT (finding_id) DO UPDATE SET "
                "likelihood = excluded.likelihood, impact = excluded.impact, "
                "data = excluded.data",
                [
                    assessment.finding_id,
                    assessment.likelihood.grade,
                    assessment.impact.grade,
                    assessment.model_dump_json(),
                    self.now(),
                ],
            )

    def list_assessments(self) -> list[Assessment]:
        rows = self.query("SELECT data FROM assessments ORDER BY finding_id")
        return [Assessment.model_validate_json(row["data"]) for row in rows]

    def exclusion_counts(self) -> dict[str, int]:
        """DSH-06: 분모에서 제외된 항목의 범주별 수."""
        rows = self.query(
            "SELECT COALESCE(exclusion_reason, scope) AS label, COUNT(*) AS n FROM units "
            "WHERE scope NOT IN (?, ?) GROUP BY label ORDER BY label",
            [Scope.IN_SCOPE, Scope.UNREVIEWABLE],
        )
        return {row["label"]: row["n"] for row in rows}
