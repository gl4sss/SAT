"""작업 큐와 스케줄러 (WRK-02, WRK-05, OPS-01, OPS-02, OPS-09).

작업 단위는 오케스트레이터가 미리 나누어 넣는다. 워커는 작업을 고르지 않는다.
완료 여부는 워커의 보고가 아니라 검증 함수의 결과로만 정한다.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Any

from sat.store import Store

PENDING = "pending"
RUNNING = "running"
DONE = "done"
FAILED = "failed"
BLOCKED = "blocked"
RETIRED = "retired"

# 서버가 호출을 받지 않아 단계를 멈춘 사유. 실행 보호가 시작과 끝에 지운다 (OPS-05).
META_HALT = "halt_reason"
# 워커 도구가 일을 시작하지 못했을 때 멈춘 사유의 머리말. 실행 보호가 이것으로 안내를 가른다.
TOOL_FAILED = "워커 도구를 실행하지 못했다"

# 모델 제공자의 안전 필터가 응답을 막은 것으로 보이는 메시지의 조각. 다시 시켜도 같은 내용이면
# 다시 막히기 쉽다. 워커 실행기가 이것으로 막힌 호출을 가려 기록을 남기고, 대시보드가 기록을
# 남기기 전에 막힌 작업 단위를 마지막 오류에서 찾는다.
BLOCK_HINTS = (
    "flagged for possible",
    "cybersecurity risk",
    "usage policies",
    "usage policy",
    "content policy",
)


def is_blocked(message: str | None) -> bool:
    lowered = (message or "").lower()
    return any(hint in lowered for hint in BLOCK_HINTS)


class QueueError(RuntimeError):
    pass


class WorkerUnavailable(RuntimeError):
    """서버가 호출을 받지 않아 멈춘 뒤에, 그 표시를 지우지 않고 다시 돌리려 했다."""


@dataclass(frozen=True)
class WorkUnit:
    id: str
    stage: str
    kind: str
    payload: dict[str, Any]
    round: int = 0
    state: str = PENDING
    attempts: int = 0
    last_error: str | None = None


@dataclass(frozen=True)
class Validation:
    """검증 함수의 결과. `ok`가 참일 때만 작업 단위가 완료된다."""

    ok: bool
    error: str | None = None
    # 작업 단위의 탓이 아닌 실패(서버의 사용량 한도). 시도로 세지 않고 단계를 멈춘다.
    halt: bool = False


class WorkQueue:
    def __init__(
        self, store: Store, *, max_attempts: int, per_stage: dict[str, int] | None = None
    ) -> None:
        self.store = store
        self.max_attempts = max_attempts
        # 단계의 앞머리(`S2`, `S3`, `S4`) → 그 단계의 시도 횟수. 없는 단계는 기본값을 쓴다.
        self.per_stage = dict(per_stage or {})

    def attempts_for(self, stage: str) -> int:
        """그 단계의 작업 단위가 실패로 굳기 전까지 시도할 횟수."""
        for prefix, limit in self.per_stage.items():
            if stage.startswith(prefix):
                return limit
        return self.max_attempts

    # ------------------------------------------------------------ 계획

    def plan(self, work_units: Iterable[WorkUnit]) -> int:
        """작업 단위를 넣는다. 이미 있는 ID는 건너뛰므로 여러 번 불러도 결과가 같다."""
        added = 0
        with self.store.transaction():
            for wu in work_units:
                now = self.store.now()
                cur = self.store.execute(
                    "INSERT OR IGNORE INTO work_units "
                    "(id, stage, kind, round, state, attempts, payload, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)",
                    [
                        wu.id,
                        wu.stage,
                        wu.kind,
                        wu.round,
                        PENDING,
                        json.dumps(wu.payload, ensure_ascii=False, sort_keys=True),
                        now,
                        now,
                    ],
                )
                added += cur.rowcount
        return added

    # ------------------------------------------------------------ 조회

    def get(self, work_unit_id: str) -> WorkUnit:
        row = self.store.conn.execute(
            "SELECT * FROM work_units WHERE id = ?", [work_unit_id]
        ).fetchone()
        if row is None:
            raise QueueError(f"없는 작업 단위이다: {work_unit_id}")
        return _from_row(row)

    def pending_rounds(self, stage: str) -> list[int]:
        rows = self.store.query(
            "SELECT DISTINCT round FROM work_units WHERE stage = ? AND state = ? ORDER BY round",
            [stage, PENDING],
        )
        return [row["round"] for row in rows]

    def list(self, stage: str, state: str | None = None) -> list[WorkUnit]:
        sql, params = "SELECT * FROM work_units WHERE stage = ?", [stage]
        if state is not None:
            sql += " AND state = ?"
            params.append(state)
        return [_from_row(row) for row in self.store.query(sql + " ORDER BY id", params)]

    def retire(self, work_unit_id: str, note: str) -> None:
        """더 작은 작업 단위로 나누어 대체한 작업 단위를 닫는다 (REV-15)."""
        with self.store.transaction():
            self.store.execute(
                "UPDATE work_units SET state = ?, last_error = ?, updated_at = ? WHERE id = ?",
                [RETIRED, note, self.store.now(), work_unit_id],
            )

    def retry_failed(self, stage: str) -> int:
        """실패로 굳은 작업 단위를 처음 상태로 돌려 다시 시도하게 한다. 돌린 수를 돌려준다.

        검증 규칙을 고친 뒤처럼, 실패의 원인이 사라졌을 때 쓴다.
        """
        with self.store.transaction():
            cur = self.store.execute(
                "UPDATE work_units SET state = ?, attempts = 0, last_error = NULL, updated_at = ? "
                "WHERE stage = ? AND state = ?",
                [PENDING, self.store.now(), stage, FAILED],
            )
        return cur.rowcount

    def counts(self, stage: str | None = None) -> dict[str, int]:
        sql = "SELECT state, COUNT(*) AS n FROM work_units"
        params: list[Any] = []
        if stage is not None:
            sql += " WHERE stage = ?"
            params.append(stage)
        rows = self.store.query(sql + " GROUP BY state", params)
        result = {state: 0 for state in (PENDING, RUNNING, DONE, FAILED, BLOCKED)}
        result.update({row["state"]: row["n"] for row in rows})
        return result

    # ------------------------------------------------------------ 상태 전이

    def claim(self, stage: str, round: int | None = None) -> WorkUnit | None:
        """다음 작업 단위를 할당한다. ID 순서로 고르므로 결과가 결정적이다.

        `round`를 주면 그 라운드의 작업 단위만 고른다.
        """
        sql = "SELECT * FROM work_units WHERE stage = ? AND state = ?"
        params: list[Any] = [stage, PENDING]
        if round is not None:
            sql += " AND round = ?"
            params.append(round)
        with self.store.transaction():
            row = self.store.conn.execute(sql + " ORDER BY id LIMIT 1", params).fetchone()
            if row is None:
                return None
            self.store.execute(
                "UPDATE work_units SET state = ?, attempts = attempts + 1, updated_at = ? "
                "WHERE id = ?",
                [RUNNING, self.store.now(), row["id"]],
            )
        return self.get(row["id"])

    def complete(self, work_unit_id: str, apply: Callable[[], None]) -> bool:
        """결과를 반영하고 완료로 바꾼다. 반영과 상태 변경은 한 트랜잭션이다.

        이미 완료된 작업 단위이면 아무것도 하지 않고 거짓을 돌려준다 (OPS-02).
        """
        with self.store.transaction():
            wu = self.get(work_unit_id)
            if wu.state == DONE:
                return False
            if wu.state != RUNNING:
                raise QueueError(f"진행 중이 아닌 작업 단위를 완료할 수 없다: {wu.id} ({wu.state})")
            apply()
            self._set_state(work_unit_id, DONE)
        return True

    def fail(self, work_unit_id: str, error: str) -> str:
        """실패를 기록한다. 시도 횟수가 남았으면 다시 대기로, 아니면 실패로 둔다."""
        with self.store.transaction():
            wu = self.get(work_unit_id)
            if wu.state == DONE:
                return DONE
            state = FAILED if wu.attempts >= self.attempts_for(wu.stage) else PENDING
            self._set_state(work_unit_id, state, error)
        return state

    def release(self, work_unit_id: str) -> None:
        """멈추는 도중에 끝나지 못한 시도를 되돌린다. 실패가 아니므로 시도 횟수에서 뺀다."""
        with self.store.transaction():
            self.store.execute(
                "UPDATE work_units SET state = ?, attempts = MAX(attempts - 1, 0), updated_at = ? "
                "WHERE id = ? AND state = ?",
                [PENDING, self.store.now(), work_unit_id, RUNNING],
            )

    def halt(self, reason: str) -> None:
        """OPS-05: 서버가 호출을 받지 않는다. 새 할당을 멈추게 표시를 남긴다."""
        with self.store.transaction():
            if not self.store.get_meta(META_HALT, None):
                self.store.set_meta(META_HALT, reason)
                self.store.log_event("worker_unavailable", {"error": reason})

    def halt_reason(self) -> str | None:
        return self.store.get_meta(META_HALT, None) or None

    def clear_halt(self) -> None:
        self.store.set_meta(META_HALT, None)

    def recover(self) -> int:
        """OPS-09: 중단 시점에 진행 중이던 작업 단위를 미완료로 되돌린다.

        중단된 시도는 실패가 아니므로 시도 횟수에서 뺀다.
        """
        with self.store.transaction():
            cur = self.store.execute(
                "UPDATE work_units SET state = ?, attempts = MAX(attempts - 1, 0), updated_at = ? "
                "WHERE state = ?",
                [PENDING, self.store.now(), RUNNING],
            )
            if cur.rowcount:
                self.store.log_event("recovered", {"work_units": cur.rowcount})
        return cur.rowcount

    def block(self, work_unit_id: str) -> None:
        with self.store.transaction():
            wu = self.get(work_unit_id)
            if wu.state in (PENDING, RUNNING, FAILED):
                self._set_state(work_unit_id, BLOCKED)

    def unblock(self, work_unit_id: str) -> None:
        with self.store.transaction():
            wu = self.get(work_unit_id)
            if wu.state == BLOCKED:
                self.store.execute(
                    "UPDATE work_units SET state = ?, attempts = 0, updated_at = ? WHERE id = ?",
                    [PENDING, self.store.now(), work_unit_id],
                )

    def _set_state(self, work_unit_id: str, state: str, error: str | None = None) -> None:
        self.store.execute(
            "UPDATE work_units SET state = ?, last_error = ?, updated_at = ? WHERE id = ?",
            [state, error, self.store.now(), work_unit_id],
        )


def _from_row(row: Any) -> WorkUnit:
    return WorkUnit(
        id=row["id"],
        stage=row["stage"],
        kind=row["kind"],
        payload=json.loads(row["payload"]),
        round=row["round"],
        state=row["state"],
        attempts=row["attempts"],
        last_error=row["last_error"],
    )


# ---------------------------------------------------------------- 스케줄러


@dataclass
class RunStats:
    completed: int = 0
    failed_attempts: int = 0
    given_up: list[str] = field(default_factory=list)
    # 서버가 호출을 받지 않아 멈추었으면 그 사유.
    halted: str | None = None


def run_stage(
    queue: WorkQueue,
    stage: str,
    *,
    worker: Callable[[WorkUnit], Any],
    validate: Callable[[WorkUnit, Any], Validation],
    apply: Callable[[WorkUnit, Any], None],
    concurrency: int,
    should_stop: Callable[[], bool] = lambda: False,
    round: int | None = None,
    prepare: Callable[[WorkUnit], Any] | None = None,
) -> RunStats:
    """한 단계의 작업 단위를 모두 처리한다.

    `worker`만 별도 스레드에서 돌고, 저장소를 건드리는 일은 모두 이 스레드에서 한다.
    `prepare`를 주면 할당할 때 이 스레드에서 불러, 그 결과를 `worker`의 두 번째 인자로 넘긴다.
    워커가 저장소를 읽지 않고도 일할 수 있게 하기 위함이다.
    `should_stop`이 참이 되면 새 할당을 멈추고 진행 중인 작업이 끝나면 돌아온다 (OPS-11).
    검증이 `halt`를 돌려주면 서버가 호출을 받지 않는 것이다. 그 시도를 세지 않고 같은 식으로
    멈추며, 표시를 저장소에 남겨 실행 보호가 단계 전체를 멈추게 한다 (OPS-05).
    """
    if concurrency < 1:
        raise ValueError("동시 실행 수는 1 이상이어야 한다")
    previous = queue.halt_reason()
    if previous:
        # 실행 보호 없이 거듭 부르는 쪽이 같은 호출을 끝없이 되풀이하지 않게 한다.
        raise WorkerUnavailable(previous)
    stats = RunStats()
    running: dict[Future[Any], WorkUnit] = {}
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        while True:
            while len(running) < concurrency and not stats.halted and not should_stop():
                wu = queue.claim(stage, round)
                if wu is None:
                    break
                if prepare is None:
                    running[pool.submit(worker, wu)] = wu
                else:
                    running[pool.submit(worker, wu, prepare(wu))] = wu
            if not running:
                break
            finished, _ = wait(running, return_when=FIRST_COMPLETED)
            for future in finished:
                wu = running.pop(future)
                try:
                    output = future.result()
                    verdict = validate(wu, output)
                except Exception as exc:  # 워커나 검증의 예외는 그 작업 단위의 실패이다.
                    verdict = Validation(False, f"{type(exc).__name__}: {exc}")
                    output = None
                if verdict.ok:
                    if queue.complete(wu.id, lambda wu=wu, output=output: apply(wu, output)):
                        stats.completed += 1
                elif verdict.halt:
                    queue.release(wu.id)
                    if not stats.halted:
                        stats.halted = verdict.error or "서버가 호출을 받지 않는다"
                        queue.halt(stats.halted)
                elif stats.halted or should_stop():
                    # 멈추는 도중의 실패는 중단 때문일 수 있다. 실패한 시도로 세지 않는다.
                    queue.release(wu.id)
                else:
                    stats.failed_attempts += 1
                    state = queue.fail(wu.id, verdict.error or "검증 실패")
                    if state == FAILED:
                        stats.given_up.append(wu.id)
    return stats
