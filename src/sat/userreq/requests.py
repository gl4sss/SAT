"""사용자 요청 (요구 명세서 5.9절).

시스템이 스스로 해결할 수 없는 필요가 생기면 임의로 우회하지 않고 요청을 만든다.
대체 도구 전환과 항목 면제는 사용자의 응답이 있어야만 일어난다 (REQ-07, COV-07).
"""

from __future__ import annotations

from collections.abc import Iterable

from sat.models.records import ExclusionReason, RequestType, Scope, UserRequest
from sat.orchestrator.queue import WorkQueue
from sat.store import Store

OPTION_RETRY = "연결 후 재시도"
OPTION_FALLBACK = "대체 도구 사용"
OPTION_EXEMPT = "해당 항목 면제"
OPTION_PROCEED = "진행"
OPTION_STOP = "중단"
OPTION_SUPPLIED = "자료를 넣었음"
OPTION_SKIP = "공급하지 않음"
# 정적으로 얻을 수 없는 코드의 자료 공급 요청(REV-13)이 쓰는 중복 방지 키의 앞머리.
UNOBTAINED_KEY = "unobtained:"

STANDING_PREFERENCE_NOTE = "상시 선호 적용"

WITHDRAWN = "철회"
WITHDRAWN_NOTE = "요청한 사정이 없어져 시스템이 거두었다"

_PENDING = "pending"
_RESPONDED = "responded"
_WITHDRAWN = "withdrawn"

# REQ-08: 도구 연결과 판단 요청은 관련 작업을 차단하고, 자료 공급 요청은 차단하지 않는다.
_BLOCKING = {
    RequestType.TOOL: True,
    RequestType.DECISION: True,
    RequestType.MATERIAL: False,
}


class RequestError(RuntimeError):
    pass


class RequestService:
    def __init__(self, store: Store, queue: WorkQueue) -> None:
        self.store = store
        self.queue = queue

    # ------------------------------------------------------------ 생성

    def create(
        self,
        *,
        type: RequestType,
        reason: str,
        todo: str,
        options: list[str],
        affected_units: Iterable[str] = (),
        affected_work_units: Iterable[str] = (),
        error_text: str | None = None,
        dedupe_key: str | None = None,
        standing_choice: str | None = None,
    ) -> UserRequest:
        """요청을 만든다.

        `dedupe_key`가 같은 대기 중 요청이 이미 있으면 그 요청에 영향 범위만 더한다.
        `standing_choice`는 사용자가 설정해 둔 상시 선호이며, 주어지면 응답된 것으로 기록한다.
        """
        units = sorted(set(affected_units))
        work_units = sorted(set(affected_work_units))
        with self.store.transaction():
            if dedupe_key is not None:
                existing = self.store.scalar(
                    "SELECT request_id FROM requests WHERE dedupe_key = ? AND state = ?",
                    [dedupe_key, _PENDING],
                )
                if existing is not None:
                    return self._extend(existing, units, work_units)
            request = UserRequest(
                id=self.store.next_id("R"),
                type=type,
                blocking=_BLOCKING[type],
                reason=reason,
                todo=todo,
                options=options,
                affected_units=units,
                affected_work_units=work_units,
                error_text=error_text,
                created_at=self.store.now(),
            )
            self.store.execute(
                "INSERT INTO requests (request_id, type, blocking, state, dedupe_key, data, "
                "created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    request.id,
                    request.type,
                    int(request.blocking),
                    _PENDING,
                    dedupe_key,
                    request.model_dump_json(),
                    request.created_at,
                ],
            )
            self._add_blocks(request, units, work_units)
            self.store.log_event("request_created", {"id": request.id, "type": request.type})
            if standing_choice is not None:
                return self.respond(request.id, standing_choice, STANDING_PREFERENCE_NOTE)
        return request

    def _add_blocks(self, request: UserRequest, units: list[str], work_units: list[str]) -> None:
        for kind, ids in (("unit", units), ("work_unit", work_units)):
            for target_id in ids:
                self.store.execute(
                    "INSERT OR IGNORE INTO request_blocks (request_id, target_kind, target_id) "
                    "VALUES (?, ?, ?)",
                    [request.id, kind, target_id],
                )
        if request.blocking:
            for work_unit_id in work_units:
                self.queue.block(work_unit_id)

    def _extend(self, request_id: str, units: list[str], work_units: list[str]) -> UserRequest:
        request = self.get(request_id)
        updated = request.model_copy(
            update={
                "affected_units": sorted(set(request.affected_units) | set(units)),
                "affected_work_units": sorted(set(request.affected_work_units) | set(work_units)),
            }
        )
        self._save(updated)
        self._add_blocks(updated, units, work_units)
        return updated

    # ------------------------------------------------------------ 조회

    def get(self, request_id: str) -> UserRequest:
        data = self.store.scalar("SELECT data FROM requests WHERE request_id = ?", [request_id])
        if data is None:
            raise RequestError(f"없는 요청이다: {request_id}")
        return UserRequest.model_validate_json(data)

    def pending(self, *, blocking_only: bool = False) -> list[UserRequest]:
        sql = "SELECT data FROM requests WHERE state = ?"
        if blocking_only:
            sql += " AND blocking = 1"
        rows = self.store.query(sql + " ORDER BY request_id", [_PENDING])
        return [UserRequest.model_validate_json(row["data"]) for row in rows]

    def history(self) -> list[UserRequest]:
        """REQ-11: 모든 요청과 응답."""
        rows = self.store.query("SELECT data FROM requests ORDER BY request_id")
        return [UserRequest.model_validate_json(row["data"]) for row in rows]

    # ------------------------------------------------------------ 응답

    def respond(self, request_id: str, choice: str, note: str | None = None) -> UserRequest:
        """사용자의 응답을 기록하고 막혀 있던 작업을 다시 큐에 넣는다 (REQ-10)."""
        with self.store.transaction():
            request = self.get(request_id)
            if request.response is not None:
                raise RequestError(f"이미 응답한 요청이다: {request_id}")
            if choice not in request.options:
                raise RequestError(
                    f"선택지에 없는 응답이다: {choice!r}. 선택지: {', '.join(request.options)}"
                )
            responded = request.model_copy(
                update={
                    "response": choice,
                    "response_note": note,
                    "responded_at": self.store.now(),
                }
            )
            self._save(responded, state=_RESPONDED)
            if choice == OPTION_EXEMPT:
                self._exempt(responded)
            self._release(responded)
            self.store.log_event(
                "request_responded", {"id": request_id, "choice": choice, "note": note}
            )
        return responded

    def withdraw(self, request_id: str) -> UserRequest:
        """필요가 없어진 요청을 거둔다. 사용자의 응답이 아니므로 응답과 구분해 기록한다."""
        with self.store.transaction():
            request = self.get(request_id)
            if request.response is not None:
                raise RequestError(f"이미 닫힌 요청이다: {request_id}")
            closed = request.model_copy(
                update={
                    "response": WITHDRAWN,
                    "response_note": WITHDRAWN_NOTE,
                    "responded_at": self.store.now(),
                }
            )
            self._save(closed, state=_WITHDRAWN)
            self._release(closed)
            self.store.log_event("request_withdrawn", {"id": request_id})
        return closed

    def pending_keys(self) -> dict[str, str]:
        """대기 중인 요청의 중복 방지 키 → 요청 ID."""
        rows = self.store.query(
            "SELECT dedupe_key, request_id FROM requests WHERE state = ? "
            "AND dedupe_key IS NOT NULL",
            [_PENDING],
        )
        return {row["dedupe_key"]: row["request_id"] for row in rows}

    def _save(self, request: UserRequest, state: str | None = None) -> None:
        if state is None:
            self.store.execute(
                "UPDATE requests SET data = ? WHERE request_id = ?",
                [request.model_dump_json(), request.id],
            )
        else:
            self.store.execute(
                "UPDATE requests SET data = ?, state = ?, responded_at = ? WHERE request_id = ?",
                [request.model_dump_json(), state, request.responded_at, request.id],
            )

    def _exempt(self, request: UserRequest) -> None:
        """COV-07: 면제는 사용자가 승인한 요청을 통해서만 일어난다."""
        for unit_id in request.affected_units:
            self.store.set_unit_scope(
                unit_id,
                Scope.EXCLUDED,
                ExclusionReason.EXEMPTED,
                evidence=f"사용자 요청 {request.id}에서 면제를 승인함",
            )

    def _release(self, request: UserRequest) -> None:
        if not request.blocking:
            return
        for work_unit_id in request.affected_work_units:
            still_blocked = self.store.scalar(
                "SELECT COUNT(*) FROM request_blocks b JOIN requests r "
                "ON r.request_id = b.request_id "
                "WHERE b.target_kind = 'work_unit' AND b.target_id = ? "
                "AND r.blocking = 1 AND r.state = ? AND r.request_id != ?",
                [work_unit_id, _PENDING, request.id],
            )
            if not still_blocked:
                self.queue.unblock(work_unit_id)
