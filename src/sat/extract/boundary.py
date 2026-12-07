"""구성요소의 경계 코드 선정 (SCP-12).

검토에서 뺀 구성요소의 함수 가운데 대상의 공격 표면이 되거나 자체 코드와 직접 맞닿는 것은
검토 대상으로 되돌린다.

- 대상 바이너리가 내보내는 함수. 바깥의 호출자가 인자를 정한다.
- 자체 코드가 직접 부르는 함수. 자체 코드의 값이 구성요소로 넘어가는 자리이다.

런타임 코드와 연결용 함수는 경계 코드로 들이지 않는다 (SCP-05). 함수 포인터 표를 거쳐 부르는
것은 직접 호출로 보지 않는다.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from sat.extract.callgraph import META_EXPORT_TARGETS
from sat.models.records import ExclusionReason, Scope, UnitKind
from sat.project import EVIDENCE_DIR, Project

EVIDENCE_EXPORTED = "경계 코드: 대상 바이너리가 내보내는 구성요소의 함수이다"
EVIDENCE_CALLED = "경계 코드: 자체 코드가 직접 부르는 구성요소의 함수이다"


@dataclass
class BoundarySummary:
    exported_units: int = 0
    called_units: int = 0
    removed: int = 0

    @property
    def total(self) -> int:
        return self.exported_units + self.called_units


def exported_addresses(project: Project) -> set[tuple[str, int]]:
    """(바이너리 해시, 주소): 대상 바이너리가 내보내는 함수."""
    from sat.extract.native import LIBRARIES_JSON

    evidence = project.directory / EVIDENCE_DIR
    path = evidence / LIBRARIES_JSON
    found: set[tuple[str, int]] = set()
    if not path.is_file():
        return found
    for lib in json.loads(path.read_text(encoding="utf-8")):
        table = evidence / lib["directory"] / "index" / "exports.tsv"
        if not table.is_file():
            continue
        for line in table.read_text(encoding="utf-8").split("\n")[1:]:
            address = line.split("\t", 1)[0]
            if address:
                found.add((lib["sha256"], int(address, 16)))
    # 내보낸 것이 연결용 함수이면 그것이 가리키는 함수가 바깥의 호출을 받는다.
    for sha, addresses in (project.store.get_meta(META_EXPORT_TARGETS, {}) or {}).items():
        found.update((sha, address) for address in addresses)
    return found


def select_boundary(project: Project) -> BoundarySummary:
    """경계 코드를 다시 고른다. 분류와 호출 그래프가 끝난 뒤에 부른다."""
    store = project.store
    summary = BoundarySummary()
    rows = store.query(
        "SELECT unit_id, scope, exclusion_reason, "
        "json_extract(data, '$.kind') AS kind, "
        "json_extract(data, '$.boundary') AS boundary, "
        "json_extract(data, '$.native.binary_sha256') AS sha, "
        "json_extract(data, '$.native.virtual_address') AS va FROM units"
    )
    info = {row["unit_id"]: row for row in rows}
    own = {
        unit_id
        for unit_id, row in info.items()
        if row["scope"] == Scope.IN_SCOPE
        and not row["boundary"]
        and row["kind"] == UnitKind.NATIVE_FUNCTION
    }

    def component_code(row) -> bool:
        return bool(row["boundary"]) or row["exclusion_reason"] == ExclusionReason.OPEN_SOURCE

    chosen: dict[str, str] = {}
    exported = exported_addresses(project)
    if exported:
        for unit_id, row in info.items():
            if component_code(row) and (row["sha"], row["va"]) in exported:
                chosen[unit_id] = EVIDENCE_EXPORTED
                summary.exported_units += 1

    for row in store.query("SELECT caller, callee FROM call_edges"):
        callee = info.get(row["callee"])
        if row["caller"] not in own or callee is None or row["callee"] in chosen:
            continue
        if component_code(callee):
            chosen[row["callee"]] = EVIDENCE_CALLED
            summary.called_units += 1

    previous = {unit_id for unit_id, row in info.items() if row["boundary"]}
    add = [
        (Scope.IN_SCOPE, Scope.IN_SCOPE, evidence, unit_id)
        for unit_id, evidence in sorted(chosen.items())
        if unit_id not in previous
    ]
    remove = sorted(previous - set(chosen))
    summary.removed = len(remove)
    with store.transaction():
        store.conn.executemany(
            "UPDATE units SET scope = ?, exclusion_reason = NULL, data = json_set(data, "
            "'$.scope', ?, '$.exclusion_reason', NULL, '$.scope_evidence', ?, "
            "'$.boundary', json('true')) WHERE unit_id = ?",
            add,
        )
        # 더는 경계 코드가 아닌 단위는 표시만 지운다. 분류를 다시 돌리면 제외로 돌아간다.
        store.conn.executemany(
            "UPDATE units SET data = json_set(data, '$.boundary', json('false')) WHERE unit_id = ?",
            [(unit_id,) for unit_id in remove],
        )
        store.log_event(
            "boundary_selected",
            {
                "exported": summary.exported_units,
                "called": summary.called_units,
                "removed": summary.removed,
            },
        )
    return summary
