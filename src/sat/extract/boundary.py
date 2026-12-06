"""서드파티의 경계 코드 선정 (SCP-12).

서드파티 코드 중 앱의 공격 표면이 되거나 자체 코드와 직접 맞닿는 부분은 검토 대상에
넣는다. 언어 표준 라이브러리와 플랫폼 지원 라이브러리는 넣지 않는다.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from sat.extract.android_config import CONFIG_DIR, MANIFEST_JSON
from sat.extract.classify import class_of
from sat.extract.thirdparty import match_package
from sat.models.records import CodeKind, ExclusionReason, Scope
from sat.project import EVIDENCE_DIR, Project

# 경계 코드에서 빼는 표준·플랫폼 라이브러리 (SCP-12). 프로젝트 설정으로는 바꾸지 않는다.
PLATFORM_PREFIXES: list[tuple[str, str]] = [
    ("kotlin.", "Kotlin 표준 라이브러리"),
    ("kotlinx.", "kotlinx"),
    ("androidx.", "AndroidX"),
    ("android.support.", "Android Support Library"),
    ("javax.", "Java 확장 API"),
    ("j$.", "Java 표준 라이브러리 대체"),
    ("android.", "Android 플랫폼의 대체 클래스"),
    ("org.jetbrains.", "JetBrains 어노테이션"),
    ("org.intellij.", "IntelliJ 어노테이션"),
]

EVIDENCE_EXPORTED = "경계 코드: 매니페스트에서 외부에 공개된 서드파티 컴포넌트이다"
EVIDENCE_CALLED = "경계 코드: 자체 코드가 직접 호출하는 서드파티 메서드이다"


@dataclass
class BoundarySummary:
    exported_component_units: int = 0
    called_method_units: int = 0
    removed: int = 0


def exported_component_classes(project: Project) -> set[str]:
    classes: set[str] = set()
    config_root = project.directory / EVIDENCE_DIR / CONFIG_DIR
    if not config_root.is_dir():
        return classes
    for path in sorted(config_root.glob(f"*/{MANIFEST_JSON}")):
        info = json.loads(path.read_text(encoding="utf-8"))
        for component in info["components"]:
            if component["exported"] and component["name"]:
                classes.add(component["name"])
    return classes


def select_boundary(project: Project) -> BoundarySummary:
    """경계 코드를 다시 고른다. 분류와 호출 그래프가 끝난 뒤에 부른다."""
    store = project.store
    summary = BoundarySummary()
    rows = store.query(
        "SELECT unit_id, scope, exclusion_reason, code_kind, "
        "json_extract(data, '$.symbol') AS symbol, json_extract(data, '$.kind') AS kind, "
        "json_extract(data, '$.boundary') AS boundary FROM units"
    )
    info = {row["unit_id"]: row for row in rows}
    own = {
        unit_id
        for unit_id, row in info.items()
        if row["scope"] == Scope.IN_SCOPE and not row["boundary"]
    }

    def third_party(row) -> bool:
        return bool(row["boundary"]) or row["exclusion_reason"] == ExclusionReason.THIRD_PARTY

    def is_platform(row) -> bool:
        return match_package(class_of(row["symbol"], row["kind"]), PLATFORM_PREFIXES) is not None

    chosen: dict[str, str] = {}
    exported = exported_component_classes(project)
    for unit_id, row in info.items():
        if row["code_kind"] not in (CodeKind.JAVA, CodeKind.SMALI) or not third_party(row):
            continue
        class_name = class_of(row["symbol"], row["kind"])
        outer = class_name.split("$", 1)[0]
        if class_name in exported or outer in exported:
            chosen[unit_id] = EVIDENCE_EXPORTED
            summary.exported_component_units += 1

    for row in store.query("SELECT caller, callee FROM call_edges"):
        callee = info.get(row["callee"])
        if row["caller"] not in own or callee is None or row["callee"] in chosen:
            continue
        if third_party(callee) and not is_platform(callee):
            chosen[row["callee"]] = EVIDENCE_CALLED
            summary.called_method_units += 1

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
        # 더는 경계 코드가 아닌 단위는 표시만 지운다. 분류를 다시 돌리면 서드파티로 돌아간다.
        store.conn.executemany(
            "UPDATE units SET data = json_set(data, '$.boundary', json('false')) WHERE unit_id = ?",
            [(unit_id,) for unit_id in remove],
        )
        store.log_event(
            "boundary_selected",
            {
                "exported": summary.exported_component_units,
                "called": summary.called_method_units,
                "removed": summary.removed,
            },
        )
    return summary
