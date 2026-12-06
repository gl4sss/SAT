"""묶음 구성기 (ESC-01, ESC-14, ESC-15, ESC-18).

매니페스트의 컴포넌트에서 호출 그래프로 도달할 수 있는 발견을 한 묶음으로 만든다.
LLM을 쓰지 않으며, 같은 상태에서는 항상 같은 묶음이 나온다 (ORC-01).
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field

from sat.extract.android_config import CONFIG_DIR, MANIFEST_JSON
from sat.extract.callgraph import load_edges
from sat.extract.classify import class_of
from sat.models.records import CodeKind, Finding, FindingKind, FindingStatus
from sat.project import EVIDENCE_DIR, Project

UNASSIGNED = "미배정"
# 다른 컴포넌트로 넘어가는 능력의 표준 태그 (ESC-15, 부록 B.3).
CROSS_COMPONENT_TAG = "임의의 컴포넌트로 인텐트를 전달한다"
CONSTRUCTOR = ".<init>("
BUNDLED_KINDS = (FindingKind.SLOPPY, FindingKind.ENTRY, FindingKind.IMPACT)
# 묶는 방식의 판본. 방식이 바뀌면 값을 올려, 앞선 방식으로 계획해 둔 작업을 다시 계획하게 한다.
# 2: 도달 범위에 깊이의 상한을 두고, 작은 진입점 묶음을 한 작업으로 모은다.
BUNDLE_SCHEME = 2


@dataclass(frozen=True)
class Bundle:
    key: str
    label: str
    finding_ids: tuple[str, ...]
    bridge_ids: tuple[str, ...] = ()
    component: dict | None = None


@dataclass
class BundleInput:
    """묶음을 만드는 데 쓰는 상태. 연결 후보 생성기와 프롬프트도 함께 쓴다."""

    findings: dict[str, Finding]
    unit_of: dict[str, str | None]
    edges: dict[str, set[str]]
    order: dict[str, tuple] = field(default_factory=dict)
    # 생성자 단위 → 그 클래스의 모든 단위.
    instantiates: dict[str, list[str]] = field(default_factory=dict)
    # 호출 관계를 따라가는 깊이의 상한. None이면 끝까지 따라간다.
    depth: int | None = None
    _reach: dict[str, frozenset[str]] = field(default_factory=dict)

    def reach(self, unit_id: str) -> frozenset[str]:
        """단위 하나에서 호출 그래프로 도달하는 단위들. 자신을 포함한다."""
        cached = self._reach.get(unit_id)
        if cached is None:
            cached = self._reach[unit_id] = frozenset(self.reach_all([unit_id]))
        return cached

    def reach_all(self, roots: list[str]) -> set[str]:
        return reachable(roots, self.edges, self.instantiates, self.depth)


def reachable(
    roots: list[str],
    edges: dict[str, set[str]],
    instantiates: dict[str, list[str]] | None = None,
    depth: int | None = None,
) -> set[str]:
    """호출 관계를 따라 도달하는 단위들.

    객체를 만들면 그 클래스의 메서드는 호출 관계가 없어도 프레임워크가 부를 수 있다
    (콜백, 리스너, JS 브리지). 그래서 생성자에 도달하면 그 클래스의 단위를 모두 넣는다.

    `depth`는 따라가는 걸음 수의 상한이다. 클래스의 메서드로 넘어가는 것도 한 걸음으로 센다.
    상한 없이 따라가면 큰 앱에서는 생성자 규칙이 꼬리를 물어, 어느 컴포넌트에서 출발해도 앱의
    거의 모든 코드에 닿는다. 그러면 묶음이 흐름을 나타내지 못하고 같은 발견이 수십 번 실린다.
    """
    instantiates = instantiates or {}
    seen = set(roots)
    frontier = list(roots)
    steps = 0
    while frontier and (depth is None or steps < depth):
        steps += 1
        following = []
        for unit in frontier:
            for callee in (*edges.get(unit, ()), *instantiates.get(unit, ())):
                if callee not in seen:
                    seen.add(callee)
                    following.append(callee)
        frontier = following
    return seen


def load_components(project: Project) -> list[dict]:
    """매니페스트의 컴포넌트. 이름이 같은 것은 하나로 본다."""
    found: dict[str, dict] = {}
    config_root = project.directory / EVIDENCE_DIR / CONFIG_DIR
    if not config_root.is_dir():
        return []
    for path in sorted(config_root.glob(f"*/{MANIFEST_JSON}")):
        info = json.loads(path.read_text(encoding="utf-8"))
        for component in info["components"]:
            name = component.get("name")
            if name and name not in found:
                found[name] = {
                    "type": component["type"],
                    "name": name,
                    "exported": bool(component["exported"]),
                    "permission": component.get("permission"),
                    "actions": sorted(
                        {a for f in component.get("intent_filters", []) for a in f["actions"]}
                    ),
                }
    return [found[name] for name in sorted(found)]


def load_input(project: Project) -> BundleInput:
    """등록된 발견과, 발견이 속한 검토 단위, 호출 관계를 읽는다."""
    store = project.store
    findings = {
        f.id: f
        for f in store.list_findings()
        if f.status is FindingStatus.REGISTERED and f.kind in BUNDLED_KINDS
    }
    by_symbol: dict[tuple[str, str], str] = {}
    by_file: dict[str, list[tuple[int, int, str]]] = defaultdict(list)
    rows = store.query(
        "SELECT unit_id, code_kind, json_extract(data, '$.symbol') AS symbol, "
        "json_extract(data, '$.kind') AS kind, "
        "json_extract(data, '$.bundle_path') AS bundle_path, "
        "json_extract(data, '$.line_start') AS line_start, "
        "json_extract(data, '$.line_end') AS line_end FROM units ORDER BY unit_id"
    )
    class_units: dict[str, list[str]] = defaultdict(list)
    constructors: dict[str, str] = {}
    for row in rows:
        by_symbol.setdefault((row["bundle_path"], row["symbol"]), row["unit_id"])
        by_file[row["bundle_path"]].append((row["line_start"], row["line_end"], row["unit_id"]))
        if row["code_kind"] in (CodeKind.JAVA, CodeKind.SMALI):
            class_name = class_of(row["symbol"], row["kind"])
            class_units[class_name].append(row["unit_id"])
            if CONSTRUCTOR in row["symbol"]:
                constructors[row["unit_id"]] = class_name
    instantiates = {unit: class_units[name] for unit, name in constructors.items()}

    unit_of: dict[str, str | None] = {}
    order: dict[str, tuple] = {}
    for finding in findings.values():
        location = finding.location[0]
        unit_id = by_symbol.get((location.bundle_path, location.symbol))
        if unit_id is None:
            # 식별자가 맞지 않으면 그 줄을 담은 가장 좁은 단위를 고른다.
            holders = [
                (end - start, unit)
                for start, end, unit in by_file.get(location.bundle_path, [])
                if start <= location.line_start and location.line_end <= end
            ]
            unit_id = min(holders)[1] if holders else None
        unit_of[finding.id] = unit_id
        order[finding.id] = (location.bundle_path, location.line_start, finding.id)
    depth = project.config.escalate.reach_depth
    return BundleInput(findings, unit_of, load_edges(project), order, instantiates, depth)


def _component_roots(project: Project) -> dict[str, list[tuple[str, str]]]:
    """컴포넌트의 클래스 이름 → 그 클래스(안쪽 클래스 포함)의 (식별자, 단위 ID)."""
    roots: dict[str, list[tuple[str, str]]] = defaultdict(list)
    rows = project.store.query(
        "SELECT unit_id, json_extract(data, '$.symbol') AS symbol, "
        "json_extract(data, '$.kind') AS kind FROM units WHERE code_kind IN (?, ?) "
        "ORDER BY unit_id",
        [CodeKind.JAVA, CodeKind.SMALI],
    )
    for row in rows:
        outer = class_of(row["symbol"], row["kind"]).split("$", 1)[0]
        roots[outer].append((row["symbol"], row["unit_id"]))
    return roots


def _pieces(key: str, label: str, members: list[str], limit: int, **extra) -> list[Bundle]:
    """상한을 넘는 묶음을 차례대로 잘라 나눈다."""
    if len(members) <= limit:
        return [Bundle(key, label, tuple(members), **extra)]
    count = (len(members) + limit - 1) // limit
    return [
        Bundle(
            f"{key}/{index + 1}",
            f"{label} ({index + 1}/{count})",
            tuple(members[index * limit : (index + 1) * limit]),
            **extra,
        )
        for index in range(count)
    ]


def pack_small(bundles: list[Bundle], limit: int) -> list[Bundle]:
    """발견이 몇 건뿐인 진입점 묶음을 차례대로 모아 한 작업으로 만든다.

    진입점마다 작업을 따로 두면 진입점이 천 개인 앱에서는 작업도 천 개가 된다. 위치가 가까운
    묶음부터(같은 파일, 같은 패키지) 상한까지 모은다. 모든 발견은 그대로 남는다.
    """
    packed: list[Bundle] = []
    group: list[Bundle] = []
    members: list[str] = []

    def close() -> None:
        if len(group) == 1:
            packed.append(group[0])
        elif group:
            first = group[0]
            packed.append(
                Bundle(
                    f"{first.key}+{len(group) - 1}",
                    f"{first.label} 외 진입점 {len(group) - 1}개",
                    tuple(members),
                )
            )

    for bundle in bundles:
        added = [fid for fid in bundle.finding_ids if fid not in members]
        if group and len(members) + len(added) > limit:
            close()
            group, members = [], []
            added = list(bundle.finding_ids)
        group.append(bundle)
        members += added
    close()
    return packed


def drop_covered(bundles: list[Bundle]) -> list[Bundle]:
    """구성원이 다른 묶음에 통째로 든 묶음을 뺀다.

    그 묶음에서 나올 수 있는 연결은 더 큰 묶음에서도 나온다. 같은 발견을 여러 번 살피는 일을
    줄인다. 구성원이 똑같은 묶음은 키가 앞선 것 하나만 남긴다. 모든 발견은 남은 묶음 어딘가에
    그대로 들어 있다.
    """
    ordered = sorted(bundles, key=lambda b: (-len(b.finding_ids), b.key))
    kept: list[Bundle] = []
    for bundle in ordered:
        members = set(bundle.finding_ids)
        if not any(members <= set(other.finding_ids) for other in kept):
            kept.append(bundle)
    return kept


def build_bundles(project: Project, data: BundleInput | None = None) -> list[Bundle]:
    """모든 발견을 하나 이상의 묶음에 넣는다."""
    data = data or load_input(project)
    limit = project.config.escalate.bundle_max_findings
    findings = data.findings

    def members_in(units: set[str] | frozenset[str]) -> list[str]:
        ids = [fid for fid, unit in data.unit_of.items() if unit is not None and unit in units]
        return sorted(ids, key=data.order.__getitem__)

    bundles: list[Bundle] = []
    in_component: set[str] = set()
    roots_by_class = _component_roots(project)
    for component in load_components(project):
        roots = roots_by_class.get(component["name"], [])
        if not roots:
            continue
        label = f"{component['type']} {component['name']}"
        members = members_in(data.reach_all([unit for _, unit in roots]))
        if not members:
            continue
        in_component |= set(members)
        key = f"component:{component['name']}"
        if len(members) <= limit:
            bundles.append(Bundle(key, label, tuple(members), component=component))
            continue
        # ESC-18: 상한을 넘으면 진입점(컴포넌트의 메서드)별로 나눈다.
        parts: list[Bundle] = []
        for symbol, unit in sorted(roots):
            sub = members_in(data.reach(unit))
            if sub:
                parts += _pieces(
                    f"{key}#{symbol}", f"{label} · {symbol}", sub, limit, component=component
                )
        bundles += drop_covered(parts)

    # ESC-14: 컴포넌트에서 도달하지 못한 발견은 진입점을 기준으로 묶는다.
    rest = set(findings) - in_component
    by_entry: set[str] = set()
    entry_bundles: list[Bundle] = []
    for fid in sorted(rest):
        finding = findings[fid]
        unit = data.unit_of[fid]
        if finding.kind is not FindingKind.ENTRY or unit is None:
            continue
        reach = data.reach(unit)
        # 앞선 진입점 묶음이 이미 가져간 발견은 다시 싣지 않는다. 진입점 자신은 늘 싣는다.
        members = [m for m in members_in(reach) if m in rest and (m == fid or m not in by_entry)]
        by_entry |= set(members)
        location = finding.location[0]
        entry_bundles += _pieces(
            f"entry:{fid}", f"진입점 {fid} · {location.symbol}", members, limit
        )
    # 겹치는 것을 뺀 뒤, 진입점의 위치 순서로 늘어놓고 작은 것끼리 모은다.
    kept = sorted(drop_covered(entry_bundles), key=lambda b: data.order[b.finding_ids[0]])
    bundles += pack_small(kept, limit)

    left = sorted(rest - by_entry, key=data.order.__getitem__)
    if left:
        bundles += _pieces(UNASSIGNED, UNASSIGNED, left, limit)

    # ESC-15: 다른 컴포넌트로 넘어가는 능력을 가진 프리미티브는 다른 컴포넌트의 묶음에도 넣는다.
    crossing = sorted(
        fid
        for fid in in_component
        if findings[fid].capability is not None
        and findings[fid].capability.tag == CROSS_COMPONENT_TAG
    )
    result = []
    for bundle in bundles:
        bridges = ()
        if bundle.component is not None:
            bridges = tuple(fid for fid in crossing if fid not in bundle.finding_ids)
        result.append(
            Bundle(bundle.key, bundle.label, bundle.finding_ids, bridges, bundle.component)
        )
    return sorted(result, key=lambda b: b.key)
