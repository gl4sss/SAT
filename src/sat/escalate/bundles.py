"""묶음 구성기 (ESC-01, ESC-14, ESC-15, ESC-18, ESC-29).

진입점 후보(SRF-01)에서 호출 그래프로 도달할 수 있는 발견을 한 묶음으로 만든다. LLM을 쓰지
않으며, 같은 상태에서는 항상 같은 묶음이 나온다 (ORC-01).

묶음이 불어나지 않게 하는 규칙은 다음과 같다 (ESC-18).

- 도달 범위를 따라가는 걸음 수에 상한을 둔다 (`escalate.reach_depth`).
- 여러 진입점에서 닿는 공용 코드의 발견은 먼저 만든 묶음에만 싣는다. 진입점 후보는 무리의
  순서(`직접 입력`, `호출자 의존`, `입력 없음`)로, 그 안에서는 대상 바이너리와 주소의 순서로 본다.
- 어느 진입점 후보에서도 닿지 못하는 발견은 `미배정` 묶음으로 주소가 가까운 것끼리 모은다.
- 발견이 적은 묶음은 상한까지 모아 한 작업으로 한다.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from sat.extract.callgraph import load_edges
from sat.extract.entrypoints import GROUP_NONE, GROUPS
from sat.models.records import Finding, FindingKind, FindingStatus, Tier
from sat.project import Project

UNASSIGNED = "미배정"
BUNDLED_KINDS = (FindingKind.SLOPPY, FindingKind.ENTRY, FindingKind.IMPACT)
# 호출 관계 밖에서 값이 넘어가는 능력의 표준 태그 (ESC-15, 부록 B.3). 파일, 저장된 상태,
# 프로세스 간 통신을 거쳐 다른 묶음이나 다른 대상 바이너리의 코드에 닿는다.
TRANSFER_TAGS = {
    "통제한 위치에 파일을 쓴다": "저장된 파일을 통한 전달",
    "대상의 상태(플래그, 전역, 저장된 값)를 바꾼다": "저장된 상태를 통한 전달",
    "호출의 순서나 시점을 통제한다": "호출 순서를 통한 전달",
}
# 묶음 하나에 다른 묶음에서 넘겨 싣는 프리미티브의 상한. 넘는 것은 싣지 않고 수를 남긴다.
BRIDGE_MAX = 8
# 묶는 방식의 판본. 방식이 바뀌면 값을 올려, 앞선 방식으로 계획해 둔 작업을 다시 계획하게 한다.
# 3: 진입점 후보를 뿌리로 삼고, 공용 코드의 발견은 먼저 만든 묶음에만 싣는다.
BUNDLE_SCHEME = 3


@dataclass(frozen=True)
class Bundle:
    key: str
    label: str
    finding_ids: tuple[str, ...]
    bridge_ids: tuple[str, ...] = ()
    # 뿌리가 된 진입점 후보. `미배정` 묶음에는 없다.
    root: dict | None = None
    # 뿌리의 무리 (SRF-01). `미배정` 묶음은 `입력 없음`과 같은 순서에 둔다.
    group: str = GROUP_NONE
    # 싣지 못한 넘겨 싣기의 수.
    bridges_dropped: int = 0


@dataclass
class BundleInput:
    """묶음을 만드는 데 쓰는 상태. 연결 후보 생성기와 프롬프트도 함께 쓴다."""

    findings: dict[str, Finding]
    unit_of: dict[str, str | None]
    edges: dict[str, set[str]]
    order: dict[str, tuple] = field(default_factory=dict)
    # 호출 관계를 따라가는 깊이의 상한. None이면 끝까지 따라간다.
    depth: int | None = None
    # 검토 단위 → 대상 바이너리의 해시.
    binary_of: dict[str, str] = field(default_factory=dict)
    _reach: dict[str, frozenset[str]] = field(default_factory=dict)
    _incoming: dict[str, set[str]] | None = None

    def reach(self, unit_id: str) -> frozenset[str]:
        """단위 하나에서 호출 그래프로 도달하는 단위들. 자신을 포함한다."""
        cached = self._reach.get(unit_id)
        if cached is None:
            cached = self._reach[unit_id] = frozenset(self.reach_all([unit_id]))
        return cached

    def reach_all(self, roots: list[str]) -> set[str]:
        return reachable(roots, self.edges, self.depth)

    def reached_from(self, unit_id: str) -> set[str]:
        """이 단위에 상한 안의 걸음으로 닿는 단위들 (호출하는 쪽으로 거슬러 올라간다)."""
        if self._incoming is None:
            incoming: dict[str, set[str]] = {}
            for caller, callees in self.edges.items():
                for callee in callees:
                    incoming.setdefault(callee, set()).add(caller)
            self._incoming = incoming
        return reachable([unit_id], self._incoming, self.depth)


def reachable(roots: list[str], edges: dict[str, set[str]], depth: int | None = None) -> set[str]:
    """호출 관계를 따라 도달하는 단위들. `depth`는 따라가는 걸음 수의 상한이다.

    상한 없이 따라가면 큰 대상에서는 어느 진입점에서 출발해도 거의 모든 코드에 닿는다. 그러면
    묶음이 흐름을 나타내지 못하고 같은 발견이 수십 번 실린다.
    """
    seen = set(roots)
    frontier = list(roots)
    steps = 0
    while frontier and (depth is None or steps < depth):
        steps += 1
        following = []
        for unit in frontier:
            for callee in edges.get(unit, ()):
                if callee not in seen:
                    seen.add(callee)
                    following.append(callee)
        frontier = following
    return seen


def load_input(project: Project) -> BundleInput:
    """등록된 발견과, 발견이 속한 검토 단위, 호출 관계를 읽는다."""
    store = project.store
    findings = {
        f.id: f
        for f in store.list_findings()
        if f.status is FindingStatus.REGISTERED and f.kind in BUNDLED_KINDS
    }
    by_address: dict[tuple[str, int, str], str] = {}
    by_file: dict[str, list[tuple[int, int, str]]] = {}
    binary_of: dict[str, str] = {}
    paths = {f.location[0].bundle_path for f in findings.values()}
    rows = store.query(
        "SELECT unit_id, json_extract(data, '$.native.binary_sha256') AS sha, "
        "json_extract(data, '$.native.virtual_address') AS va, "
        "json_extract(data, '$.bundle_path') AS bundle_path, "
        "json_extract(data, '$.line_start') AS line_start, "
        "json_extract(data, '$.line_end') AS line_end FROM units ORDER BY unit_id"
    )
    for row in rows:
        binary_of[row["unit_id"]] = row["sha"] or ""
        if row["bundle_path"] not in paths:
            continue
        by_address.setdefault((row["sha"], row["va"], row["bundle_path"]), row["unit_id"])
        by_file.setdefault(row["bundle_path"], []).append(
            (row["line_start"], row["line_end"], row["unit_id"])
        )

    unit_of: dict[str, str | None] = {}
    order: dict[str, tuple] = {}
    for finding in findings.values():
        location = finding.location[0]
        native = location.native
        unit_id = None
        if native is not None:
            unit_id = by_address.get(
                (native.binary_sha256, native.virtual_address, location.bundle_path)
            )
        if unit_id is None:
            # 주소로 찾지 못하면 그 줄을 담은 가장 좁은 단위를 고른다.
            holders = [
                (end - start, unit)
                for start, end, unit in by_file.get(location.bundle_path, [])
                if start <= location.line_start and location.line_end <= end
            ]
            unit_id = min(holders)[1] if holders else None
        unit_of[finding.id] = unit_id
        # 대상 바이너리, 주소, 줄의 순서. `미배정` 묶음이 주소가 가까운 것끼리 모이게 한다.
        order[finding.id] = (
            (native.binary_sha256 or "") if native else "",
            native.virtual_address if native else 0,
            location.bundle_path,
            location.line_start,
            finding.id,
        )
    depth = project.config.escalate.reach_depth
    return BundleInput(findings, unit_of, load_edges(project), order, depth, binary_of)


def load_roots(project: Project) -> list[dict]:
    """진입점 후보를 묶음의 뿌리로 쓸 순서로 늘어놓는다 (ESC-29)."""
    roots = []
    for candidate in project.store.list_entry_candidates():
        roots.append(
            {
                "unit_id": candidate.unit_id,
                "binary_id": candidate.binary_id,
                "symbol": candidate.symbol,
                "group": candidate.group,
                "kinds": list(candidate.kinds),
                "routes": list(candidate.routes),
            }
        )
    roots.sort(key=lambda root: (GROUPS.index(root["group"]), root["binary_id"], root["unit_id"]))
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
    """발견이 몇 건뿐인 묶음을 차례대로 모아 한 작업으로 만든다.

    진입점 후보마다 작업을 따로 두면 후보가 수천 개인 대상에서는 작업도 수천 개가 된다. 같은
    무리 안에서 가까운 것부터 상한까지 모은다. 모든 발견은 그대로 남는다. 모은 묶음에는 뿌리를
    하나만 적지 않고 든 뿌리를 모두 적는다.
    """
    packed: list[Bundle] = []
    group: list[Bundle] = []
    members: list[str] = []

    def close() -> None:
        if len(group) == 1:
            packed.append(group[0])
        elif group:
            first = group[0]
            roots = [bundle.root for bundle in group if bundle.root is not None]
            packed.append(
                Bundle(
                    f"{first.key}+{len(group) - 1}",
                    f"{first.label} 외 진입점 후보 {len(group) - 1}개",
                    tuple(members),
                    root={"merged": roots} if roots else None,
                    group=first.group,
                )
            )

    for bundle in bundles:
        if group and (
            bundle.group != group[0].group or len(members) + len(bundle.finding_ids) > limit
        ):
            close()
            group, members = [], []
        group.append(bundle)
        members += list(bundle.finding_ids)
    close()
    return packed


def tier_rank(data: BundleInput, bundle: Bundle) -> int:
    """ESC-29: `직접 치명` 갈래의 발견이 든 묶음이 먼저이다."""
    direct = any(data.findings[fid].tier is Tier.DIRECT for fid in bundle.finding_ids)
    return 0 if direct else 1


def allocation_key(data: BundleInput, bundle: Bundle) -> tuple:
    """ESC-29: 묶음을 할당하는 순서. 순서만 정하고 평가할 대상은 줄이지 않는다."""
    return (tier_rank(data, bundle), GROUPS.index(bundle.group), bundle.key)


def build_bundles(project: Project, data: BundleInput | None = None) -> list[Bundle]:
    """모든 발견을 하나의 묶음에 넣는다. 돌려주는 순서가 할당하는 순서이다 (ESC-29)."""
    data = data or load_input(project)
    limit = project.config.escalate.bundle_max_findings
    findings = data.findings

    # 발견이 든 단위에서 거슬러 올라가, 그 단위에 닿는 진입점 후보를 찾는다. 후보마다 앞으로
    # 따라가는 것과 결과가 같고, 후보가 수만 개여도 발견이 든 단위의 수만큼만 따라간다.
    roots = load_roots(project)
    root_index = {root["unit_id"]: index for index, root in enumerate(roots)}
    by_root: dict[int, list[str]] = {}
    unreached: list[str] = []
    callers_of: dict[str, set[str]] = {}
    for fid in sorted(findings, key=data.order.__getitem__):
        unit = data.unit_of.get(fid)
        if unit is None:
            unreached.append(fid)
            continue
        callers = callers_of.get(unit)
        if callers is None:
            callers = callers_of[unit] = data.reached_from(unit)
        owners = [root_index[u] for u in callers if u in root_index]
        if not owners:
            unreached.append(fid)
            continue
        # 공용 코드의 발견은 순서가 가장 앞선 뿌리의 묶음에만 싣는다.
        by_root.setdefault(min(owners), []).append(fid)

    small: list[Bundle] = []
    for index in sorted(by_root):
        root = roots[index]
        kinds = ", ".join(root["kinds"])
        small += _pieces(
            f"entry:{root['unit_id']}",
            f"진입점 후보 {root['symbol']} ({root['group']}; {kinds})",
            by_root[index],
            limit,
            root=root,
            group=root["group"],
        )
    bundles = pack_small(small, limit)
    if unreached:
        bundles += _pieces(UNASSIGNED, UNASSIGNED, unreached, limit)

    # ESC-15: 호출 관계 밖에서 값이 넘어가는 능력의 프리미티브는, 그 능력을 전제로 받는 발견이
    # 든 다른 묶음에도 싣는다. 다른 대상 바이너리의 묶음도 마찬가지이다.
    crossing: dict[str, list[str]] = {}
    for fid in sorted(findings):
        capability = findings[fid].capability
        if capability is not None and capability.tag in TRANSFER_TAGS:
            crossing.setdefault(capability.tag, []).append(fid)
    result = []
    for bundle in bundles:
        wanted = {
            findings[fid].precondition.tag
            for fid in bundle.finding_ids
            if findings[fid].precondition is not None
        }
        members = set(bundle.finding_ids)
        bridges = [
            fid
            for tag in sorted(wanted & set(crossing))
            for fid in crossing[tag]
            if fid not in members
        ]
        bridges = list(dict.fromkeys(bridges))
        result.append(
            Bundle(
                bundle.key,
                bundle.label,
                bundle.finding_ids,
                tuple(bridges[:BRIDGE_MAX]),
                bundle.root,
                bundle.group,
                max(0, len(bridges) - BRIDGE_MAX),
            )
        )
    return sorted(result, key=lambda bundle: allocation_key(data, bundle))


def plan_stats(bundles: list[Bundle]) -> dict:
    """ESC-28: 묶음의 수, 발견 하나가 실린 평균 횟수, 싣지 못한 넘겨 싣기의 수."""
    slots = sum(len(b.finding_ids) + len(b.bridge_ids) for b in bundles)
    distinct = len({fid for b in bundles for fid in (*b.finding_ids, *b.bridge_ids)})
    return {
        "bundles": len(bundles),
        "findings": distinct,
        "slots": slots,
        "average_repeat": round(slots / distinct, 2) if distinct else 0.0,
        "unassigned": sum(1 for b in bundles if b.key.startswith(UNASSIGNED)),
        "bridges_dropped": sum(b.bridges_dropped for b in bundles),
        "by_group": {
            group: sum(1 for b in bundles if b.group == group and b.root is not None)
            for group in GROUPS
        },
    }
