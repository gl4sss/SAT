"""진입 경로 추적의 기계적 단계 (SRF-08).

조건부 체인에 남은 호출자 가정마다, 그 함수가 대상 바이너리 안에서 어디서 불리는지를 호출
관계에서 거슬러 올라가 본다. 모델을 부르지 않고, 상태 저장소를 고치지 않으며, 체인의 상태를
바꾸지 않는다. 결과는 다음 셋을 가리는 재료이다.

- 대상 안에 호출자가 아예 없어, 밖의 호출자(호출자 문맥이나 통제 인자 명세)가 있어야 하는 가정
- 그 함수가 스스로 외부의 값을 읽어, 그 입력을 누가 정하는지만 남은 가정
- 가까운 호출자 쪽에 외부의 값을 읽는 함수가 있어, 원문으로 따라가 볼 경로가 있는 가정

여기서 나온 경로는 후보이다. 함수 사이의 관계만 보며, 값이 실제로 그 경로를 따라 가정의 자리까지
전달되는지는 보지 않는다. 가정을 푸는 것은 원문을 확인한 워커나 사용자의 통제 인자 명세이다.

거슬러 올라갈 때 따르는 관계는 넷이다.

- `호출`: 호출 그래프의 직접 호출. 연결용 함수는 추출할 때 가리키는 함수로 접혀 있다.
- `표의 칸`: 함수의 주소가 함수 포인터 표(데이터 단위)에 실려 있다.
- `표를 참조`: 함수가 그 표를 참조한다. 표의 칸을 부르는 쪽일 수 있다.
- `주소를 가져감`: 함수가 다른 함수의 주소를 값으로 쓴다. 콜백으로 등록하는 쪽일 수 있다.

칸이 많은 표는 건너지 않는다. 누가 어느 칸을 부르는지 정적으로 알 수 없고, 건너면 표에 실린
함수가 모두 한 덩어리가 되어 경로의 뜻이 없어진다. 건너지 않은 표는 결과에 적는다. 간접 호출의
대상은 보이지 않으므로, 끊긴 곳이 곧 호출이 없다는 뜻은 아니다.
"""

from __future__ import annotations

import bisect
import json
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field

from sat.escalate.control import normalize_function
from sat.extract.entrypoints import (
    KIND_EXPORT,
    KIND_INIT,
    KIND_INPUT,
    KIND_JNI,
    KIND_JNI_TABLE,
    KIND_MAIN,
)
from sat.models.records import Chain, ChainStatus, EntryCandidate, UnitKind
from sat.project import EVIDENCE_DIR, Project

HOP_CALL = "호출"
HOP_SLOT = "표의 칸"
HOP_TABLE_REF = "표를 참조"
HOP_ADDRESS = "주소를 가져감"

VERDICT_NOT_FOUND = "함수를 찾지 못함"
VERDICT_SELF = "스스로 외부의 값을 읽는다"
VERDICT_NO_CALLER = "대상 안에 호출자가 없다"
VERDICT_NEAR = "가까이에 외부의 값을 읽는 함수가 있다"
VERDICT_BROKEN = "외부의 값을 읽는 함수에 닿지 않는다"
VERDICT_PARTIAL = "정한 범위 안에서 찾지 못했다"
VERDICTS = (
    VERDICT_SELF,
    VERDICT_NEAR,
    VERDICT_NO_CALLER,
    VERDICT_BROKEN,
    VERDICT_PARTIAL,
    VERDICT_NOT_FOUND,
)

# 밖에서 부르는 진입점의 종류. 콜백은 `주소를 가져감`과 표로, 입력을 읽는 함수는 따로 다룬다.
ENTRY_KINDS = (KIND_EXPORT, KIND_JNI, KIND_JNI_TABLE, KIND_MAIN, KIND_INIT)
# 대상 밖에서 이름으로 부를 수 있는 종류.
_NAMED_OUTSIDE = (KIND_EXPORT, KIND_JNI, KIND_JNI_TABLE, KIND_MAIN)

FLAG_THUNK = "thunk"


@dataclass(frozen=True)
class Limits:
    """추적의 범위. 넘으면 결과에 다 보지 못했다고 적는다."""

    up: int = 6  # 호출자 쪽으로 거슬러 올라가는 걸음 수
    down: int = 2  # 만난 호출자에서 입력을 읽는 함수까지 내려가는 걸음 수
    max_nodes: int = 20000  # 가정 하나에서 보는 단위의 수
    table_slots: int = 64  # 이보다 칸이 많은 표는 건너지 않는다
    paths: int = 5  # 종류마다 적는 경로의 수


@dataclass
class Graph:
    """거슬러 올라갈 때 쓰는 관계. 단위 ID로 적는다."""

    symbols: dict[str, str] = field(default_factory=dict)
    tables: set[str] = field(default_factory=set)
    callers: dict[str, list[str]] = field(default_factory=dict)
    callees: dict[str, list[str]] = field(default_factory=dict)
    # 함수 → 그 함수의 주소를 값으로 쓰는 함수.
    takers: dict[str, list[str]] = field(default_factory=dict)
    entries: dict[str, EntryCandidate] = field(default_factory=dict)

    def name(self, unit_id: str) -> str:
        return self.symbols.get(unit_id, unit_id)

    def slots(self, table: str) -> int:
        return len(self.callees.get(table, ()))

    def is_source(self, unit_id: str) -> bool:
        entry = self.entries.get(unit_id)
        return entry is not None and KIND_INPUT in entry.kinds


def _ranges(rows) -> dict[str, tuple[list[int], list[tuple[int, int, str]]]]:
    """대상의 해시 → (시작 주소의 목록, (시작, 끝, 단위 ID)의 목록). 주소로 함수를 찾는 데 쓴다."""
    by_sha: dict[str, list[tuple[int, int, str]]] = defaultdict(list)
    for row in rows:
        if row["kind"] == UnitKind.NATIVE_FUNCTION and row["va"] is not None and row["size"]:
            by_sha[row["sha"]].append((row["va"], row["va"] + row["size"], row["unit_id"]))
    result = {}
    for sha, items in by_sha.items():
        items.sort()
        result[sha] = ([start for start, _, _ in items], items)
    return result


def _address_takers(project: Project, rows) -> dict[str, list[str]]:
    """함수 → 그 주소를 값으로 쓰는 함수. 보조 인덱스의 `address_taken.tsv`에서 읽는다.

    참조한 주소가 어느 함수의 범위에 드는지로 가린다. 데이터 영역의 칸에서 참조한 것은 표의
    관계로 이미 호출 그래프에 있으므로 여기서는 버려진다. 연결용 함수가 참조한 것도 뺀다.
    """
    from sat.extract.entrypoints import _tsv
    from sat.extract.native import LIBRARIES_JSON

    evidence = project.directory / EVIDENCE_DIR
    path = evidence / LIBRARIES_JSON
    libraries = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []
    ranges = _ranges(rows)
    unit_at = {
        (row["sha"], row["va"]): row["unit_id"]
        for row in rows
        if row["kind"] == UnitKind.NATIVE_FUNCTION
    }
    thunks = {row["unit_id"] for row in rows if FLAG_THUNK in json.loads(row["flags"] or "[]")}
    takers: dict[str, set[str]] = defaultdict(set)
    for lib in sorted(libraries, key=lambda item: item["container_path"]):
        sha = lib["sha256"]
        starts, items = ranges.get(sha, ([], []))
        table = evidence / lib["directory"] / "index" / "address_taken.tsv"
        for cells in _tsv(table):
            target = unit_at.get((sha, cells[0]))
            if target is None or not cells[2]:
                continue
            for text in cells[2].split():
                address = int(text, 16)
                at = bisect.bisect_right(starts, address) - 1
                if at < 0 or not items[at][0] <= address < items[at][1]:
                    continue
                taker = items[at][2]
                if taker != target and taker not in thunks:
                    takers[target].add(taker)
    return {target: sorted(found) for target, found in takers.items()}


def load_graph(project: Project) -> Graph:
    """상태 저장소와 보조 인덱스에서 관계를 읽는다. 저장소를 고치지 않는다."""
    store = project.store
    rows = store.query(
        "SELECT unit_id, json_extract(data, '$.symbol') AS symbol, "
        "json_extract(data, '$.kind') AS kind, "
        "json_extract(data, '$.flags') AS flags, "
        "json_extract(data, '$.native.binary_sha256') AS sha, "
        "json_extract(data, '$.native.virtual_address') AS va, "
        "json_extract(data, '$.native.size') AS size FROM units ORDER BY unit_id"
    )
    graph = Graph()
    for row in rows:
        graph.symbols[row["unit_id"]] = row["symbol"]
        if row["kind"] == UnitKind.DATA:
            graph.tables.add(row["unit_id"])
    callers: dict[str, list[str]] = defaultdict(list)
    callees: dict[str, list[str]] = defaultdict(list)
    for row in store.query("SELECT caller, callee FROM call_edges ORDER BY caller, callee"):
        callees[row["caller"]].append(row["callee"])
        callers[row["callee"]].append(row["caller"])
    graph.callees = dict(callees)
    graph.callers = {callee: sorted(found) for callee, found in callers.items()}
    graph.takers = _address_takers(project, rows)
    graph.entries = {entry.unit_id: entry for entry in store.list_entry_candidates()}
    return graph


def _near_sources(graph: Graph, limits: Limits) -> dict[str, list[tuple[str, int, str | None]]]:
    """함수 → 그 함수에서 `limits.down`걸음 안에 닿는 (입력을 읽는 함수, 걸음 수, 다음 함수).

    입력을 읽는 함수에서 직접 호출만 거슬러 올라가 만든다. 표와 주소 참조는 넣지 않는다. 그런
    관계는 호출하는 쪽이 정해지지 않아, 내려가는 경로로 쓰면 닿지 않는 것을 닿는다고 적게 된다.
    """
    near: dict[str, list[tuple[str, int, str | None]]] = defaultdict(list)
    sources = sorted(unit for unit in graph.entries if graph.is_source(unit))
    for source in sources:
        seen = {source: (0, None)}
        queue = deque([source])
        while queue:
            unit = queue.popleft()
            distance = seen[unit][0]
            near[unit].append((source, distance, seen[unit][1]))
            if distance >= limits.down:
                continue
            for caller in graph.callers.get(unit, ()):
                if caller not in seen and caller not in graph.tables:
                    seen[caller] = (distance + 1, unit)
                    queue.append(caller)
    return near


def _path(parents: dict[str, tuple[str | None, str | None]], graph: Graph, unit: str) -> list[dict]:
    """가정의 함수에서 `unit`까지 거슬러 올라간 경로. 앞이 가정의 함수이다."""
    steps = []
    while unit is not None:
        child, hop = parents[unit]
        steps.append((unit, hop))
        unit = child
    steps.reverse()
    return [
        {"unit_id": unit, "symbol": graph.name(unit), "hop": hop}  # hop: 앞의 함수와의 관계
        for unit, hop in steps
    ]


def _down_path(near, graph: Graph, unit: str, source: str) -> list[dict]:
    """`unit`에서 입력을 읽는 함수까지 직접 호출로 내려가는 경로. `unit`은 넣지 않는다."""
    steps = []
    while unit != source:
        unit = next(nxt for found, _, nxt in near[unit] if found == source)
        steps.append({"unit_id": unit, "symbol": graph.name(unit), "hop": HOP_CALL})
    return steps


def _entry_note(entry: EntryCandidate | None) -> dict | None:
    if entry is None:
        return None
    return {
        "kinds": list(entry.kinds),
        "group": entry.group,
        "routes": list(entry.routes),
        "evidence": list(entry.evidence),
    }


def trace_function(graph: Graph, start: str, limits: Limits, near=None) -> dict:
    """함수 하나에서 호출자 쪽으로 거슬러 올라간 결과. 결정적이다."""
    if near is None:
        near = _near_sources(graph, limits)
    # 단위 → (가정의 함수 쪽으로 한 걸음 앞의 단위, 그 사이의 관계). 너비 우선이라 가장 짧다.
    parents: dict[str, tuple[str | None, str | None]] = {start: (None, None)}
    distance = {start: 0}
    queue = deque([start])
    order: list[str] = []
    big_tables: list[dict] = []
    truncated = False
    depth_limited = False

    def predecessors(unit: str):
        if unit in graph.tables:
            for caller in graph.callers.get(unit, ()):
                yield caller, HOP_TABLE_REF
            return
        for caller in graph.callers.get(unit, ()):
            if caller not in graph.tables:
                yield caller, HOP_CALL
            elif graph.slots(caller) > limits.table_slots:
                big_tables.append(
                    {
                        "table": graph.name(caller),
                        "unit_id": caller,
                        "slots": graph.slots(caller),
                        "holds": graph.name(unit),
                        "distance": distance[unit],
                    }
                )
            else:
                yield caller, HOP_SLOT
        for taker in graph.takers.get(unit, ()):
            yield taker, HOP_ADDRESS

    while queue:
        unit = queue.popleft()
        order.append(unit)
        found = list(predecessors(unit))
        if distance[unit] >= limits.up:
            depth_limited = depth_limited or any(p not in parents for p, _ in found)
            continue
        for previous, hop in found:
            if previous in parents:
                continue
            if len(parents) >= limits.max_nodes:
                truncated = True
                break
            parents[previous] = (unit, hop)
            distance[previous] = distance[unit] + 1
            queue.append(previous)

    functions = [unit for unit in order if unit not in graph.tables]
    by_distance = Counter(distance[unit] for unit in functions)

    # 입력을 읽는 함수: 만난 함수마다 그 아래 가까이에 있는 것. 함수마다 가장 짧은 것 하나.
    best: dict[str, tuple[int, int, str]] = {}
    for unit in functions:
        for source, down, _ in near.get(unit, ()):
            key = (distance[unit] + down, distance[unit], unit)
            if source not in best or key < best[source]:
                best[source] = key
    sources = []
    for source, (total, up, via) in sorted(best.items(), key=lambda item: (item[1], item[0])):
        entry = graph.entries[source]
        sources.append(
            {
                "unit_id": source,
                "symbol": graph.name(source),
                "routes": list(entry.routes),
                "evidence": list(entry.evidence),
                "up": up,
                "down": total - up,
                "up_path": _path(parents, graph, via),
                "down_path": _down_path(near, graph, via, source),
            }
        )

    # 밖에서 부르는 진입점: 만난 함수 가운데 내보낸 함수, JNI 함수, 초기화 함수.
    entries: dict[str, dict] = {}
    for kind in ENTRY_KINDS:
        hits = [
            unit
            for unit in functions
            if unit != start and unit in graph.entries and kind in graph.entries[unit].kinds
        ]
        if hits:
            hits.sort(key=lambda unit: (distance[unit], unit))
            entries[kind] = {
                "count": len(hits),
                "nearest": [
                    {
                        "unit_id": unit,
                        "symbol": graph.name(unit),
                        "distance": distance[unit],
                        "path": _path(parents, graph, unit),
                    }
                    for unit in hits[: limits.paths]
                ],
            }

    first = [hop for _, hop in predecessors(start)]
    big_tables = list({item["unit_id"] + item["holds"]: item for item in big_tables}.values())
    big_tables.sort(key=lambda item: (item["distance"], item["unit_id"], item["holds"]))
    own = graph.entries.get(start)
    incomplete = truncated or depth_limited

    if graph.is_source(start):
        verdict = VERDICT_SELF
        routes = ", ".join(own.routes) or "경로 미상"
        reason = f"이 함수가 외부의 값을 읽는다({routes}). 그 입력을 누가 정하는지가 남는다"
    elif not first and not any(item["distance"] == 0 for item in big_tables):
        verdict = VERDICT_NO_CALLER
        named = own is not None and any(kind in own.kinds for kind in _NAMED_OUTSIDE)
        if named:
            reason = (
                "대상 안에는 이 함수를 부르거나 주소를 쓰는 곳이 없다. 밖에서 이름으로만 부를 수 "
                "있다. 호출자 문맥이나 통제 인자 명세가 있어야 풀린다"
            )
        else:
            reason = (
                "대상 안에는 이 함수를 부르거나 주소를 쓰는 곳이 없고 내보낸 함수도 아니다. "
                "쓰이지 않는 코드이거나, 정적으로 보이지 않는 방법으로 불린다"
            )
    elif sources:
        verdict = VERDICT_NEAR
        nearest = sources[0]
        reason = (
            f"{nearest['up']}걸음 위의 호출자에서 {nearest['down']}걸음 아래에 "
            f"`{nearest['symbol']}`이 있다. 값이 이 경로로 전달되는지는 확인하지 않았다"
        )
    elif incomplete:
        verdict = VERDICT_PARTIAL
        limit = f"단위 {limits.max_nodes}개의 상한" if truncated else f"{limits.up}걸음의 상한"
        reason = f"{limit}에 걸려 호출자를 다 보지 못했다. 본 범위에는 입력을 읽는 함수가 없다"
    else:
        verdict = VERDICT_BROKEN
        reason = "보이는 호출자를 끝까지 따라갔으나 입력을 읽는 함수가 없다"
        if big_tables:
            reason += ". 칸이 많은 표에 실린 함수가 있어 간접 호출로 이어질 수 있다"
        elif entries:
            reason += ". 밖에서 부르는 진입점에서 끝난다"

    return {
        "unit_id": start,
        "symbol": graph.name(start),
        "verdict": verdict,
        "reason": reason,
        "self": _entry_note(own),
        "callers": dict(Counter(first)),
        "explored": {
            "functions": len(functions),
            "tables": len(order) - len(functions),
            "by_distance": [by_distance[d] for d in range(max(by_distance) + 1)],
            "truncated": truncated,
            "depth_limited": depth_limited,
        },
        "sources": {"count": len(sources), "nearest": sources[: limits.paths]},
        "entries": entries,
        "big_tables": {
            "tables": len({item["unit_id"] for item in big_tables}),
            "functions": len({item["holds"] for item in big_tables}),
            "nearest": big_tables[: limits.paths],
        },
    }


class FunctionIndex:
    """가정에 적힌 함수 이름이나 주소를 단위로 푼다."""

    def __init__(self, project: Project) -> None:
        self.by_name: dict[str, list[str]] = defaultdict(list)
        self.by_address: dict[int, list[str]] = defaultdict(list)
        rows = project.store.query(
            "SELECT unit_id, json_extract(data, '$.symbol') AS symbol, "
            "json_extract(data, '$.flags') AS flags, "
            "json_extract(data, '$.native.virtual_address') AS va FROM units "
            "WHERE json_extract(data, '$.kind') = ? ORDER BY unit_id",
            [UnitKind.NATIVE_FUNCTION],
        )
        thunks: dict[str, list[str]] = defaultdict(list)
        for row in rows:
            name = normalize_function(row["symbol"].split("@", 1)[0])
            # 연결용 함수는 가리키는 함수와 이름이 같다(`.name`). 가리키는 함수가 있으면 그쪽이다.
            if FLAG_THUNK in json.loads(row["flags"] or "[]"):
                thunks[name].append(row["unit_id"])
            else:
                self.by_name[name].append(row["unit_id"])
            if row["va"] is not None:
                self.by_address[row["va"]].append(row["unit_id"])
        for name, found in thunks.items():
            if name not in self.by_name:
                self.by_name[name] = found

    def find(self, wanted: str) -> tuple[str | None, str | None]:
        """(단위 ID, 찾지 못한 사유)."""
        wanted = wanted.strip().strip("`")
        if wanted.lower().startswith("0x"):
            try:
                found = self.by_address.get(int(wanted, 16), [])
            except ValueError:
                return None, f"함수의 주소를 읽을 수 없다: {wanted}"
        else:
            found = self.by_name.get(normalize_function(wanted.split("@", 1)[0]), [])
        if not found:
            return None, f"그런 함수가 없다: {wanted}"
        if len(found) > 1:
            return None, f"이름이 `{wanted}`인 함수가 {len(found)}개 있다. 주소로 적어야 가린다"
        return found[0], None


def select_chains(project: Project, chain_ids: list[str] | None = None) -> list[Chain]:
    """추적할 체인. 지정하지 않으면 조건부 체인 모두이다."""
    store = project.store
    if chain_ids:
        chains = []
        for chain_id in chain_ids:
            chain = store.get_chain(chain_id)
            if chain is None:
                raise KeyError(chain_id)
            chains.append(chain)
        return chains
    return store.list_chains(ChainStatus.CONDITIONAL)


def trace_chains(
    project: Project, chains: list[Chain], limits: Limits | None = None, graph: Graph | None = None
) -> dict:
    """체인마다 풀리지 않은 호출자 가정의 함수를 추적한다. 저장소를 고치지 않는다."""
    limits = limits or Limits()
    graph = graph or load_graph(project)
    index = FunctionIndex(project)
    near = _near_sources(graph, limits)
    cache: dict[str, dict] = {}
    verdicts: Counter[str] = Counter()
    results = []
    for chain in chains:
        items = []
        for number, assumption in enumerate(chain.caller_assumptions, start=1):
            if assumption.resolved:
                continue
            unit_id, problem = index.find(assumption.function)
            if unit_id is None:
                trace = {"verdict": VERDICT_NOT_FOUND, "reason": problem}
            else:
                if unit_id not in cache:
                    cache[unit_id] = trace_function(graph, unit_id, limits, near)
                trace = cache[unit_id]
            verdicts[trace["verdict"]] += 1
            items.append(
                {
                    "number": number,
                    "kind": str(assumption.kind),
                    "function": assumption.function,
                    "position": assumption.position,
                    "extent": assumption.extent,
                    "trace": trace,
                }
            )
        results.append(
            {
                "chain_id": chain.id,
                "status": str(chain.status),
                "likelihood": str(chain.likelihood.grade),
                "impact": str(chain.impact.grade),
                "attacker_standing": (
                    None if chain.attacker_standing is None else str(chain.attacker_standing)
                ),
                "controller": None if chain.controller is None else chain.controller.who,
                "hypothesis": chain.hypothesis,
                "assumptions": items,
            }
        )
    return {
        "limits": {
            "up": limits.up,
            "down": limits.down,
            "max_nodes": limits.max_nodes,
            "table_slots": limits.table_slots,
            "paths": limits.paths,
        },
        "input_functions": sum(1 for unit in graph.entries if graph.is_source(unit)),
        "chains": results,
        "verdicts": {verdict: verdicts[verdict] for verdict in VERDICTS if verdicts[verdict]},
    }


def _arrow(path: list[dict]) -> str:
    """경로 한 줄. 관계가 직접 호출이 아니면 화살표에 적는다."""
    parts = []
    for step in path:
        if parts:
            hop = step["hop"]
            parts.append(" ← " if hop == HOP_CALL else f" ←({hop}) ")
        parts.append(step["symbol"].split("@", 1)[0])
    return "".join(parts)


def describe(result: dict, *, detail: bool = False) -> list[str]:
    """사람이 읽는 요약."""
    lines = []
    for chain in result["chains"]:
        standing = f" | {chain['attacker_standing']}" if chain["attacker_standing"] else ""
        lines.append(
            f"[{chain['chain_id']}] {chain['status']} | 발생 가능성 {chain['likelihood']} | "
            f"영향 {chain['impact']}{standing}"
        )
        lines.append(f"  가설: {chain['hypothesis']}")
        if not chain["assumptions"]:
            who = chain["controller"] or "적혀 있지 않음"
            lines.append(f"  풀리지 않은 호출자 가정이 없다 (출발 값을 정하는 쪽: {who})")
        shown_for: dict[str, int] = {}
        for item in chain["assumptions"]:
            trace = item["trace"]
            lines.append(
                f"  가정 {item['number']} [{item['kind']}] {item['function']}의 {item['position']}"
            )
            lines.append(f"    판정: {trace['verdict']}. {trace['reason']}")
            if "explored" not in trace:
                continue
            if trace["unit_id"] in shown_for:
                lines.append(f"    가정 {shown_for[trace['unit_id']]}과 같은 함수이다")
                continue
            shown_for[trace["unit_id"]] = item["number"]
            explored = trace["explored"]
            callers = ", ".join(f"{hop} {n}" for hop, n in sorted(trace["callers"].items()))
            layers = " ".join(str(n) for n in explored["by_distance"][1:])
            lines.append(
                f"    호출자: {callers or '없음'} | 본 함수 {explored['functions']}개"
                + (f" (걸음마다 {layers})" if layers else "")
            )
            for kind, found in trace["entries"].items():
                names = ", ".join(
                    f"{hit['symbol'].split('@', 1)[0]}({hit['distance']}걸음)"
                    for hit in found["nearest"]
                )
                lines.append(f"    {kind} {found['count']}개: {names}")
            big = trace["big_tables"]
            if big["tables"]:
                names = ", ".join(
                    f"{hit['holds'].split('@', 1)[0]}({hit['distance']}걸음, "
                    f"{hit['table']}의 칸 {hit['slots']}개 가운데)"
                    for hit in big["nearest"]
                )
                lines.append(
                    f"    칸이 많아 건너지 않은 표 {big['tables']}개에 함수 {big['functions']}개가 "
                    f"실려 있다: {names}"
                )
            shown = trace["sources"]["nearest"] if detail else trace["sources"]["nearest"][:1]
            if trace["sources"]["count"]:
                lines.append(f"    입력을 읽는 함수 {trace['sources']['count']}개")
            for source in shown:
                reads = "; ".join(source["evidence"])
                lines.append(
                    f"      {source['symbol'].split('@', 1)[0]} [{', '.join(source['routes'])}] "
                    f"{reads} (위로 {source['up']}, 아래로 {source['down']})"
                )
                lines.append(f"        위로: {_arrow(source['up_path'])}")
                if source["down_path"]:
                    down = " → ".join(s["symbol"].split("@", 1)[0] for s in source["down_path"])
                    lines.append(f"        아래로: → {down}")
    if result["verdicts"]:
        total = sum(result["verdicts"].values())
        lines.append("")
        lines.append(
            f"가정 {total}건의 판정 (대상 안의 입력을 읽는 함수 {result['input_functions']}개)"
        )
        for verdict, count in result["verdicts"].items():
            lines.append(f"  {verdict}: {count}건")
    lines.append(
        "경로는 후보이다. 함수 사이의 관계만 보았고, 값이 그 경로로 전달되는지는 보지 않았다."
    )
    return lines
