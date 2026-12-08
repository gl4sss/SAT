"""호출 목록과 호출 그래프 (EXT-16).

두 가지를 만든다.

- 호출 그래프: 단위 사이의 호출 관계. 디컴파일러가 낸 호출 목록(보조 인덱스의
  `functions.jsonl`)에서 만든다. 직접 호출, 가져온 함수의 호출, 간접 호출을 구분한다.
  연결용 함수(thunk, PLT 항목)는 그것이 가리키는 대상으로 접는다. 함수 포인터 표를 거치는
  호출은 디컴파일러의 참조에 없으므로, 표를 참조하는 함수 → 표의 데이터 단위 → 표가 가리키는
  함수로 잇는다. 한 프로젝트의 대상 바이너리 사이는 가져온 심볼과 내보낸 심볼의 이름으로
  잇는다. 꼬리 호출도 호출로 센다. 간접 호출은 대상을 알 수 없으므로 수만 센다.
  검토 순서(REV-23), 묶음 구성(ESC-14), 경계 코드 선정(SCP-12)에 쓴다.
- 호출 목록: 워커가 적어 낸 호출 목록과 대조하는 데 쓴다 (REV-22). 워커가 보는 원문과
  표기가 같아야 하므로 의사코드 단위는 의사코드에서 뽑는다. 디스어셈블리 대체 단위는
  디컴파일러가 적은 호출 대상의 이름을 쓴다. 데이터 단위에는 호출이 없다.

LLM을 쓰지 않으며, 같은 입력에서는 항상 같은 결과를 낸다.
"""

from __future__ import annotations

import bisect
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from sat.models.records import Scope, SourceKind, UnitKind
from sat.project import EVIDENCE_DIR, Project

_C_CALL = re.compile(r"(?<![\w.>$])([A-Za-z_$?@][\w$?@.:~]*)\s*\(")
_C_KEYWORDS = frozenset(
    "if while for switch return sizeof do else case goto break continue "
    "__int8 __int16 __int32 __int64 unsigned signed int char void float double bool "
    "LOBYTE HIBYTE LOWORD HIWORD LODWORD HIDWORD BYTE1 BYTE2 BYTE3 COERCE_FLOAT".split()
)
# 호출처럼 적히지만 호출이 아닌 이름. 디컴파일러는 값의 한 조각(`DWORD1(x)`, `SHIDWORD(x)`),
# 넘침과 회전(`__OFSUB__`, `__ROR4__`), 명령 하나(`__ldaxr`, `_ReadStatusReg`), 벡터 연산
# (`vmul_n_f32`), 가변 인자(`va_arg`), 풀지 못한 분기(`JUMPOUT`)를 함수 호출의 꼴로 적는다.
_PSEUDO_CALL = re.compile(
    r"""^(?:
        S?(?:BYTE|WORD|DWORD|QWORD)\d+            # 값의 n번째 조각
      | S?(?:LO|HI)(?:BYTE|WORD|DWORD|QWORD)      # 값의 아래쪽과 위쪽
      | COERCE_\w+                                # 비트를 그대로 둔 형식 바꿈
      | __[A-Z][A-Z0-9]*__                        # 넘침, 회전, 값 둘을 잇기
      | JUMPOUT
      | va_(?:arg|start|end|copy)
      | _(?:Read|Write)StatusReg
      | __(?:ldaxr|ldxr|ldaxp|ldxp|stlxr|stxr|stlxp|stxp|clrex|dmb|dsb|isb|break|clz|rbit(?:32|64)?)
      | v[a-z0-9]+(?:_[a-z]+)*_[sufp](?:8|16|32|64)(?:_[sufp](?:8|16|32|64))?   # NEON 벡터 연산
    )$""",
    re.VERBOSE,
)
_NON_ALNUM = re.compile(r"[^0-9A-Za-z]")
# thunk가 thunk를 가리킬 때 따라가는 걸음 수의 상한. 돌고 도는 것을 막는다.
_THUNK_HOPS = 8
# 호출 그래프와 호출 목록을 만드는 방식의 판. 바뀌면 이미 만든 것을 다시 만든다.
# 2: 디스어셈블리 대체 단위의 호출 목록을 원문의 표기로 뽑는다.
CALLGRAPH_SCHEME = 3
META_CALLGRAPH_SCHEME = "callgraph_scheme"
# 대상의 해시 → 내보낸 함수의 주소(연결용 함수는 가리키는 함수로 접은 것). 경계 코드 선정이 쓴다.
META_EXPORT_TARGETS = "export_targets"


def is_pseudo_call(name: str) -> bool:
    """디컴파일러가 호출의 꼴로 적었을 뿐 함수를 부르지 않는 이름인지."""
    return _PSEUDO_CALL.match(name) is not None


def native_calls(lines: list[str], start: int, end: int) -> list[str]:
    """의사코드에서 호출 이름을 뽑는다. 머리 주석과 함수 자신의 선언 줄은 건너뛴다."""
    names = set()
    body_started = False
    for line in lines[start - 1 : end]:
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        if not body_started:
            body_started = stripped == "{"
            continue
        for match in _C_CALL.finditer(line):
            name = match.group(1)
            if name not in _C_KEYWORDS and not is_pseudo_call(name):
                names.add(name)
    return sorted(names)


_ASM_LINE = re.compile(r"^([0-9A-Fa-f]{8,16})\s+\S+\s*(.*)$")
_ASM_SYMBOL = re.compile(r"[A-Za-z_.$?@][\w.$?@:~]*")


def asm_calls_at(lines: list[str], start: int, end: int, sites: dict[int, str]) -> list[str]:
    """디스어셈블리에서 호출 명령이 가리키는 이름을 뽑는다.

    `sites`는 호출 명령의 주소 → 내보내기 기록에 적힌 이름이다. 기록의 이름은 연결용 함수를
    건너 가리키는 함수의 것일 수 있어, 워커가 보는 원문의 표기와 다르다. 그래서 그 주소의 줄에
    적힌 피연산자를 쓴다. 줄을 찾지 못하거나 피연산자가 이름이 아니면, 기록의 이름이 원문에
    있을 때만 그것을 쓴다. 원문에 없는 이름을 워커에게 기대할 수는 없다.
    """
    names = set()
    operands: dict[int, str] = {}
    text = lines[start - 1 : end]
    for line in text:
        match = _ASM_LINE.match(line)
        if match and int(match.group(1), 16) in sites:
            operands[int(match.group(1), 16)] = match.group(2)
    body = "\n".join(text)
    for address, recorded in sites.items():
        operand = operands.get(address, "").split(";")[0].strip()
        token = operand.split(",")[-1].split()[-1] if operand else ""
        if _ASM_SYMBOL.fullmatch(token):
            names.add(token)
        elif recorded and recorded in body:
            names.add(recorded)
    return sorted(names)


def normalize(name: str) -> str:
    """이름을 견줄 때 쓰는 꼴. IDA와 Hex-Rays가 기호를 밑줄로 바꿔 쓰기 때문이다."""
    return _NON_ALNUM.sub("_", name)


# ---------------------------------------------------------------- 층 계산


def compute_layers(nodes: list[str], edges: dict[str, set[str]]) -> dict[str, int]:
    """호출 그래프의 아래쪽부터 층을 매긴다 (REV-23).

    아무것도 호출하지 않는 단위가 0층이고, 호출하는 쪽은 호출 대상보다 한 층 위이다.
    서로 호출하는 단위들은 같은 층으로 묶는다. `edges`는 호출하는 쪽 → 호출 대상이다.
    """
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    component: dict[str, int] = {}
    components: list[list[str]] = []
    counter = 0
    known = set(nodes)

    for root in nodes:
        if root in index:
            continue
        work = [(root, iter(sorted(edges.get(root, ()))))]
        index[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)
        while work:
            node, successors = work[-1]
            advanced = False
            for nxt in successors:
                if nxt not in known:
                    continue
                if nxt not in index:
                    index[nxt] = low[nxt] = counter
                    counter += 1
                    stack.append(nxt)
                    on_stack.add(nxt)
                    work.append((nxt, iter(sorted(edges.get(nxt, ())))))
                    advanced = True
                    break
                if nxt in on_stack:
                    low[node] = min(low[node], index[nxt])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index[node]:
                members = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    component[member] = len(components)
                    members.append(member)
                    if member == node:
                        break
                components.append(members)

    # 타잔 알고리즘은 호출 대상 쪽 묶음을 먼저 닫으므로, 닫힌 순서대로 층을 정하면 된다.
    layer_of: list[int] = []
    for number, members in enumerate(components):
        deepest = -1
        for member in members:
            for nxt in edges.get(member, ()):
                if nxt in known and component[nxt] != number:
                    deepest = max(deepest, layer_of[component[nxt]])
        layer_of.append(deepest + 1)
    return {node: layer_of[component[node]] for node in nodes}


# ---------------------------------------------------------------- 실행


@dataclass
class CallGraphSummary:
    units_with_calls: int = 0
    units_without_extraction: int = 0
    edges: int = 0
    layers: int = 0
    # 호출의 종류 → 수. `direct`, `imported`, `indirect`, `table`, `cross-binary`.
    by_kind: dict[str, int] = field(default_factory=dict)
    thunks_folded: int = 0


def _read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def _functions(path: Path) -> list[dict]:
    """보조 인덱스의 함수 목록에서 호출 그래프에 쓰는 것만 읽는다."""
    wanted = ("va", "name", "thunk", "thunk_target", "calls", "refs")
    rows = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                row = json.loads(line)
                rows.append({key: row.get(key) for key in wanted})
    return rows


def _exports(path: Path) -> dict[str, int]:
    """내보낸 이름 → 주소. `exports.tsv`의 칸은 주소가 16진수, 글이 JSON 문자열이다."""
    found: dict[str, int] = {}
    if not path.is_file():
        return found
    for line in path.read_text(encoding="utf-8").split("\n")[1:]:
        address, _, name = line.partition("\t")
        if address and name:
            found.setdefault(json.loads(name), int(address, 16))
    return found


def thunk_resolver(by_va: dict[int, dict], summary: CallGraphSummary | None = None):
    """연결용 함수를 그것이 가리키는 대상으로 접는 함수를 준다.

    돌려주는 함수는 주소를 받아 (접은 주소, 가져온 함수의 이름)을 준다. 가져온 함수로 가면
    주소가 없고 이름이 있다.
    """

    def resolve(address: int) -> tuple[int | None, str | None]:
        for _ in range(_THUNK_HOPS):
            row = by_va.get(address)
            target = row and row["thunk"] and row["thunk_target"]
            if not target:
                return address, None
            if summary is not None:
                summary.thunks_folded += 1
            if target.get("imported") or target.get("va") is None:
                return None, target.get("name")
            address = target["va"]
        return address, None

    return resolve


def read_functions(path: Path) -> list[dict]:
    """보조 인덱스의 함수 목록에서 호출 관계에 쓰는 것만 읽는다."""
    return _functions(path)


def called_imports(row: dict, resolve) -> set[str]:
    """함수 하나가 부르는 가져온 함수의 이름들. 연결용 함수를 거친 것도 든다."""
    names = set()
    for call in row["calls"] or ():
        name = call.get("name")
        if call["kind"] == "direct" and call.get("target") is not None:
            address, imported = resolve(call["target"])
            if address is not None:
                continue
            name = imported
        elif call["kind"] != "imported":
            continue
        if name:
            names.add(name)
    return names


def build_call_graph(project: Project) -> CallGraphSummary:
    """모든 단위의 호출 목록과 단위 사이의 호출 관계를 만들어 저장한다."""
    from sat.extract.native import DATA_UNITS_FILE, FUNCTIONS_INDEX, LIBRARIES_JSON

    store = project.store
    evidence = project.directory / EVIDENCE_DIR
    summary = CallGraphSummary()
    kinds: dict[str, int] = defaultdict(int)
    rows = store.query(
        "SELECT unit_id, json_extract(data, '$.kind') AS kind, "
        "json_extract(data, '$.bundle_path') AS bundle_path, "
        "json_extract(data, '$.line_start') AS line_start, "
        "json_extract(data, '$.line_end') AS line_end, "
        "json_extract(data, '$.native.binary_sha256') AS sha, "
        "json_extract(data, '$.native.virtual_address') AS va, "
        "json_extract(data, '$.native.source_kind') AS source FROM units ORDER BY unit_id"
    )
    function_unit: dict[tuple[str, int], str] = {}
    data_unit: dict[tuple[str, int], str] = {}
    for row in rows:
        target = data_unit if row["kind"] == UnitKind.DATA else function_unit
        target[(row["sha"], row["va"])] = row["unit_id"]

    libraries = _read_json(evidence / LIBRARIES_JSON) or []
    exported: dict[str, tuple[str, int]] = {}  # 내보낸 이름 → (대상의 해시, 주소)
    # 다른 대상으로 가는 호출은 대상이 둘 이상일 때에만 있다. 그때에는 내보낸 연결용 함수를
    # 가리키는 함수로 접어 둔다. 접지 않으면 호출이 제외된 연결용 함수에서 끊긴다.
    indexed = [
        lib
        for lib in libraries
        if (evidence / lib["directory"] / "index" / FUNCTIONS_INDEX).is_file()
    ]
    for lib in sorted(libraries, key=lambda item: item["container_path"]):
        index = evidence / lib["directory"] / "index"
        names = _exports(index / "exports.tsv")
        fold = None
        if names and len(indexed) > 1 and lib in indexed:
            fold = thunk_resolver({row["va"]: row for row in _functions(index / FUNCTIONS_INDEX)})
        for name, address in sorted(names.items()):
            if fold is not None:
                folded, _imported = fold(address)
                address = address if folded is None else folded
            exported.setdefault(name, (lib["sha256"], address))

    edges: set[tuple[str, str]] = set()
    export_targets: dict[str, list[int]] = {}
    asm_calls: dict[str, dict[int, str]] = defaultdict(dict)  # 단위 → 호출 명령의 주소 → 이름
    for lib in sorted(libraries, key=lambda item: item["container_path"]):
        sha = lib["sha256"]
        index = evidence / lib["directory"] / "index"
        if not (index / FUNCTIONS_INDEX).is_file():
            continue  # 아직 추출하지 못한 대상이다
        functions = _functions(index / FUNCTIONS_INDEX)
        by_va = {row["va"]: row for row in functions}

        resolve = thunk_resolver(by_va, summary)
        quiet = thunk_resolver(by_va)
        export_targets[sha] = sorted(
            {
                folded
                for folded, _imported in map(quiet, _exports(index / "exports.tsv").values())
                if folded is not None
            }
        )

        # 데이터 단위: 칸의 범위 → 단위, 단위 → 칸이 가리키는 함수.
        ranges = []
        for unit in _read_json(index / DATA_UNITS_FILE) or []:
            unit_id = data_unit.get((sha, unit["va"]))
            if unit_id is None:
                continue
            ranges.append((unit["va"], unit["va"] + unit["size"], unit_id))
            for _slot, target, state, owner in unit["slots"]:
                address = target if state == "start" else owner if state == "inside" else None
                callee = function_unit.get((sha, address)) if address is not None else None
                if callee is not None:
                    edges.add((unit_id, callee))
                    kinds["table"] += 1
        ranges.sort()
        starts = [start for start, _, _ in ranges]

        def table_at(address: int, ranges=ranges, starts=starts) -> str | None:
            at = bisect.bisect_right(starts, address) - 1
            if at >= 0 and ranges[at][0] <= address < ranges[at][1]:
                return ranges[at][2]
            return None

        for row in functions:
            caller = function_unit.get((sha, row["va"]))
            if caller is None or row["thunk"]:
                continue  # 연결용 함수의 호출은 그것을 부르는 쪽에 접어 넣었다
            for call in row["calls"] or ():
                kind = call["kind"]
                name = call.get("name")
                address = call.get("target")
                if kind == "direct" and address is not None:
                    address, imported = resolve(address)
                    if imported is not None:
                        kind, name, address = "imported", imported, None
                if kind == "indirect":
                    kinds["indirect"] += 1
                    continue
                if name and call.get("at") is not None:
                    asm_calls[caller][call["at"]] = name
                if kind == "direct":
                    callee = function_unit.get((sha, address))
                    kinds["direct"] += 1
                elif name in exported and exported[name][0] != sha:
                    # 다른 대상 바이너리가 내보낸 함수이다. 그쪽의 연결용 함수도 접는다.
                    callee = function_unit.get(exported[name])
                    kinds["cross-binary"] += 1
                else:
                    callee = None
                    kinds["imported"] += 1
                if callee is not None and callee != caller:
                    edges.add((caller, callee))
            for ref in row["refs"] or ():
                table = table_at(ref)
                if table is not None:
                    edges.add((caller, table))

    # 호출 목록: 워커가 보는 원문과 같은 표기로 뽑는다.
    calls: dict[str, list[str] | None] = {}
    by_file: dict[str, list] = defaultdict(list)
    for row in rows:
        if row["kind"] == UnitKind.DATA:
            calls[row["unit_id"]] = None  # 호출이 없는 종류이다
        else:
            by_file[row["bundle_path"]].append(row)
    for bundle_path, units in sorted(by_file.items()):
        lines = (evidence / bundle_path).read_text(encoding="utf-8").split("\n")
        for unit in units:
            start, end = unit["line_start"], unit["line_end"]
            if unit["source"] == SourceKind.PSEUDO:
                calls[unit["unit_id"]] = native_calls(lines, start, end)
            else:
                sites = asm_calls.get(unit["unit_id"], {})
                calls[unit["unit_id"]] = asm_calls_at(lines, start, end, sites)

    with store.transaction():
        store.set_meta(META_EXPORT_TARGETS, export_targets)
        store.execute("DELETE FROM call_edges")
        store.conn.executemany(
            "INSERT INTO call_edges (caller, callee) VALUES (?, ?)", sorted(edges)
        )
        store.conn.executemany(
            "UPDATE units SET data = json_set(data, '$.calls', json(?)) WHERE unit_id = ?",
            [(json.dumps(names, ensure_ascii=False), unit_id) for unit_id, names in calls.items()],
        )
        store.log_event(
            "call_graph_built",
            {"edges": len(edges), "units": len(calls), "by_kind": dict(sorted(kinds.items()))},
        )
    summary.units_with_calls = sum(1 for names in calls.values() if names)
    summary.units_without_extraction = sum(1 for names in calls.values() if names is None)
    summary.edges = len(edges)
    summary.by_kind = dict(sorted(kinds.items()))
    return summary


def assign_layers(project: Project) -> int:
    """검토 대상 단위에 층을 매긴다. 분류와 경계 코드 선정이 끝난 뒤에 부른다."""
    store = project.store
    in_scope = [
        row["unit_id"]
        for row in store.query(
            "SELECT unit_id FROM units WHERE scope = ? ORDER BY unit_id", [Scope.IN_SCOPE]
        )
    ]
    scope_set = set(in_scope)
    outgoing: dict[str, set[str]] = defaultdict(set)
    for row in store.query("SELECT caller, callee FROM call_edges"):
        if row["caller"] in scope_set and row["callee"] in scope_set:
            outgoing[row["caller"]].add(row["callee"])
    layers = compute_layers(in_scope, outgoing)
    with store.transaction():
        store.execute("UPDATE units SET data = json_set(data, '$.layer', NULL)")
        store.conn.executemany(
            "UPDATE units SET data = json_set(data, '$.layer', ?) WHERE unit_id = ?",
            [(layer, unit_id) for unit_id, layer in layers.items()],
        )
    return max(layers.values(), default=-1) + 1


def load_edges(project: Project) -> dict[str, set[str]]:
    """호출하는 쪽 → 호출 대상."""
    outgoing: dict[str, set[str]] = defaultdict(set)
    for row in project.store.query("SELECT caller, callee FROM call_edges"):
        outgoing[row["caller"]].add(row["callee"])
    return outgoing
