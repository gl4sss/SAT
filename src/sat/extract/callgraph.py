"""호출 목록과 호출 그래프 (EXT-16).

두 가지를 만든다.

- 호출 목록: 검토 단위의 원문에서 구문 분석으로 뽑은, 그 단위가 호출하는 함수의 이름들.
  워커가 적어 낸 호출 목록과 대조하는 데 쓴다 (REV-22). 워커가 보는 것과 같은 원문에서
  뽑으므로 표기도 원문 그대로이다. 메서드는 이름만, 생성자는 `new 형식이름`으로 적는다.
- 호출 그래프: 단위 사이의 호출 관계. Java는 jadx가 계산한 정확한 관계를 쓰고,
  네이티브와 스크립트는 같은 라이브러리·파일 안에서 이름으로 짝짓는다.
  검토 순서(REV-23)와 묶음 구성(ESC-14), 경계 코드 선정(SCP-12)에 쓴다.

LLM을 쓰지 않으며, 같은 입력에서는 항상 같은 결과를 낸다.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import tree_sitter_java
import tree_sitter_javascript
from tree_sitter import Language, Parser, Query, QueryCursor

from sat.extract.dex import JAVA_DIR, parse_index
from sat.models.records import CodeKind, Scope, UnitKind
from sat.project import EVIDENCE_DIR, Project

_JAVA = Language(tree_sitter_java.language())
_JS = Language(tree_sitter_javascript.language())
_JAVA_QUERY = Query(
    _JAVA,
    "(method_invocation name: (identifier) @call) (object_creation_expression type: (_) @new)",
)
_JS_QUERY = Query(
    _JS,
    "(call_expression function: (_) @call) (new_expression constructor: (_) @new)",
)

_SMALI_INVOKE = re.compile(r"^\s*invoke-[\w/]+ \{[^}]*\}, (L[^;]+;|\[[^-]+)->([^(\s]+)\(")
_SMALI_NEW = re.compile(r"^\s*new-instance \w+, L([^;]+);")
_C_CALL = re.compile(r"(?<![\w.>$])([A-Za-z_$?@][\w$?@.:~]*)\s*\(")
_C_KEYWORDS = frozenset(
    "if while for switch return sizeof do else case goto break continue "
    "__int8 __int16 __int32 __int64 unsigned signed int char void float double bool "
    "LOBYTE HIBYTE LOWORD HIWORD LODWORD HIDWORD BYTE1 BYTE2 BYTE3 COERCE_FLOAT".split()
)
_NON_ALNUM = re.compile(r"[^0-9A-Za-z]")


def _simple_type(text: str) -> str:
    """`java.util.List<String>` → `List`."""
    return text.split("<", 1)[0].strip().rsplit(".", 1)[-1]


def _last_identifier(text: str) -> str:
    """`a.b.c` → `c`. 호출 대상 식의 마지막 이름만 남긴다."""
    match = re.search(r"([A-Za-z_$][\w$]*)\s*$", text)
    return match.group(1) if match else text.strip()[:40]


def _tree_calls(language_parser: Parser, query: Query, source: bytes, new_name) -> list[tuple]:
    tree = language_parser.parse(source)
    captures = QueryCursor(query).captures(tree.root_node)
    found = []
    for node in captures.get("call", []):
        name = _last_identifier(source[node.start_byte : node.end_byte].decode("utf-8", "replace"))
        found.append((node.start_point[0] + 1, name))
    for node in captures.get("new", []):
        text = source[node.start_byte : node.end_byte].decode("utf-8", "replace")
        found.append((node.start_point[0] + 1, f"new {new_name(text)}"))
    return found


def java_calls(source: bytes) -> list[tuple[int, str]]:
    """Java 소스에서 (줄, 호출 이름)을 뽑는다."""
    return _tree_calls(Parser(_JAVA), _JAVA_QUERY, source, _simple_type)


def script_calls(source: bytes) -> list[tuple[int, str]]:
    return _tree_calls(Parser(_JS), _JS_QUERY, source, _last_identifier)


def smali_calls(lines: list[str], start: int, end: int) -> list[str]:
    names = set()
    for line in lines[start - 1 : end]:
        match = _SMALI_INVOKE.match(line)
        if match:
            names.add(match.group(2))
            continue
        match = _SMALI_NEW.match(line)
        if match:
            names.add("new " + match.group(1).rsplit("/", 1)[-1])
    return sorted(names)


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
            if name not in _C_KEYWORDS:
                names.add(name)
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
    by_kind: dict[str, int] = field(default_factory=dict)


def _units_by_file(project: Project) -> dict[str, list[dict]]:
    rows = project.store.query(
        "SELECT unit_id, code_kind, scope, json_extract(data, '$.kind') AS kind, "
        "json_extract(data, '$.symbol') AS symbol, "
        "json_extract(data, '$.bundle_path') AS bundle_path, "
        "json_extract(data, '$.line_start') AS line_start, "
        "json_extract(data, '$.line_end') AS line_end FROM units ORDER BY unit_id"
    )
    by_file: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        by_file[row["bundle_path"]].append(dict(row))
    return by_file


def _assign_by_line(units: list[dict], found: list[tuple[int, str]]) -> dict[str, set[str]]:
    """파일 안의 호출을 단위에 나눈다. 메서드에 속하지 않는 줄의 호출은 클래스 단위가 맡는다."""
    methods = sorted(
        (u for u in units if u["kind"] != UnitKind.CLASS_MEMBERS),
        key=lambda u: u["line_start"],
    )
    holders = [u for u in units if u["kind"] == UnitKind.CLASS_MEMBERS]
    calls: dict[str, set[str]] = {u["unit_id"]: set() for u in units}
    starts = [u["line_start"] for u in methods]
    import bisect

    for line, name in found:
        position = bisect.bisect_right(starts, line) - 1
        if position >= 0 and methods[position]["line_end"] >= line:
            calls[methods[position]["unit_id"]].add(name)
        else:
            for holder in holders:
                if holder["line_start"] <= line <= holder["line_end"]:
                    calls[holder["unit_id"]].add(name)
                    break
    return calls


def build_call_graph(project: Project) -> CallGraphSummary:
    """모든 단위의 호출 목록과 단위 사이의 호출 관계를 만들어 저장한다."""
    store = project.store
    evidence = project.directory / EVIDENCE_DIR
    by_file = _units_by_file(project)
    summary = CallGraphSummary()
    calls: dict[str, list[str] | None] = {}
    edges: set[tuple[str, str]] = set()

    for bundle_path, units in sorted(by_file.items()):
        kind = units[0]["code_kind"]
        summary.by_kind[kind] = summary.by_kind.get(kind, 0) + len(units)
        if kind == CodeKind.CONFIG:
            for unit in units:
                calls[unit["unit_id"]] = None  # 호출을 뽑을 수 없는 종류이다
            continue
        source = (evidence / bundle_path).read_bytes()
        if kind == CodeKind.JAVA:
            assigned = _assign_by_line(units, java_calls(source))
        elif kind == CodeKind.SCRIPT:
            assigned = _assign_by_line(units, script_calls(source))
        else:
            lines = source.decode("utf-8", "replace").split("\n")
            extract = smali_calls if kind == CodeKind.SMALI else native_calls
            assigned = {
                u["unit_id"]: set(extract(lines, u["line_start"], u["line_end"])) for u in units
            }
        for unit_id, names in assigned.items():
            calls[unit_id] = sorted(names)
        if kind in (CodeKind.NATIVE, CodeKind.SCRIPT):
            edges |= _name_edges(units, assigned)

    edges |= _java_edges(evidence, by_file)

    with store.transaction():
        store.execute("DELETE FROM call_edges")
        store.conn.executemany(
            "INSERT INTO call_edges (caller, callee) VALUES (?, ?)", sorted(edges)
        )
        store.conn.executemany(
            "UPDATE units SET data = json_set(data, '$.calls', json(?)) WHERE unit_id = ?",
            [(json.dumps(names, ensure_ascii=False), unit_id) for unit_id, names in calls.items()],
        )
        store.log_event("call_graph_built", {"edges": len(edges), "units": len(calls)})
    summary.units_with_calls = sum(1 for names in calls.values() if names)
    summary.units_without_extraction = sum(1 for names in calls.values() if names is None)
    summary.edges = len(edges)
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


def _name_edges(units: list[dict], assigned: dict[str, set[str]]) -> set[tuple[str, str]]:
    """같은 파일 묶음 안에서 이름으로 호출 관계를 짝짓는다 (네이티브, 스크립트)."""
    by_name: dict[str, str] = {}
    for unit in units:
        name = unit["symbol"].rsplit("@", 1)[0].rsplit("::", 1)[-1]
        by_name.setdefault(normalize(name), unit["unit_id"])
    edges = set()
    for unit in units:
        for name in assigned.get(unit["unit_id"], ()):
            callee = by_name.get(normalize(name))
            if callee is not None and callee != unit["unit_id"]:
                edges.add((unit["unit_id"], callee))
    return edges


def _java_edges(evidence: Path, by_file: dict[str, list[dict]]) -> set[tuple[str, str]]:
    """jadx가 계산한 호출 관계를 단위 ID의 쌍으로 바꾼다."""
    unit_of: dict[str, str] = {}
    for units in by_file.values():
        for unit in units:
            if unit["kind"] == UnitKind.METHOD and unit["code_kind"] in (
                CodeKind.JAVA,
                CodeKind.SMALI,
            ):
                unit_of[unit["symbol"]] = unit["unit_id"]
    edges = set()
    java_root = evidence / JAVA_DIR
    if not java_root.is_dir():
        return edges
    for index_file in sorted(java_root.glob("*/index.jsonl")):
        for cls in parse_index(index_file.read_text(encoding="utf-8")):
            for member in cls.members:
                if member.get("t") != "m":
                    continue
                callee = unit_of.get(member["id"])
                if callee is None:
                    continue
                for caller_id in member.get("used_by", ()):
                    caller = unit_of.get(caller_id)
                    if caller is not None and caller != callee:
                        edges.add((caller, callee))
    return edges


def load_edges(project: Project) -> dict[str, set[str]]:
    """호출하는 쪽 → 호출 대상."""
    outgoing: dict[str, set[str]] = defaultdict(set)
    for row in project.store.query("SELECT caller, callee FROM call_edges"):
        outgoing[row["caller"]].add(row["callee"])
    return outgoing
