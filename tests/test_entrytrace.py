"""진입 경로 추적의 기계적 단계.

호출 관계만으로 가정의 함수에서 거슬러 올라간다. 모델을 부르지 않고 저장소를 고치지 않는다.
"""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from helpers import LIBRARY, SHA, make_native, make_unit
from sat.cli import app
from sat.escalate import entrytrace
from sat.escalate.entrytrace import (
    HOP_ADDRESS,
    HOP_CALL,
    HOP_SLOT,
    HOP_TABLE_REF,
    VERDICT_BROKEN,
    VERDICT_NEAR,
    VERDICT_NO_CALLER,
    VERDICT_NOT_FOUND,
    VERDICT_PARTIAL,
    VERDICT_SELF,
    Graph,
    Limits,
    trace_function,
)
from sat.extract.entrypoints import (
    GROUP_CALLER,
    GROUP_DIRECT,
    KIND_CALLBACK,
    KIND_EXPORT,
    KIND_INPUT,
)
from sat.extract.native import LIBRARIES_JSON
from sat.models.records import Binary, Chain, ChainStatus, EntryCandidate, UnitKind
from sat.project import create_project

BINARY_ID = "B-000001"
ROOT = "extracted/native/demo"


def entry(unit: str, *kinds: str, routes=()) -> EntryCandidate:
    # 그래프의 시험에서는 이름을 단위 ID로 쓴다. ID의 꼴을 보는 검증은 건너뛴다.
    return EntryCandidate.model_construct(
        binary_id=BINARY_ID,
        unit_id=unit,
        symbol=unit,
        kinds=list(kinds),
        group=GROUP_DIRECT if KIND_INPUT in kinds else GROUP_CALLER,
        routes=list(routes),
        evidence=["시험용으로 넣은 후보"],
    )


def reads(unit: str, route: str = "network") -> EntryCandidate:
    return entry(unit, KIND_INPUT, routes=(route,))


def graph_of(edges, *, tables=(), takers=None, entries=()) -> Graph:
    """(호출하는 쪽, 호출 대상)의 목록으로 그래프를 만든다. 이름이 곧 단위 ID이다."""
    graph = Graph(tables=set(tables))
    callers: dict[str, list[str]] = {}
    callees: dict[str, list[str]] = {}
    for caller, callee in edges:
        callees.setdefault(caller, []).append(callee)
        callers.setdefault(callee, []).append(caller)
        graph.symbols[caller] = caller
        graph.symbols[callee] = callee
    graph.callers = {unit: sorted(found) for unit, found in callers.items()}
    graph.callees = {unit: sorted(found) for unit, found in callees.items()}
    graph.takers = {unit: sorted(found) for unit, found in (takers or {}).items()}
    for found in graph.takers.values():
        for unit in found:
            graph.symbols.setdefault(unit, unit)
    graph.entries = {item.unit_id: item for item in entries}
    for unit in graph.entries:
        graph.symbols.setdefault(unit, unit)
    return graph


def hops(path: list[dict]) -> list[tuple[str, str | None]]:
    return [(step["symbol"], step["hop"]) for step in path]


# ---------------------------------------------------------------- 판정


def test_a_function_nobody_calls_is_left_to_callers_outside():
    graph = graph_of([("other", "helper")], entries=[entry("api", KIND_EXPORT)])
    graph.symbols["api"] = "api"

    result = trace_function(graph, "api", Limits())

    assert result["verdict"] == VERDICT_NO_CALLER
    assert "밖에서 이름으로만" in result["reason"]
    assert result["callers"] == {}
    assert result["explored"]["functions"] == 1


def test_an_unexported_function_nobody_calls_is_not_called_reachable_from_outside():
    graph = graph_of([("other", "helper")])
    graph.symbols["lonely"] = "lonely"

    result = trace_function(graph, "lonely", Limits())

    assert result["verdict"] == VERDICT_NO_CALLER
    assert "내보낸 함수도 아니다" in result["reason"]


def test_a_function_that_reads_input_itself_is_reported_as_such():
    graph = graph_of([("main", "parse")], entries=[reads("parse", "file-parse")])

    result = trace_function(graph, "parse", Limits())

    assert result["verdict"] == VERDICT_SELF
    assert "file-parse" in result["reason"]
    assert result["self"]["kinds"] == [KIND_INPUT]


def test_an_input_reader_under_a_caller_is_a_candidate_path():
    # handler가 recv_all로 읽은 뒤 decode를 부르고, decode가 copy를 부른다.
    graph = graph_of(
        [("handler", "recv_all"), ("handler", "decode"), ("decode", "copy")],
        entries=[reads("recv_all")],
    )

    result = trace_function(graph, "copy", Limits())

    assert result["verdict"] == VERDICT_NEAR
    assert "확인하지 않았다" in result["reason"]
    (source,) = result["sources"]["nearest"]
    assert (source["symbol"], source["up"], source["down"]) == ("recv_all", 2, 1)
    assert hops(source["up_path"]) == [("copy", None), ("decode", HOP_CALL), ("handler", HOP_CALL)]
    assert hops(source["down_path"]) == [("recv_all", HOP_CALL)]
    assert result["explored"]["by_distance"] == [1, 1, 1]


def test_an_input_reader_among_the_callers_needs_no_way_down():
    graph = graph_of([("reader", "decode"), ("decode", "copy")], entries=[reads("reader")])

    (source,) = trace_function(graph, "copy", Limits())["sources"]["nearest"]

    assert (source["up"], source["down"], source["down_path"]) == (2, 0, [])


def test_callers_that_end_at_an_exported_function_are_reported_as_broken():
    graph = graph_of(
        [("api", "inner"), ("inner", "copy")], entries=[entry("api", KIND_EXPORT, routes=["x"])]
    )

    result = trace_function(graph, "copy", Limits())

    assert result["verdict"] == VERDICT_BROKEN
    assert "진입점에서 끝난다" in result["reason"]
    found = result["entries"][KIND_EXPORT]
    assert found["count"] == 1
    assert (found["nearest"][0]["symbol"], found["nearest"][0]["distance"]) == ("api", 2)
    assert hops(found["nearest"][0]["path"])[-1] == ("api", HOP_CALL)


def test_the_nearest_path_wins_and_each_reader_is_listed_once():
    graph = graph_of(
        [
            ("far", "mid"),
            ("mid", "copy"),
            ("far", "reader"),
            ("mid", "wrap"),
            ("wrap", "reader"),
            ("mid", "other_reader"),
        ],
        entries=[reads("reader"), reads("other_reader", "file-parse")],
    )

    result = trace_function(graph, "copy", Limits())

    found = [(s["symbol"], s["up"], s["down"]) for s in result["sources"]["nearest"]]
    assert found == [("other_reader", 1, 1), ("reader", 1, 2)]
    assert result["sources"]["count"] == 2


# ---------------------------------------------------------------- 표와 주소


def test_a_small_table_is_crossed_to_the_function_that_refers_to_it():
    # dispatch가 표를 참조하고, 표의 칸에 handler가 있다. dispatch는 입력을 읽는 함수를 부른다.
    graph = graph_of(
        [("dispatch", "T"), ("T", "handler"), ("T", "other"), ("dispatch", "reader")],
        tables=["T"],
        entries=[reads("reader")],
    )

    result = trace_function(graph, "handler", Limits())

    assert result["verdict"] == VERDICT_NEAR
    assert result["callers"] == {HOP_SLOT: 1}
    (source,) = result["sources"]["nearest"]
    assert hops(source["up_path"]) == [
        ("handler", None),
        ("T", HOP_SLOT),
        ("dispatch", HOP_TABLE_REF),
    ]
    assert result["explored"]["tables"] == 1


def test_a_table_with_many_slots_is_not_crossed_and_is_reported():
    edges = [("dispatch", "T"), ("dispatch", "reader")] + [("T", f"m{i}") for i in range(5)]
    graph = graph_of(edges, tables=["T"], entries=[reads("reader")])

    result = trace_function(graph, "m3", Limits(table_slots=4))

    # 표를 건넜다면 dispatch를 거쳐 reader에 닿았을 것이다.
    assert result["verdict"] == VERDICT_BROKEN
    assert "간접 호출" in result["reason"]
    assert result["sources"]["count"] == 0
    assert result["big_tables"]["tables"] == 1
    (table,) = result["big_tables"]["nearest"]
    assert (table["table"], table["slots"], table["holds"], table["distance"]) == ("T", 5, "m3", 0)
    # 표에 실려 있으므로 "호출자가 없다"로 적지 않는다.
    assert result["verdict"] != VERDICT_NO_CALLER


def test_a_function_that_takes_the_address_is_followed():
    graph = graph_of(
        [("setup", "reader")], takers={"callback": ["setup"]}, entries=[reads("reader")]
    )
    graph.symbols["callback"] = "callback"

    result = trace_function(graph, "callback", Limits())

    assert result["verdict"] == VERDICT_NEAR
    assert result["callers"] == {HOP_ADDRESS: 1}
    assert hops(result["sources"]["nearest"][0]["up_path"]) == [
        ("callback", None),
        ("setup", HOP_ADDRESS),
    ]


def test_the_way_down_never_goes_through_a_table():
    # caller가 표를 참조하고 표에 reader가 있어도, caller가 reader를 부른다고 적지 않는다.
    graph = graph_of(
        [("caller", "copy"), ("caller", "T"), ("T", "reader")],
        tables=["T"],
        entries=[reads("reader")],
    )

    result = trace_function(graph, "copy", Limits())

    assert result["sources"]["count"] == 0
    assert result["verdict"] == VERDICT_BROKEN


# ---------------------------------------------------------------- 범위


def chain_of_calls(length: int) -> list[tuple[str, str]]:
    """f0 ← f1 ← ... ← f{length}."""
    return [(f"f{i + 1}", f"f{i}") for i in range(length)]


def test_the_step_limit_is_reported_instead_of_a_clean_miss():
    graph = graph_of(chain_of_calls(5), entries=[reads("f5")])

    short = trace_function(graph, "f0", Limits(up=3, down=0))
    enough = trace_function(graph, "f0", Limits(up=5, down=0))

    assert short["verdict"] == VERDICT_PARTIAL
    assert "3걸음의 상한" in short["reason"]
    assert short["explored"]["depth_limited"] is True
    assert enough["verdict"] == VERDICT_NEAR
    assert enough["explored"]["depth_limited"] is False


def test_going_down_lets_a_shorter_climb_find_the_reader():
    graph = graph_of(chain_of_calls(3) + [("f3", "a"), ("a", "reader")], entries=[reads("reader")])

    assert trace_function(graph, "f0", Limits(up=3, down=1))["verdict"] == VERDICT_BROKEN
    assert trace_function(graph, "f0", Limits(up=3, down=2))["verdict"] == VERDICT_NEAR


def test_the_unit_limit_is_reported():
    edges = [(f"c{i}", "hub") for i in range(10)]
    graph = graph_of(edges)

    result = trace_function(graph, "hub", Limits(max_nodes=4))

    assert result["verdict"] == VERDICT_PARTIAL
    assert "단위 4개의 상한" in result["reason"]
    assert result["explored"]["truncated"] is True
    assert result["explored"]["functions"] == 4


def test_a_cycle_ends():
    graph = graph_of([("a", "b"), ("b", "a")])

    result = trace_function(graph, "a", Limits())

    assert result["verdict"] == VERDICT_BROKEN
    assert result["explored"]["functions"] == 2
    assert result["explored"]["depth_limited"] is False


def test_the_result_does_not_depend_on_the_order_of_the_edges():
    edges = [
        ("x", "copy"),
        ("y", "copy"),
        ("x", "r1"),
        ("y", "r2"),
        ("api", "x"),
        ("api", "y"),
    ]
    entries = [reads("r1"), reads("r2"), entry("api", KIND_EXPORT)]

    first = trace_function(graph_of(edges, entries=entries), "copy", Limits())
    second = trace_function(graph_of(edges[::-1], entries=entries[::-1]), "copy", Limits())

    assert json.dumps(first, ensure_ascii=False) == json.dumps(second, ensure_ascii=False)


# ---------------------------------------------------------------- 프로젝트에서

# 번호 → 이름. 주소는 0x1000 * 번호이다.
NAMES = {
    1: "recv_packet",
    2: "handle_packet",
    3: "decode_body",
    4: "copy_body",
    5: "demo_export",
    6: "on_event",
    7: "register_events",
    8: ".copy_body",  # copy_body를 가리키는 연결용 함수
    9: "twin",
    10: "twin",
}
EDGES = [(2, 1), (2, 3), (3, 4)]


def assumption(function: str, position: str = "인자 2", **extra) -> dict:
    fields = dict(
        kind="통제 미확인",
        function=function,
        position=position,
        extent="0부터 65535까지의 값",
        resolved=False,
        resolution=None,
        resolution_evidence=None,
        resolution_note=None,
    )
    fields.update(extra)
    return fields


def save_chain(project, chain_id: str, assumptions: list[dict], status=ChainStatus.CONDITIONAL):
    project.store.save_chain(
        Chain(
            id=chain_id,
            status=status,
            hypothesis="본문의 길이를 믿고 버퍼의 끝을 넘어 쓴다.",
            attacker_model=["원격 입력 제공자"],
            caller_assumptions=assumptions,
            links=[
                {
                    "finding_id": "F-000001",
                    "satisfies": "앞 고리의 능력",
                    "gains": "다음 능력",
                    "verified": False,
                    "evidence": None,
                }
            ],
            likelihood={"grade": "유력", "rationale": "근거"},
            impact={"grade": "높음", "rationale": "근거"},
        )
    )


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        store = p.store
        store.save_binary(
            Binary(
                id=BINARY_ID,
                container_path=LIBRARY,
                name="libdemo.so",
                sha256=SHA,
                size=0x20000,
                format="ELF",
                machine="AArch64",
                bits=64,
                big_endian=False,
                stripped=True,
                symbol_source="심볼 표",
            )
        )
        units = [
            make_unit(n, symbol=f"{name}@{0x1000 * n:#x}", flags=["thunk"] if n == 8 else [])
            for n, name in NAMES.items()
        ]
        units.append(
            make_unit(
                20,
                kind=UnitKind.DATA,
                symbol="table@0x14000",
                native=make_native(20, source_kind="데이터", asm_path=None),
            )
        )
        store.add_units(units)
        with store.transaction():
            for caller, callee in EDGES:
                store.execute(
                    "INSERT INTO call_edges VALUES (?, ?)", [f"U-{caller:06d}", f"U-{callee:06d}"]
                )
        store.replace_entry_candidates(
            [
                EntryCandidate(
                    binary_id=BINARY_ID,
                    unit_id="U-000001",
                    symbol="recv_packet@0x1000",
                    kinds=[KIND_INPUT],
                    group=GROUP_DIRECT,
                    routes=["network"],
                    evidence=["`recv`을 부른다"],
                ),
                EntryCandidate(
                    binary_id=BINARY_ID,
                    unit_id="U-000005",
                    symbol="demo_export@0x5000",
                    kinds=[KIND_EXPORT],
                    group=GROUP_CALLER,
                    routes=["exported-api"],
                    evidence=["내보낸 심볼 `demo_export`"],
                ),
                EntryCandidate(
                    binary_id=BINARY_ID,
                    unit_id="U-000006",
                    symbol="on_event@0x6000",
                    kinds=[KIND_CALLBACK],
                    group=GROUP_CALLER,
                    routes=[],
                    evidence=["주소가 0x7010에서 값으로 쓰인다"],
                ),
            ]
        )
        # 보조 인덱스: on_event의 주소를 register_events의 안(0x7010)과 연결용 함수(0x8004),
        # 데이터 영역의 칸(0x30000)에서 쓴다.
        evidence = p.directory / "evidence"
        index = evidence / ROOT / "index"
        index.mkdir(parents=True)
        (evidence / LIBRARIES_JSON).write_text(
            json.dumps(
                [
                    {
                        "directory": ROOT,
                        "sha256": SHA,
                        "binary_id": BINARY_ID,
                        "container_path": LIBRARY,
                    }
                ]
            ),
            encoding="utf-8",
        )
        (index / "address_taken.tsv").write_text(
            "function\tname\treferenced_from\n"
            '0x6000\t"on_event@0x6000"\t"0x7010 0x8004 0x30000"\n'
            '0x99000\t"gone@0x99000"\t"0x7020"\n',
            encoding="utf-8",
        )
        yield p


def snapshot(project) -> tuple:
    store = project.store
    return (
        store.scalar("SELECT COUNT(*) FROM events"),
        [tuple(row) for row in store.query("SELECT chain_id, status, data FROM chains")],
        [tuple(row) for row in store.query("SELECT key, value FROM meta ORDER BY key")],
    )


def test_the_graph_is_read_from_the_store_and_the_index(project):
    graph = entrytrace.load_graph(project)

    assert graph.callers["U-000004"] == ["U-000003"]
    assert graph.tables == {"U-000020"}
    # 연결용 함수와 데이터 영역의 칸, 단위가 없는 함수는 주소를 가져가는 쪽으로 세지 않는다.
    assert graph.takers == {"U-000006": ["U-000007"]}
    assert graph.is_source("U-000001") and not graph.is_source("U-000005")


def test_conditional_chains_are_traced_by_their_open_assumptions(project):
    save_chain(
        project,
        "C-000001",
        [
            assumption("copy_body"),
            assumption("copy_body", "인자 1이 가리키는 메모리", kind="계약 위반"),
            assumption("decode_body", resolved=True, resolution="주어진 전제"),
        ],
    )
    save_chain(project, "C-000002", [assumption("demo_export")])
    save_chain(project, "C-000003", [assumption("copy_body")], status=ChainStatus.NOT_ESTABLISHED)
    before = snapshot(project)

    chains = entrytrace.select_chains(project)
    result = entrytrace.trace_chains(project, chains)

    assert [chain["chain_id"] for chain in result["chains"]] == ["C-000001", "C-000002"]
    first, second = result["chains"]
    # 풀린 가정은 추적하지 않는다. 번호는 체인에 적힌 순서이다.
    assert [item["number"] for item in first["assumptions"]] == [1, 2]
    trace = first["assumptions"][0]["trace"]
    assert trace["verdict"] == VERDICT_NEAR
    assert trace["symbol"] == "copy_body@0x4000"
    (source,) = trace["sources"]["nearest"]
    assert (source["symbol"], source["up"], source["down"]) == ("recv_packet@0x1000", 2, 1)
    assert second["assumptions"][0]["trace"]["verdict"] == VERDICT_NO_CALLER
    assert result["verdicts"] == {VERDICT_NEAR: 2, VERDICT_NO_CALLER: 1}
    assert result["input_functions"] == 1
    # 저장소를 고치지 않는다.
    assert snapshot(project) == before


def test_a_chain_can_be_named_whatever_its_status(project):
    save_chain(project, "C-000003", [assumption("on_event")], status=ChainStatus.NOT_ESTABLISHED)

    chains = entrytrace.select_chains(project, ["C-000003"])
    result = entrytrace.trace_chains(project, chains)

    trace = result["chains"][0]["assumptions"][0]["trace"]
    assert trace["callers"] == {HOP_ADDRESS: 1}
    assert trace["verdict"] == VERDICT_BROKEN
    with pytest.raises(KeyError):
        entrytrace.select_chains(project, ["C-000099"])


def test_names_and_addresses_are_resolved_to_one_function(project):
    index = entrytrace.FunctionIndex(project)

    # 연결용 함수는 가리키는 함수와 이름이 같다. 가리키는 함수로 푼다.
    assert index.find("copy_body") == ("U-000004", None)
    assert index.find("`copy_body@0x4000`") == ("U-000004", None)
    assert index.find("0x4000") == ("U-000004", None)
    assert index.find("0x8000") == ("U-000008", None)
    assert index.find("missing")[0] is None
    unit, problem = index.find("twin")
    assert unit is None and "2개" in problem


def test_an_assumption_whose_function_cannot_be_found_is_counted(project):
    save_chain(project, "C-000001", [assumption("twin"), assumption("missing")])

    result = entrytrace.trace_chains(project, entrytrace.select_chains(project))

    verdicts = [item["trace"]["verdict"] for item in result["chains"][0]["assumptions"]]
    assert verdicts == [VERDICT_NOT_FOUND, VERDICT_NOT_FOUND]
    assert result["verdicts"] == {VERDICT_NOT_FOUND: 2}
    text = "\n".join(entrytrace.describe(result))
    assert "주소로 적어야 가린다" in text


def test_the_summary_says_the_paths_are_candidates(project):
    save_chain(project, "C-000001", [assumption("copy_body"), assumption("copy_body", "인자 3")])

    result = entrytrace.trace_chains(project, entrytrace.select_chains(project))
    lines = entrytrace.describe(result, detail=True)
    text = "\n".join(lines)

    assert "위로: copy_body ← decode_body ← handle_packet" in text
    assert "아래로: → recv_packet" in text
    assert "가정 1과 같은 함수이다" in text
    assert "값이 그 경로로 전달되는지는 보지 않았다" in lines[-1]


# ---------------------------------------------------------------- 명령


def test_the_command_prints_the_trace_and_leaves_the_store_alone(project):
    save_chain(project, "C-000001", [assumption("copy_body")])
    before = snapshot(project)
    root = str(project.directory.parent)
    runner = CliRunner()

    plain = runner.invoke(app, ["trace", "demo", "--root", root])
    as_json = runner.invoke(app, ["trace", "demo", "--root", root, "--json", "--up", "1"])
    missing = runner.invoke(app, ["trace", "demo", "--root", root, "--chain", "C-000099"])

    assert plain.exit_code == 0, plain.output
    assert f"판정: {VERDICT_NEAR}" in plain.output
    data = json.loads(as_json.output)
    assert data["limits"]["up"] == 1
    # 한 걸음만 올라가면 decode_body에서 멈춘다.
    assert data["chains"][0]["assumptions"][0]["trace"]["verdict"] == VERDICT_PARTIAL
    assert missing.exit_code != 0
    assert "그런 체인이 없다" in missing.output
    assert snapshot(project) == before


def test_the_command_says_so_when_there_is_nothing_to_trace(project):
    runner = CliRunner()

    result = runner.invoke(app, ["trace", "demo", "--root", str(project.directory.parent)])

    assert result.exit_code == 0
    assert "조건부 체인이 없다" in result.output
