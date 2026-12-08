"""T1-06 ~ T1-11 추출 뒤의 분석: 호출 그래프, 진입점 후보, 구성요소, 분류, 경계 코드, 알려진 취약점,
바이너리 지도 (EXT-16, EXT-17, EXT-22, EXT-25, SRF-01, SRF-02, SCP-01 ~ SCP-18, COV-06).

IDA를 띄우지 않는다. 손으로 만든 내보내기 기록을 가짜 내보내기가 놓고, 추출 흐름이 그것을 읽게
한다. 네트워크도 쓰지 않는다. OSV 서버는 가짜 조회 함수로 흉내 낸다.
"""

from __future__ import annotations

import http.client
import json
import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

import elfbuild as eb
from elfbuild import shared_object
from fake_ida_export import TABLES, function_record, header
from sat.cli import app
from sat.config import CONFIG_FILENAME, load_config
from sat.extract import native
from sat.extract.binmap import (
    BIN_MAP_JSON,
    LANG_C,
    LANG_CPP,
    LANG_GO,
    LANG_IL2CPP,
    LANG_RUST,
    LANGUAGE_PREFIX,
    LANGUAGE_SKIP,
    UNRECOGNIZED_PREFIX,
    build_bin_map,
    detect_language,
)
from sat.extract.boundary import EVIDENCE_CALLED, EVIDENCE_EXPORTED, select_boundary
from sat.extract.callgraph import (
    asm_calls_at,
    assign_layers,
    build_call_graph,
    compute_layers,
    is_pseudo_call,
    native_calls,
    normalize,
)
from sat.extract.classify import (
    BIG_TABLE_PREFIX,
    BIG_TABLE_REVIEW,
    BIG_TABLE_SKIP,
    EXCLUSIONS_JSON,
    classify_units,
    default_runtime_names,
    runtime_matcher,
)
from sat.extract.components import (
    CLOSED_NOTE,
    REQUEST_PREFIX,
    TREATMENT_FULL,
    TREATMENT_LOOKUP,
    find_clusters,
    find_versions,
)
from sat.extract.entrypoints import (
    GROUP_CALLER,
    GROUP_DIRECT,
    GROUP_NONE,
    KIND_CALLBACK,
    KIND_EXPORT,
    KIND_INIT,
    KIND_INPUT,
    KIND_JNI,
    KIND_JNI_TABLE,
    KIND_MAIN,
    UNKNOWN_CALLBACKS,
    UNKNOWN_JNI_TABLE,
    describe,
    find_entry_candidates,
    input_sources,
    plain_import,
)
from sat.extract.filetypes import FileType
from sat.extract.idaexport import EXPORT_FILE, FUNCTIONS_FILE, TABLES_FILE, ExportOutcome
from sat.extract.inventory import add_target
from sat.extract.osv import (
    CATEGORY,
    META_VULN_DATA,
    OSV_API,
    REQUEST_KEY,
    SOURCE_LOCAL,
    SOURCE_ONLINE,
    STATE_FAILED,
    STATE_MATCHED,
    STATE_NO_MATCH,
    STATE_NO_RECORDS,
    STATE_NOT_QUERIED,
    UNVERIFIED_BACKPORT,
    UNVERIFIED_PATCH,
    UNVERIFIED_REACH,
    http_json,
    is_affected,
    lookup_targets,
    match_known_vulnerabilities,
    query_osv,
)
from sat.extract.osv import Library as OsvLibrary
from sat.extract.pipeline import run_extraction
from sat.models.records import (
    FLAG_AUTO_NAME,
    FLAG_THUNK,
    Component,
    ExclusionReason,
    FindingKind,
    RequestType,
    Scope,
    UnitKind,
)
from sat.orchestrator import stages
from sat.project import create_project, open_project
from sat.store import SCHEMA_VERSION, Store
from sat.userreq.requests import OPTION_PROCEED, OPTION_SKIP, OPTION_SUPPLIED, WITHDRAWN

ZLIB_REPO = "https://github.com/madler/zlib"
ZLIB_MARK = " inflate 1.2.11 Copyright 1995-2017 Mark Adler "
PNG_MARK = "libpng version 1.6.37"
SQLITE_MARK = "2021-06-18 18:36:39 5c9a6c06871cb9fe42814af9c039eb6da5427a6ec28f187af7ebfb62eafa66e5"

# ---------------------------------------------------------------- 손으로 만드는 내보내기 기록

TEXT = {
    "name": ".text",
    "start": 0x1000,
    "end": 0x3000,
    "perm": "r-x",
    "kind": "code",
    "file_offset": 0x1000,
}
DATA = {
    "name": ".data.rel.ro",
    "start": 0x8000,
    "end": 0xA000,
    "perm": "rw-",
    "kind": "data",
    "file_offset": 0x4000,
}


def fn(va: int, name: str | None = None, status: str = "ok", **changes) -> dict:
    """함수 기록 하나. 이름을 주면 심볼이 남은 함수이고, 주지 않으면 이름이 지워진 함수이다."""
    record = function_record(va, status)
    if name:
        record["name"] = name
        record["name_from"] = "symbol"
    record.update(changes)
    return record


def thunk(va: int, name: str, target: int, *, imported: str | None = None) -> dict:
    """연결용 함수. `imported`를 주면 가져온 함수로 넘어간다."""
    to = {"va": target, "name": imported, "imported": imported is not None}
    return fn(va, name, thunk=True, thunk_target=to)


def call(target: int | None = None, name: str | None = None, kind: str = "direct", **more) -> dict:
    return {
        "at": 0,
        "kind": kind,
        "tail": False,
        "target": target,
        "name": name,
        "via": None,
        **more,
    }


def imported(name: str) -> dict:
    return call(0xF000, name, "imported")


def slot(address: int, target: int, state: str = "start", group: int = 0, **changes) -> dict:
    return {
        "slot": address,
        "segment": ".data.rel.ro",
        "target": target,
        "state": state,
        "owner": target if state == "start" else None,
        "group": group,
        "source": "reloc",
        "mode": None,
        **changes,
    }


def string(va: int, text: str) -> dict:
    return {"va": va, "length": len(text) + 1, "type": "C", "text": text}


def export(name: str, va: int) -> dict:
    return {"name": name, "va": va}


def coverage(in_function: int, code_outside: int = 0, unknown: int = 0) -> list[dict]:
    """실행 영역 0x1000바이트의 쓰임."""
    return [
        {
            "segment": ".text",
            "start": 0x1000,
            "end": 0x2000,
            "in_function": in_function,
            "code_outside": code_outside,
            "data": 0x1000 - in_function - code_outside - unknown,
            "unknown": unknown,
            "code_outside_runs": 1 if code_outside else 0,
        }
    ]


def write_export(out: Path, records: list[dict], head: dict, tables: dict) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    first = {**header(len(records)), "segments": [TEXT, DATA], **head}
    lines = [first, *records]
    (out / FUNCTIONS_FILE).write_text(
        "".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8"
    )
    (out / TABLES_FILE).write_text(json.dumps({**TABLES, **tables}), encoding="utf-8")
    (out / EXPORT_FILE).write_text(json.dumps({"launches": 1, "timeouts": []}), encoding="utf-8")
    return out


def plain_elf(name: str = "libgame.so", exports: tuple[str, ...] = ("run",)) -> bytes:
    """실행 섹션이 있는 공유 객체. 이름이 다르면 내용도 달라, 중복으로 빠지지 않는다."""
    b = shared_object(soname=name, exports=exports)
    b.dynamic(b.dyn)
    return b.build()


class Lab:
    """가짜 내보내기로 추출을 끝까지 돌리는 시험대."""

    def __init__(self, project, monkeypatch, tmp_path: Path) -> None:
        self.project = project
        self.tmp_path = tmp_path
        self.plans: dict[str, tuple[list[dict], dict, dict]] = {}
        monkeypatch.setattr(native, "find_ida_dir", lambda configured: tmp_path)
        monkeypatch.setattr(native, "network_block_available", lambda: True)
        monkeypatch.setattr(native, "run_export", self._export)

    def _export(self, job, ida_dir, *, progress=None, **_):
        if not (job.out_dir / EXPORT_FILE).is_file():
            records, head, tables = self.plans[job.source.name]
            write_export(job.out_dir, records, {"input_sha256": job.sha256, **head}, tables)
        return ExportOutcome(out_dir=job.out_dir, launches=1, isolated=True)

    def add(
        self,
        records: list[dict],
        *,
        name: str = "libgame.so",
        elf: bytes | None = None,
        head: dict | None = None,
        **tables,
    ) -> None:
        """대상 바이너리 하나와, 그것을 내보냈을 때 나올 기록을 정한다."""
        source = self.tmp_path / name
        source.write_bytes(elf or plain_elf(name))
        add_target(self.project, source)
        self.plans[name] = (records, head or {}, tables)

    def extract(self):
        """추출을 실행한다. 디컴파일 전의 확인 요청(EXT-27)이 생기면 `진행`으로 답하고 다시 돈다."""
        summary = run_extraction(self.project)
        pending = self.project.requests.pending_keys()
        confirm = [key for key in pending if key.startswith("native-scope:")]
        if confirm:
            self.project.requests.respond(pending[confirm[0]], OPTION_PROCEED)
            summary = run_extraction(self.project)
        return summary


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        yield p


@pytest.fixture
def lab(project, monkeypatch, tmp_path):
    return Lab(project, monkeypatch, tmp_path)


def configure(project, text: str) -> None:
    """설정 파일을 고쳐 쓰고 다시 읽는다."""
    (project.directory / CONFIG_FILENAME).write_text(text, encoding="utf-8")
    project.config = load_config(project.directory)


def all_units(project) -> list:
    return [project.store.get_unit(unit_id) for unit_id in project.store.list_unit_ids()]


def units(project) -> dict[str, object]:
    """이름(`@주소`를 뗀 것) → 검토 단위."""
    return {unit.symbol.rsplit("@", 1)[0]: unit for unit in all_units(project)}


def scope_of(project, name: str) -> tuple:
    unit = units(project)[name]
    return unit.scope, unit.exclusion_reason


def edges(project) -> set[tuple[str, str]]:
    """호출 관계를 이름으로."""
    names = {unit.id: name for name, unit in units(project).items()}
    rows = project.store.query("SELECT caller, callee FROM call_edges")
    return {(names[row["caller"]], names[row["callee"]]) for row in rows}


def candidates(project) -> dict[str, object]:
    return {c.symbol.rsplit("@", 1)[0]: c for c in project.store.list_entry_candidates()}


def pending_key(project, prefix: str) -> str:
    (key,) = [key for key in project.requests.pending_keys() if key.startswith(prefix)]
    return key


def answer(project, prefix: str, choice: str) -> str:
    """중복 방지 키가 `prefix`로 시작하는 대기 중인 요청 하나에 답한다. 그 키를 돌려준다."""
    key = pending_key(project, prefix)
    project.requests.respond(project.requests.pending_keys()[key], choice)
    return key


def request_for(project, prefix: str):
    return project.requests.get(project.requests.pending_keys()[pending_key(project, prefix)])


def sha16(project, name: str = "libgame.so") -> str:
    (binary,) = [b for b in project.store.list_binaries() if b.name == name]
    return binary.sha256[:16]


def read_json(project, bundle_path: str):
    return json.loads((project.directory / "evidence" / bundle_path).read_text(encoding="utf-8"))


# ---------------------------------------------------------------- 호출 목록 (EXT-16, REV-22)


def test_native_calls_skip_the_header_the_declaration_and_keywords():
    lines = [
        "// ==== run | va 0x1000 | file offset 0x1000 | size 8 ====",
        "__int64 __fastcall run(int a1)",
        "{",
        "  if ( check(a1) )",
        "    return sub_2000(a1, sizeof(int));",
        "  while ( a1 ) --a1;",
        "  return (unsigned int)j_.memcpy(0, 0, 0);",
        "}",
    ]
    assert native_calls(lines, 1, 8) == ["check", "j_.memcpy", "sub_2000"]


def test_native_calls_leave_out_what_only_looks_like_a_call():
    """디컴파일러가 호출의 꼴로 적는 값의 조각, 명령 하나, 벡터 연산은 호출이 아니다."""
    lines = [
        "// ==== cast | va 0x1000 | file offset 0x1000 | size 40 ====",
        "__int64 __fastcall cast(__int64 a1, ...)",
        "{",
        "  v4 = *(_QWORD *)(_ReadStatusReg(TPIDR_EL0) + 40);",
        "  va_start(va, a1);",
        "  DWORD1(v8) = SHIDWORD(a1);",
        "  if ( __OFSUB__(v5, 1) || __ldaxr(&dword_10) )",
        "    __clrex();",
        "  v9 = vmul_n_f32(vcvtq_f64_f32(v7), 2.0);",
        "  memset(&v8, 0, 0x28u);",
        "  if ( v5 ) JUMPOUT(0x1040);",
        "  return __cxa_atexit(sub_2000, 0, &off_3000);",
        "}",
    ]
    assert native_calls(lines, 1, 13) == ["__cxa_atexit", "memset"]
    kept = ("__errno", "__strlen_chk", "__init", "vtable_s8x", "va_list_free", "BYTE", "valid_u8z")
    assert not any(is_pseudo_call(name) for name in kept)


def test_names_are_compared_ignoring_the_symbols_the_tools_rewrite():
    assert normalize("Game.Battle<T>$$Step") == normalize("Game_Battle_T___Step")


def test_asm_calls_are_the_names_written_at_the_call_sites():
    """디스어셈블리 대체 단위의 호출 목록은 워커가 보는 줄에 적힌 이름이다."""
    lines = [
        "// hard",
        "00001040  BL              helper",
        "00001044  BL              .read",
        "00001048  BL              0x2000 ; memcpy",
        "0000104C  RET",
    ]
    sites = {0x1040: "helper", 0x1044: "read", 0x1048: "memcpy", 0x1050: "gone"}
    # 기록의 이름(`read`)이 아니라 그 줄의 표기(`.read`)를 쓴다. 줄의 피연산자가 이름이 아니면
    # 기록의 이름이 원문에 있을 때만 쓴다. 원문에 없는 이름(`gone`)은 넣지 않는다.
    assert asm_calls_at(lines, 1, 5, sites) == [".read", "helper", "memcpy"]
    assert asm_calls_at(lines, 1, 2, sites) == ["helper"]
    assert asm_calls_at(lines, 1, 5, {}) == []


def test_call_lists_come_from_the_text_the_worker_reads(project, lab):
    """의사코드 단위는 의사코드에서, 디스어셈블리 대체 단위는 호출 명령의 줄에서 뽑는다."""
    body = ["void run()", "{", "  helper(1);", "  if ( read(0, 0, 0) )", "    helper(2);", "}"]
    listing = [[0x1040, 4, "BL              helper"], [0x1044, 4, "BL              .read"]]
    lab.add(
        [
            fn(0x1000, "run", pseudo=body, pseudo_ea=[[], [0x1000], [0x1000], [0x1004], [], []]),
            fn(
                0x1040,
                "hard",
                "failed",
                asm=listing,
                calls=[
                    call(0x1080, "helper", at=0x1040),
                    call(0xF000, "read", "imported", at=0x1044),
                    call(0x1080, "helper", at=0x1060),  # 원문에 그 주소의 줄이 없어도 이름이 있다
                    call(0xF008, "write", "imported", at=0x1064),  # 원문 어디에도 없는 이름
                ],
            ),
            fn(0x1080, "helper"),
        ],
        pointer_slots=[slot(0x8000, 0x1080)],
    )
    summary = lab.extract()
    found = units(project)
    assert found["run"].calls == ["helper", "read"]
    assert found["hard"].calls == [".read", "helper"]
    assert found["helper"].calls == []
    assert found["table"].calls is None  # 데이터 단위는 호출이 없는 종류이다
    (note,) = [n for n in summary.notes if n.startswith("[호출 그래프]")]
    assert "호출이 있는 단위 2개" in note and "호출을 뽑을 수 없는 단위 1개" in note


# ---------------------------------------------------------------- 호출 그래프 (EXT-16, T1-06)


def test_direct_imported_and_indirect_calls_are_told_apart(project, lab):
    lab.add(
        [
            fn(
                0x1000,
                "run",
                calls=[
                    call(0x1040, "helper"),
                    call(0x1080, "finish", tail=True),  # 꼬리 호출도 호출로 센다
                    imported("read"),
                    call(kind="indirect"),
                    call(kind="indirect"),
                ],
            ),
            fn(0x1040, "helper", calls=[call(0x1040, "helper")]),  # 자기 호출은 간선이 아니다
            fn(0x1080, "finish"),
        ]
    )
    lab.extract()
    assert edges(project) == {("run", "helper"), ("run", "finish")}
    graph = build_call_graph(project)
    assert graph.by_kind == {"direct": 3, "imported": 1, "indirect": 2}
    assert (graph.edges, graph.thunks_folded) == (2, 0)
    # 간접 호출은 대상을 알 수 없으므로 수만 단위에 남는다.
    assert units(project)["run"].indirect_calls == 2


def test_thunks_are_folded_into_what_they_point_to(project, lab):
    lab.add(
        [
            fn(
                0x1000,
                "run",
                calls=[call(0x1100, "j_helper"), call(0x1140, "jj_helper"), call(0x1180, "j_read")],
            ),
            fn(0x1040, "helper"),
            thunk(0x1100, "j_helper", 0x1040),
            thunk(0x1140, "jj_helper", 0x1100),  # 연결용 함수가 연결용 함수를 가리킨다
            thunk(0x1180, "j_read", 0xF000, imported="read"),
        ]
    )
    summary = lab.extract()
    # 간선은 연결용 함수가 아니라 그것이 가리키는 함수로 간다. 가져온 함수로 가면 간선이 없다.
    assert edges(project) == {("run", "helper")}
    graph = build_call_graph(project)
    assert graph.by_kind == {"direct": 2, "imported": 1}
    assert graph.thunks_folded == 4  # j_helper 1걸음, jj_helper 2걸음, j_read 1걸음
    assert any("연결용 함수를 건너 이은 호출 4개" in note for note in summary.notes)
    for name in ("j_helper", "jj_helper", "j_read"):
        assert scope_of(project, name) == (Scope.EXCLUDED, ExclusionReason.THUNK)


def test_thunks_pointing_at_each_other_do_not_hang_the_graph(project, lab):
    lab.add(
        [
            fn(0x1000, "run", calls=[call(0x1100, "j_a")]),
            thunk(0x1100, "j_a", 0x1140),
            thunk(0x1140, "j_b", 0x1100),
        ]
    )
    lab.extract()
    assert edges(project) <= {("run", "j_a"), ("run", "j_b")}


def test_calls_through_a_pointer_table_go_through_its_data_unit(project, lab):
    """표를 거친 호출은 디컴파일러의 참조에 없다. 표를 참조하는 함수 → 표 → 표가 가리키는 함수."""
    lab.add(
        [
            fn(0x1000, "dispatch", refs=[0x8008, 0x9000]),  # 표의 가운데를 가리켜도 그 표이다
            fn(0x1040, "on_open"),
            fn(0x1080, "on_close"),
            fn(0x10C0, "other"),
        ],
        pointer_slots=[
            slot(0x8000, 0x1040),
            slot(0x8008, 0x1084, "inside", owner=0x1080),
            slot(0x8010, 0x2800, "none", owner=None),
        ],
    )
    lab.extract()
    assert edges(project) == {
        ("dispatch", "table"),
        ("table", "on_open"),
        ("table", "on_close"),
    }
    assert build_call_graph(project).by_kind == {"table": 2}


def test_calls_between_target_binaries_are_joined_by_symbol_name(project, lab):
    """TGT-11: 한 프로젝트의 대상 사이는 가져온 심볼과 내보낸 심볼의 이름으로 잇는다."""
    lab.add(
        [fn(0x1000, "play", calls=[imported("codec_decode"), imported("read")])],
        name="libgame.so",
    )
    lab.add(
        [fn(0x1000, "codec_decode"), fn(0x1040, "codec_reset")],
        name="libcodec.so",
        exports=[export("codec_decode", 0x1000), export("codec_reset", 0x1040)],
    )
    lab.extract()
    assert edges(project) == {("play", "codec_decode")}
    assert build_call_graph(project).by_kind == {"cross-binary": 1, "imported": 1}
    assert units(project)["play"].container_path != units(project)["codec_decode"].container_path


# ---------------------------------------------------------------- 층 (REV-23)


def test_leaves_come_first_and_callers_above_their_callees():
    layers = compute_layers(["a", "b", "c", "d"], {"a": {"b"}, "b": {"c"}})
    assert layers == {"c": 0, "b": 1, "a": 2, "d": 0}


def test_mutually_recursive_units_share_a_layer():
    graph = {"top": {"x"}, "x": {"y"}, "y": {"x", "leaf"}}
    layers = compute_layers(["leaf", "top", "x", "y"], graph)
    assert layers["x"] == layers["y"] == 1
    assert (layers["leaf"], layers["top"]) == (0, 2)


def test_calls_to_units_outside_the_set_do_not_count():
    assert compute_layers(["a"], {"a": {"third.party"}}) == {"a": 0}


def test_layering_handles_a_long_chain_without_recursion():
    nodes = [f"n{i:05d}" for i in range(5000)]
    graph = {nodes[i]: {nodes[i + 1]} for i in range(len(nodes) - 1)}
    layers = compute_layers(nodes, graph)
    assert (layers[nodes[0]], layers[nodes[-1]]) == (4999, 0)


def chain_records() -> list[dict]:
    return [
        fn(0x1000, "top", calls=[call(0x1040, "mid"), call(0x1100, "__stack_chk_fail")]),
        fn(0x1040, "mid", calls=[call(0x1080), call(0x10C0, "peer")], refs=[0x8000]),
        fn(0x1080),
        fn(0x10C0, "peer", calls=[call(0x1040, "mid")]),
        fn(0x1100, "__stack_chk_fail"),
        fn(0x1140, "alone"),
    ]


def test_layers_are_assigned_bottom_up_to_units_in_scope(project, lab):
    lab.add(chain_records(), pointer_slots=[slot(0x8000, 0x1080)])
    summary = lab.extract()
    layer = {name: unit.layer for name, unit in units(project).items()}
    assert layer == {
        "sub_1080": 0,
        "alone": 0,
        "table": 1,  # 표는 그것이 가리키는 함수의 위이다
        "mid": 2,
        "peer": 2,  # 서로 부르는 함수는 같은 층이다
        "top": 3,
        "__stack_chk_fail": None,  # 검토 대상이 아니면 층이 없다
    }
    assert any(note.endswith("층 4개") for note in summary.notes if note.startswith("[분류]"))
    assert assign_layers(project) == 4


def test_same_export_gives_the_same_graph_and_layers(tmp_path, monkeypatch):
    """NFR-01: 같은 입력에서 같은 그래프가 나온다. 다시 만들어도 같다."""
    seen = []
    for name in ("one", "two"):
        with create_project(tmp_path / name, "demo") as p:
            bench = Lab(p, monkeypatch, tmp_path)
            bench.add(chain_records(), pointer_slots=[slot(0x8000, 0x1080)])
            bench.extract()
            first = (sorted(edges(p)), {n: (u.id, u.layer, u.calls) for n, u in units(p).items()})
            build_call_graph(p)
            assign_layers(p)
            again = (sorted(edges(p)), {n: (u.id, u.layer, u.calls) for n, u in units(p).items()})
            assert first == again
            seen.append(first)
    assert seen[0] == seen[1]


# ---------------------------------------------------------------- 진입점 후보 (SRF-01, T1-07)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("recv", "recv"),
        ("__recv_chk", "recv"),  # FORTIFY가 바꾼 이름
        ("__read_chk", "read"),
        ("fread@GLIBC_2.17", "fread"),  # 판본 꼬리
        (".getenv", "getenv"),
        ("__errno", "__errno"),
    ],
)
def test_import_names_are_read_as_the_plain_function(name, expected):
    assert plain_import(name) == expected


def test_every_input_source_has_one_of_the_five_routes():
    """SCP-13: 외부의 값을 읽는 가져온 함수의 목록은 로컬 데이터 파일이다."""
    sources = input_sources()
    assert set(sources.values()) == {"network", "ipc", "device", "file-parse", "cli-env"}
    assert (sources["recv"], sources["ioctl"], sources["getenv"]) == (
        "network",
        "device",
        "cli-env",
    )


def test_functions_reading_outside_values_are_direct_input_by_route(project, lab):
    lab.add(
        [
            fn(0x1000, "on_packet", calls=[imported("recv")]),
            fn(0x1040, "on_parcel", calls=[imported("AParcel_readInt32")]),
            fn(0x1080, "on_device", calls=[imported("ioctl")]),
            fn(0x10C0, "load_file", calls=[imported("__fread_chk"), imported("fgets")]),
            fn(0x1100, "read_settings", calls=[call(0x1200, "j_getenv")]),
            fn(0x1140, "mixed", calls=[imported("recv"), imported("read")]),
            fn(0x1180, "copy", calls=[imported("memcpy"), call(0x1000, "on_packet")]),
            thunk(0x1200, "j_getenv", 0xF000, imported="getenv"),
        ]
    )
    summary = lab.extract()
    found = candidates(project)
    assert {name: c.routes for name, c in found.items()} == {
        "on_packet": ["network"],
        "on_parcel": ["ipc"],
        "on_device": ["device"],
        "load_file": ["file-parse"],
        "read_settings": ["cli-env"],  # 연결용 함수를 거쳐 불러도 같다
        "mixed": ["file-parse", "network"],
    }
    assert all(c.group == GROUP_DIRECT and c.kinds == [KIND_INPUT] for c in found.values())
    assert found["load_file"].evidence == ["`__fread_chk`을 부른다", "`fgets`을 부른다"]
    assert found["on_packet"].binary_id == "B-000001"
    assert found["on_packet"].unit_id == units(project)["on_packet"].id
    # 값을 읽는 함수를 부르는 함수를 부르는 것만으로는 후보가 아니다. 연결용 함수도 아니다.
    assert "copy" not in found and "j_getenv" not in found
    assert any("진입점 후보 6개 (직접 입력 6개" in note for note in summary.notes)


def jni_elf() -> tuple[bytes, dict]:
    """JNI 등록 표와 초기화·종료 배열이 든 공유 객체. 놓인 주소를 함께 준다.

    `.data`의 첫 세 칸이 등록 표의 항목 하나이다: 이름 문자열, 시그니처 문자열, 함수.
    """
    b = shared_object(
        soname="libjni.so", exports=("JNI_OnLoad",), static_symbols=False, code=b"\x00" * 0x100
    )
    text, data = b.get(".text"), b.get(".data")
    flags = eb.SHF_ALLOC | eb.SHF_WRITE
    init = b.add(".init_array", eb.SHT_INIT_ARRAY, b.words(0), flags=flags)
    fini = b.add(".fini_array", eb.SHT_FINI_ARRAY, b.words(0), flags=flags)
    at = {
        "text": text.addr,
        "table": data.addr,
        "name": data.addr + 40,
        "signature": data.addr + 52,
        "init": init.addr,
        "fini": fini.addr,
    }
    relative = 0x403  # R_AARCH64_RELATIVE
    rows = b.rel(at["table"], 0, relative, at["name"])
    rows += b.rel(at["table"] + 8, 0, relative, at["signature"])
    rows += b.rel(at["table"] + 16, 0, relative, text.addr + 0x40)
    rows += b.rel(init.addr, 0, relative, text.addr + 0x80)
    rows += b.rel(fini.addr, 0, relative, text.addr + 0xC0)
    table = b.add(".rela.dyn", eb.SHT_RELA, rows, flags=eb.SHF_ALLOC)
    b.dyn += [
        (eb.DT_RELA, table.addr),
        (eb.DT_RELASZ, len(rows)),
        (eb.DT_INIT_ARRAY, init.addr),
        (eb.DT_INIT_ARRAYSZ, 8),
        (eb.DT_FINI_ARRAY, fini.addr),
        (eb.DT_FINI_ARRAYSZ, 8),
    ]
    b.dynamic(b.dyn)
    return b.build(), at


def jni_segments(at: dict) -> list[dict]:
    code = {**TEXT, "start": at["text"], "end": at["text"] + 0x100, "file_offset": at["text"]}
    data = {**DATA, "start": at["table"], "end": 0x10000, "file_offset": at["table"]}
    return [code, data]


def test_jni_functions_are_found_by_name_and_by_registration_table(project, lab):
    elf, at = jni_elf()
    text = at["text"]
    lab.add(
        [
            fn(text, "Java_com_example_Native_run"),
            fn(text + 0x20, "JNI_OnLoad"),
            fn(text + 0x40, "native_step"),
            fn(text + 0x80, "module_init"),
            fn(text + 0xC0, "module_fini"),
        ],
        name="libjni.so",
        elf=elf,
        head={"segments": jni_segments(at)},
        exports=[export("Java_com_example_Native_run", text), export("JNI_OnLoad", text + 0x20)],
        strings=[string(at["name"], "nativeStep"), string(at["signature"], "(I)V")],
        pointer_slots=[
            slot(at["table"] + 16, text + 0x40, segment=".data"),
            slot(at["init"], text + 0x80, group=1, segment=".init_array"),
            slot(at["fini"], text + 0xC0, group=2, segment=".fini_array"),
        ],
    )
    lab.extract()
    found = candidates(project)
    by_name = found["Java_com_example_Native_run"]
    assert (by_name.kinds, by_name.group, by_name.routes) == ([KIND_JNI], GROUP_CALLER, ["jni"])
    by_table = found["native_step"]
    assert (by_table.kinds, by_table.group, by_table.routes) == (
        [KIND_JNI_TABLE],
        GROUP_CALLER,
        ["jni"],
    )
    assert by_table.evidence == ["JNI 등록 표의 항목 `nativeStep(I)V`"]
    # 가상 머신이 라이브러리를 올릴 때 부르는 함수와 초기화·종료 배열의 함수는 `입력 없음`이다.
    for name in ("JNI_OnLoad", "module_init", "module_fini"):
        assert (found[name].kinds, found[name].group, found[name].routes) == (
            [KIND_INIT],
            GROUP_NONE,
            [],
        )
    assert found["module_init"].evidence == [f"init_array@{at['init']:#x}에 실린 함수"]
    assert found["module_fini"].evidence == [f"fini_array@{at['fini']:#x}에 실린 함수"]
    # 등록 표를 찾았으므로 `정적으로 확인 못 함`에는 실행 중에 채워지는 포인터만 남는다.
    (binary,) = project.store.list_binaries()
    assert binary.static_unknowns == [UNKNOWN_CALLBACKS]


def test_missing_registration_table_is_recorded_as_statically_unknown(project, lab):
    """SRF-01: `JNI_OnLoad`가 있는데 등록 표를 찾지 못하면, 실행 중에 등록할 수 있다고 적는다."""
    lab.add(
        [fn(0x1000, "JNI_OnLoad"), fn(0x1040, "native_step")],
        elf=plain_elf(exports=("JNI_OnLoad",)),
        exports=[export("JNI_OnLoad", 0x1000)],
    )
    summary = lab.extract()
    assert list(candidates(project)) == ["JNI_OnLoad"]
    (binary,) = project.store.list_binaries()
    assert binary.static_unknowns == [UNKNOWN_CALLBACKS, UNKNOWN_JNI_TABLE]
    assert project.store.get_meta("entry_unknowns") == {binary.id: binary.static_unknowns}
    assert f"[진입점 후보] {binary.id}: {UNKNOWN_JNI_TABLE}" in summary.notes


def test_exported_functions_and_callbacks_depend_on_the_caller(project, lab):
    lab.add(
        [
            fn(0x1000, "api_open"),
            fn(0x1040, "api_impl"),
            thunk(0x1080, "api_close", 0x1040),
            fn(0x10C0, "on_event"),
            fn(0x1100),
            fn(0x1140, "compare"),
            fn(0x1180, "internal", calls=[call(0x1140, "compare")]),
            fn(0x11C0, "main"),
        ],
        exports=[export("api_open", 0x1000), export("api_close", 0x1080), export("main", 0x11C0)],
        pointer_slots=[slot(0x8000, 0x10C0), slot(0x8008, 0x1100)],
        # 표의 칸에서만 쓰인 주소(0x10C0)와 코드에서 값으로 쓰인 주소(0x1140).
        address_taken={str(0x10C0): [0x8000], str(0x1140): [0x1184, 0x1190]},
    )
    lab.extract()
    found = candidates(project)
    assert set(found) == {"api_open", "api_impl", "on_event", "sub_1100", "compare", "main"}
    assert (found["api_open"].kinds, found["api_open"].routes) == ([KIND_EXPORT], ["exported-api"])
    assert found["api_open"].evidence == ["내보낸 심볼 `api_open`"]
    # 내보낸 이름이 연결용 함수에 붙어 있으면 그것이 가리키는 함수가 후보이다.
    assert found["api_impl"].evidence == ["내보낸 심볼 `api_close`"]
    for name in ("on_event", "sub_1100"):
        assert (found[name].kinds, found[name].routes) == ([KIND_CALLBACK], [])
        assert found[name].evidence == ["함수 포인터 표 table@0x8000에 주소가 실려 있다"]
    assert found["compare"].evidence == ["주소가 0x1184에서 값으로 쓰인다"]
    for name in ("api_open", "api_impl", "on_event", "sub_1100", "compare"):
        assert found[name].group == GROUP_CALLER
    # 실행 파일의 `main`은 명령줄 인자를 받는다.
    assert (found["main"].kinds, found["main"].group, found["main"].routes) == (
        [KIND_MAIN],
        GROUP_DIRECT,
        ["cli-env"],
    )


def test_function_of_several_kinds_lists_all_and_takes_the_earliest_group(project, lab):
    elf, at = jni_elf()
    text = at["text"]
    lab.add(
        [fn(text + 0x80, "serve", calls=[imported("accept"), imported("read")])],
        name="libjni.so",
        elf=elf,
        head={"segments": jni_segments(at)},
        exports=[export("serve", text + 0x80)],
        pointer_slots=[slot(at["init"], text + 0x80, segment=".init_array")],
        address_taken={str(text + 0x80): [text + 0x10]},
    )
    lab.extract()
    (candidate,) = project.store.list_entry_candidates()
    assert candidate.kinds == [KIND_INPUT, KIND_EXPORT, KIND_CALLBACK, KIND_INIT]
    assert candidate.group == GROUP_DIRECT
    assert candidate.routes == ["exported-api", "file-parse", "network"]
    assert len(candidate.evidence) == 5


def test_tables_with_too_many_slots_are_not_callback_evidence(project, lab):
    """런타임이 모든 함수를 한 표에 담는 바이너리에서 모든 함수가 후보가 되는 것을 막는다."""
    configure(project, "[extract]\ncallback_table_max_slots = 2\n")
    lab.add(
        [fn(0x1000 + 0x40 * n, f"method_{n}") for n in range(5)],
        pointer_slots=[
            *[slot(0x8000 + 8 * n, 0x1000 + 0x40 * n) for n in range(3)],
            *[slot(0x9000 + 8 * n, 0x10C0 + 0x40 * n, group=1) for n in range(2)],
        ],
    )
    summary = lab.extract()
    assert set(candidates(project)) == {"method_3", "method_4"}
    found = find_entry_candidates(project)
    assert (found.candidates, found.skipped_tables, found.skipped_slots) == (2, 1, 3)
    assert describe(found)[-1] == (
        "칸이 많은 표 1개(칸 3개)는 콜백 후보의 근거로 쓰지 않았다 "
        "(설정 extract.callback_table_max_slots)"
    )
    assert f"[진입점 후보] {describe(found)[-1]}" in summary.notes
    # 후보에서 빠졌을 뿐, 표와 그것이 가리키는 함수는 모두 검토 대상이다.
    assert {unit.scope for unit in units(project).values()} == {Scope.IN_SCOPE}


def test_candidates_never_change_the_review_scope(project, lab):
    """SRF-02: 후보는 보조 인덱스이다. 후보가 아닌 함수도, 뺀 함수의 후보도 그대로이다."""
    lab.add(
        [
            fn(0x1000, "on_packet", calls=[imported("recv")]),
            fn(0x1040, "quiet"),
            fn(0x1080, "_init"),
            fn(0x10C0),
        ],
        exports=[export("_init", 0x1080)],
    )
    summary = lab.extract()
    before = {name: (unit.scope, unit.exclusion_reason) for name, unit in units(project).items()}
    assert before == {
        "on_packet": (Scope.IN_SCOPE, None),
        "quiet": (Scope.IN_SCOPE, None),
        "_init": (Scope.EXCLUDED, ExclusionReason.RUNTIME),
        "sub_10C0": (Scope.IN_SCOPE, None),
    }
    counts = project.store.coverage_counts()
    found = find_entry_candidates(project)
    assert found.by_group == {GROUP_DIRECT: 1, GROUP_CALLER: 1}
    assert set(candidates(project)) == {"on_packet", "_init"}
    assert {n: (u.scope, u.exclusion_reason) for n, u in units(project).items()} == before
    assert project.store.coverage_counts() == counts
    lines = describe(found)
    assert lines[0].startswith("진입점 후보 2개 (직접 입력 1개, 호출자 의존 1개, 입력 없음 0개)")
    assert lines[1] == "후보는 조사의 순서와 표시에만 쓰며 검토 범위를 줄이지 않는다"
    assert "control-spec.toml" in lines[2]
    assert all(f"[진입점 후보] {line}" in summary.notes for line in lines)


def test_binary_without_candidates_says_so(project, lab):
    lab.add([fn(0x1000, "quiet")])
    summary = lab.extract()
    assert project.store.list_entry_candidates() == []
    assert "[진입점 후보] 진입점 후보가 없다" in summary.notes


# ---------------------------------------------------------------- 함수의 무리 (SCP-16, T1-09)


def node(unit_id: str, name: str, *flags: str, kind: UnitKind = UnitKind.NATIVE_FUNCTION) -> dict:
    return {"unit_id": unit_id, "name": name, "kind": kind, "flags": list(flags)}


def test_closed_cluster_is_a_candidate_and_adopts_the_unnamed_code_only_it_calls():
    graph = {"inflate": {"inflate_fast", "anon"}, "anon": {"deep"}, "app": {"shared"}}
    graph["inflate_fast"] = {"shared"}
    nodes = [
        node("inflate", "inflate"),
        node("inflate_fast", "inflate_fast"),
        node("anon", "sub_1000", FLAG_AUTO_NAME),
        node("deep", "sub_2000", FLAG_AUTO_NAME),
        node("shared", "sub_3000", FLAG_AUTO_NAME),  # 자체 코드도 부르므로 넣지 않는다
        node("lonely", "sub_4000", FLAG_AUTO_NAME),  # 아무도 부르지 않으면 넣지 않는다
        node("app", "app_main"),
    ]
    (cluster,) = find_clusters(nodes, graph, set())
    assert cluster.known.id == "zlib"
    assert cluster.members == {"inflate", "inflate_fast", "anon", "deep"}
    assert (cluster.named, cluster.adopted, cluster.dropped) == (2, 2, 0)
    assert cluster.samples == ["inflate", "inflate_fast"]


def test_functions_that_call_own_code_leave_the_cluster():
    """자체 코드를 부르는 함수는 무리에서 빠지고, 그것을 부르는 함수도 같은 까닭으로 빠진다."""
    graph = {"deflate": {"inflate"}, "inflate": {"app_log", "inflate_fast"}}
    nodes = [
        node("deflate", "deflate"),
        node("inflate", "inflate"),
        node("inflate_fast", "inflate_fast"),
        node("app_log", "app_log"),
    ]
    (cluster,) = find_clusters(nodes, graph, set())
    assert cluster.members == {"inflate_fast"}
    assert (cluster.named, cluster.dropped) == (3, 2)
    assert cluster.blockers == {"app_log": 1, "inflate": 1}


def test_cluster_whose_every_function_calls_own_code_is_not_a_candidate():
    graph = {"inflate": {"app_log"}, "deflate": {"app_log"}}
    nodes = [node("inflate", "inflate"), node("deflate", "deflate"), node("app_log", "app_log")]
    assert find_clusters(nodes, graph, set()) == []


def test_calls_through_a_table_count_when_deciding_whether_a_cluster_is_closed():
    """표의 데이터 단위는 투명하다. 표를 참조하면 표가 가리키는 함수를 부르는 것이다."""
    graph = {"inflate": {"table"}, "table": {"app_alloc"}}
    nodes = [
        node("inflate", "inflate"),
        node("inflate_fast", "inflate_fast"),
        node("table", "table", kind=UnitKind.DATA),
        node("app_alloc", "app_alloc"),
    ]
    (cluster,) = find_clusters(nodes, graph, set())
    assert cluster.members == {"inflate_fast"}


def test_runtime_code_and_thunks_do_not_open_a_cluster():
    graph = {"inflate": {"memcpy", "j_free"}}
    nodes = [
        node("inflate", "inflate"),
        node("memcpy", "memcpy"),
        node("j_free", "j_free", FLAG_THUNK),
    ]
    (cluster,) = find_clusters(nodes, graph, {"memcpy"})
    assert cluster.members == {"inflate"}
    # 런타임 코드로 가리지 않았다면 이름 있는 자체 코드이므로 무리가 열린다.
    assert find_clusters(nodes, graph, set()) == []


def test_function_belongs_to_one_cluster_only():
    nodes = [node("png_read", "png_read_info"), node("inflate", "inflate")]
    found = {c.known.id: c.members for c in find_clusters(nodes, {"png_read": {"inflate"}}, set())}
    assert found == {"zlib": {"inflate"}, "libpng": {"png_read"}}


def test_version_marks_are_read_from_the_string_table():
    found = find_versions(
        [
            (0x8000, 10, "hello"),
            (0x8100, 50, ZLIB_MARK),
            (0x8200, 22, PNG_MARK),
            (0x8300, 90, SQLITE_MARK),
        ]
    )
    assert found["zlib"] == ("1.2.11", 0x8100, 50, ZLIB_MARK)
    assert found["libpng"][0] == "1.6.37"
    # 표지는 있으나 버전을 읽을 수 없는 꼴이면 버전을 비운다.
    assert found["sqlite"][0] is None
    assert set(found) == {"zlib", "libpng", "sqlite"}


# ---------------------------------------------------------------- 구성요소의 승인 (SCP-02, SCP-17)


def zlib_records() -> list[dict]:
    """자체 코드와, 그 안에 정적으로 링크된 zlib."""
    return [
        fn(0x1000, "app_main", calls=[call(0x1100, "inflate"), call(0x1080, "__stack_chk_fail")]),
        fn(0x1040, "app_table_user", refs=[0x8000]),
        fn(0x1080, "__stack_chk_fail"),
        fn(0x1100, "inflate", calls=[call(0x1140, "inflate_fast"), call(0x1200)], refs=[0x8810]),
        fn(0x1140, "inflate_fast"),
        fn(0x1180, "deflate", calls=[call(0x1140, "inflate_fast")]),
        fn(0x11C0, "adler32"),
        fn(0x1200),
    ]


ZLIB_TABLES = {
    "exports": [export("deflate", 0x1180), export("app_main", 0x1000)],
    "strings": [string(0x8800, ZLIB_MARK)],
    "pointer_slots": [slot(0x8000, 0x11C0)],
}
ZLIB_FUNCTIONS = ("inflate", "inflate_fast", "deflate", "adler32", "sub_1200")


def test_component_candidate_stays_in_scope_until_the_user_decides(project, lab):
    lab.add(zlib_records(), **ZLIB_TABLES)
    summary = lab.extract()
    (component,) = project.store.list_components()
    assert (component.binary_id, component.name, component.label) == ("B-000001", "zlib", "zlib")
    assert (component.version, component.functions) == ("1.2.11", 5)
    assert component.version_evidence == "버전 문자열 (주소 0x8800)"
    assert (component.approved, component.treatment, component.whole_binary) == (False, None, False)
    assert component.evidence == [
        "이름이 맞는 함수 4개 (`inflate`, `inflate_fast`, `deflate`, `adler32` 따위)",
        f"문자열 `{ZLIB_MARK}` (주소 0x8800), 그것을 참조하는 함수 1개",
        "이름이 지워졌으나 이 무리에서만 불리는 함수 1개",
        CLOSED_NOTE,
    ]
    found = units(project)
    assert {name for name, unit in found.items() if unit.component == "zlib"} == set(ZLIB_FUNCTIONS)
    # SCP-02: 승인하기 전에는 자체 코드로 두고 검토 대상에 남긴다.
    for name in ZLIB_FUNCTIONS:
        assert (found[name].scope, found[name].boundary) == (Scope.IN_SCOPE, False)

    key = pending_key(project, REQUEST_PREFIX)
    assert key.startswith(f"{REQUEST_PREFIX}{sha16(project)}:")
    request = request_for(project, REQUEST_PREFIX)
    assert request.type is RequestType.DECISION and request.blocking
    assert request.options == [TREATMENT_LOOKUP, TREATMENT_FULL]
    assert "libgame.so(B-000001)에서 공개 라이브러리로 보이는 것 1개를 가렸다" in request.reason
    assert "  - zlib 1.2.11 [zlib]: 함수 5개. 근거: 이름이 맞는 함수 4개" in request.reason
    assert "scope.full_review_components" in request.todo
    assert "[구성요소] libgame.so: zlib 1.2.11 후보, 함수 5개 (응답을 기다림)" in summary.notes


def test_lookup_only_takes_the_component_out_except_its_boundary_code(project, lab):
    lab.add(zlib_records(), **ZLIB_TABLES)
    lab.extract()
    answer(project, REQUEST_PREFIX, TREATMENT_LOOKUP)
    summary = lab.extract()
    (component,) = project.store.list_components()
    assert (component.approved, component.treatment) == (True, TREATMENT_LOOKUP)
    found = units(project)
    for name in ("inflate_fast", "adler32", "sub_1200"):
        assert found[name].scope is Scope.EXCLUDED
        assert found[name].exclusion_reason is ExclusionReason.OPEN_SOURCE
        assert found[name].scope_evidence == "zlib 1.2.11 [zlib]. 사용자가 `조회만`으로 승인했다"
        assert found[name].layer is None
    # SCP-12: 자체 코드가 직접 부르는 함수와 대상이 내보내는 함수는 경계 코드로 남는다.
    assert (found["inflate"].scope, found["inflate"].boundary) == (Scope.IN_SCOPE, True)
    assert found["inflate"].scope_evidence == EVIDENCE_CALLED
    assert (found["deflate"].scope, found["deflate"].boundary) == (Scope.IN_SCOPE, True)
    assert found["deflate"].scope_evidence == EVIDENCE_EXPORTED
    # 표를 거쳐 부르는 것은 직접 호출이 아니다. 런타임 코드도 경계 코드가 아니다.
    assert not found["adler32"].boundary and not found["__stack_chk_fail"].boundary
    assert found["app_main"].boundary is False and found["app_main"].scope is Scope.IN_SCOPE
    (note,) = [n for n in summary.notes if n.startswith("[분류] 검토 대상")]
    assert note == (
        "[분류] 검토 대상 5개, 런타임 코드 1개, 식별된 오픈소스 3개, 경계 코드 2개 "
        "(경계 코드: 내보낸 함수 1개, 자체 코드가 직접 부르는 함수 1개), 층 2개"
    )
    # COV-06: 경계 코드는 분모에 남는다.
    assert project.store.coverage_counts()["total_units"] == 5
    assert project.store.exclusion_counts() == {"런타임 코드": 1, "식별된 오픈소스": 3}
    assert not [key for key in project.requests.pending_keys() if key.startswith(REQUEST_PREFIX)]
    assert "[구성요소] libgame.so: zlib 1.2.11 후보, 함수 5개 (조회만)" in summary.notes


def test_full_review_keeps_the_component_in_scope(project, lab):
    lab.add(zlib_records(), **ZLIB_TABLES)
    lab.extract()
    answer(project, REQUEST_PREFIX, TREATMENT_FULL)
    lab.extract()
    (component,) = project.store.list_components()
    assert (component.approved, component.treatment) == (True, TREATMENT_FULL)
    found = units(project)
    for name in ZLIB_FUNCTIONS:
        assert (found[name].scope, found[name].boundary) == (Scope.IN_SCOPE, False)
        assert found[name].component == "zlib"
    assert project.requests.pending(blocking_only=True) == []


def two_component_records() -> list[dict]:
    return [
        fn(0x1000, "app_main"),
        fn(0x1100, "inflate", refs=[0x8800]),
        fn(0x1140, "inflate_fast"),
        fn(0x1180, "png_read_info", refs=[0x8900]),
        fn(0x11C0, "png_error"),
    ]


def test_components_listed_for_full_review_are_read_even_under_lookup_only(project, lab):
    """SCP-17: 승인한 것 가운데 고른 것만 모두 읽는다."""
    configure(project, '[scope]\nfull_review_components = ["libpng"]\n')
    lab.add(two_component_records(), strings=[string(0x8800, ZLIB_MARK), string(0x8900, PNG_MARK)])
    lab.extract()
    request = request_for(project, REQUEST_PREFIX)
    assert "공개 라이브러리로 보이는 것 2개" in request.reason
    assert "libpng 1.6.37 [libpng]" in request.reason and "zlib 1.2.11 [zlib]" in request.reason
    answer(project, REQUEST_PREFIX, TREATMENT_LOOKUP)
    lab.extract()
    treatment = {c.name: (c.approved, c.treatment) for c in project.store.list_components()}
    assert treatment == {"libpng": (True, TREATMENT_FULL), "zlib": (True, TREATMENT_LOOKUP)}
    assert scope_of(project, "png_read_info") == (Scope.IN_SCOPE, None)
    assert scope_of(project, "png_error") == (Scope.IN_SCOPE, None)
    assert scope_of(project, "inflate") == (Scope.EXCLUDED, ExclusionReason.OPEN_SOURCE)
    assert scope_of(project, "inflate_fast") == (Scope.EXCLUDED, ExclusionReason.OPEN_SOURCE)


def test_function_named_as_own_code_stays_in_scope_inside_an_approved_component(project, lab):
    """SCP-08: 잘못 가린 함수는 scope.own_functions에 적으면 자체 코드로 남는다."""
    configure(project, '[scope]\nown_functions = ["inflate_f*"]\n')
    lab.add(two_component_records(), strings=[string(0x8800, ZLIB_MARK)])
    lab.extract()
    answer(project, REQUEST_PREFIX, TREATMENT_LOOKUP)
    lab.extract()
    kept = units(project)["inflate_fast"]
    assert (kept.scope, kept.boundary) == (Scope.IN_SCOPE, False)
    assert kept.scope_evidence == "자체 코드: 설정의 scope.own_functions `inflate_f*`에 해당한다"
    assert scope_of(project, "inflate") == (Scope.EXCLUDED, ExclusionReason.OPEN_SOURCE)


def test_cluster_that_calls_own_code_gives_no_candidate_and_no_request(project, lab):
    lab.add(
        [
            fn(0x1000, "app_log"),
            fn(0x1100, "inflate", calls=[call(0x1000, "app_log")]),
            fn(0x1140, "deflate", calls=[call(0x1100, "inflate")]),
        ]
    )
    lab.extract()
    assert project.store.list_components() == []
    assert project.requests.pending() == []
    assert {unit.component for unit in units(project).values()} == {None}


def test_approval_does_not_carry_over_when_the_candidates_change(project, lab):
    """승인은 보인 후보의 목록에 대한 것이다. 목록이 바뀌면 다시 묻고, 그동안은 검토 대상이다."""
    lab.add(
        [
            fn(0x1000, "app_log"),
            fn(0x1100, "inflate", calls=[call(0x1000, "app_log")]),
            fn(0x1140, "inflate_fast"),
        ]
    )
    lab.extract()
    assert project.store.list_components()[0].functions == 1
    first = answer(project, REQUEST_PREFIX, TREATMENT_LOOKUP)
    lab.extract()
    assert scope_of(project, "inflate_fast") == (Scope.EXCLUDED, ExclusionReason.OPEN_SOURCE)

    # `app_log`를 런타임 코드로 가리면 `inflate`가 무리에 남아 후보의 함수 수가 달라진다.
    configure(project, '[scope]\nruntime_names = ["app_log"]\n')
    lab.extract()
    (component,) = project.store.list_components()
    assert (component.functions, component.approved, component.treatment) == (2, False, None)
    assert pending_key(project, REQUEST_PREFIX) != first
    assert scope_of(project, "inflate_fast") == (Scope.IN_SCOPE, None)
    assert scope_of(project, "inflate") == (Scope.IN_SCOPE, None)


def test_whole_binary_library_is_identified_by_its_file_name(project, lab):
    """SCP-01, SCP-17: 통째로 공개 라이브러리인 대상. 조회만 할지 전수 검토할지를 묻는다."""
    lab.add(
        [fn(0x1000, "inflate", calls=[call(0x1040)]), fn(0x1040), fn(0x1080, "gzopen")],
        name="libz.so.1",
        exports=[export("inflate", 0x1000)],
        strings=[string(0x8800, ZLIB_MARK)],
    )
    lab.extract()
    (component,) = project.store.list_components()
    assert (component.name, component.whole_binary, component.functions) == ("zlib", True, 3)
    assert component.version == "1.2.11"
    assert component.evidence[0] == "파일 이름이 `libz.so*`에 해당한다"
    request = request_for(project, REQUEST_PREFIX)
    assert request.blocking and "대상 바이너리 전체. 함수 3개" in request.reason
    assert {unit.scope for unit in units(project).values()} == {Scope.IN_SCOPE}

    answer(project, REQUEST_PREFIX, TREATMENT_LOOKUP)
    lab.extract()
    # 대상이 내보내는 함수는 경계 코드로 남고, 나머지는 빠진다.
    assert units(project)["inflate"].boundary
    assert scope_of(project, "sub_1040") == (Scope.EXCLUDED, ExclusionReason.OPEN_SOURCE)
    assert scope_of(project, "gzopen") == (Scope.EXCLUDED, ExclusionReason.OPEN_SOURCE)


def test_file_name_settings_add_and_override_whole_binary_libraries(project, lab):
    """SCP-13: 사용자가 파일 이름 패턴을 더하거나, 자체 코드라고 덮어쓴다."""
    configure(
        project, '[scope]\nthird_party_native = ["libvendor*.so"]\nown_native = ["libz.so*"]\n'
    )
    lab.add([fn(0x1000, "vendor_init")], name="libvendor2.so")
    lab.add([fn(0x1000, "inflate"), fn(0x1040, "app_patch")], name="libz.so.1")
    lab.extract()
    found = {c.name: c for c in project.store.list_components()}
    assert set(found) == {"file:libvendor2.so", "zlib"}
    vendor = found["file:libvendor2.so"]
    assert (vendor.whole_binary, vendor.label, vendor.version) == (
        True,
        "사용자 설정(third_party_native)",
        None,
    )
    assert vendor.evidence == ["파일 이름이 `libvendor*.so`에 해당한다"]
    # 자체 코드라고 적은 대상은 통째로 가리지 않고, 함수의 무리로만 가린다.
    assert (found["zlib"].whole_binary, found["zlib"].functions) == (False, 1)
    assert units(project)["app_patch"].component is None


# ---------------------------------------------------------------- 분류 (SCP-05 ~ SCP-08, T1-08)


def evidence_of(project, name: str) -> str | None:
    return units(project)[name].scope_evidence


def test_runtime_code_and_thunks_are_excluded_with_their_reason(project, lab):
    configure(project, '[scope]\nruntime_names = ["my_rt_*"]\n')
    lab.add(
        [
            fn(0x1000, "app_main"),
            fn(0x1040, "__stack_chk_fail"),
            fn(0x1080, "_start"),
            fn(0x10C0, "memcpy"),
            fn(0x1100, "_ZNSt6vectorIiE9push_backEi", full_name="std::vector<int>::push_back(int)"),
            # 풀어 쓴 이름으로는 알 수 없어도, 풀어 쓰기 전의 이름이 맞으면 가린다.
            fn(0x1140, "_Znwm", full_name="allocate(unsigned long)"),
            fn(0x1180, "my_rt_helper"),
            fn(0x11C0, "marked_by_ida", library=True),
            fn(0x1200),
            thunk(0x1240, "j_app_main", 0x1000),
        ]
    )
    summary = lab.extract()
    assert scope_of(project, "app_main") == (Scope.IN_SCOPE, None)
    # IDA가 라이브러리 함수로 표시한 것만으로는 빼지 않는다. 이름이 지워진 함수는 자체 코드로 둔다.
    assert scope_of(project, "marked_by_ida") == (Scope.IN_SCOPE, None)
    assert scope_of(project, "sub_1200") == (Scope.IN_SCOPE, None)
    runtime = {
        "__stack_chk_fail": "컴파일러 보조 함수. 이름이 `__stack_chk_fail`에 해당한다",
        "_start": "시작·종료 코드. 이름이 `_start`에 해당한다",
        "memcpy": "C 표준 라이브러리. 이름이 `memcpy`에 해당한다",
        "std::vector<int>::push_back(int)": "C++ 표준 라이브러리. 이름이 `std::*`에 해당한다",
        "allocate(unsigned long)": "C++ 표준 라이브러리. 이름이 `_Znwm*`에 해당한다",
        "my_rt_helper": "사용자 설정(runtime_names). 이름이 `my_rt_*`에 해당한다",
    }
    for name, evidence in runtime.items():
        assert scope_of(project, name) == (Scope.EXCLUDED, ExclusionReason.RUNTIME)
        assert evidence_of(project, name) == evidence
    assert scope_of(project, "j_app_main") == (Scope.EXCLUDED, ExclusionReason.THUNK)
    assert evidence_of(project, "j_app_main").startswith("다른 함수로 넘기기만 하는 함수이다")
    # SCP-05, COV-06: 뺀 함수의 수와 사유가 범주별로 남는다.
    assert project.store.exclusion_counts() == {"런타임 코드": 6, "연결용 함수": 1}
    assert any(
        note.startswith("[분류] 검토 대상 3개, 런타임 코드 6개, 연결용 함수 1개")
        for note in summary.notes
    )


def test_exclusion_settings_and_overrides_decide_before_anything_else(project, lab):
    """SCP-07, SCP-08: 제외 패턴과 주소 범위, 그리고 그것을 이기는 재정의."""
    configure(
        project,
        "[scope]\n"
        'exclude_patterns = ["legacy_*", "table"]\n'
        'exclude_ranges = ["libgame.so:0x1100-0x1200", "libother.so:0x1000-0x3000"]\n'
        'own_functions = ["legacy_keep", "memcpy"]\n'
        'own_ranges = ["libgame.so:0x1140-0x1180"]\n',
    )
    lab.add(
        [
            fn(0x1000, "legacy_old"),
            fn(0x1040, "legacy_keep"),
            fn(0x1080, "memcpy"),
            fn(0x1100, "in_range"),
            fn(0x1140, "in_own_range"),
            fn(0x1180, "last_in_range"),
            fn(0x1200, "after_range"),
        ],
        pointer_slots=[slot(0x8000, 0x1200)],
    )
    lab.extract()
    not_selected = (Scope.EXCLUDED, ExclusionReason.NOT_SELECTED)
    assert scope_of(project, "legacy_old") == not_selected
    assert evidence_of(project, "legacy_old") == (
        "설정의 scope.exclude_patterns `legacy_*`에 해당한다"
    )
    assert scope_of(project, "table") == not_selected  # 데이터 단위에도 같은 설정이 듣는다
    assert scope_of(project, "in_range") == not_selected
    assert evidence_of(project, "in_range") == (
        "설정의 scope.exclude_ranges `libgame.so:0x1100-0x1200`에 든다"
    )
    assert scope_of(project, "last_in_range") == not_selected
    assert scope_of(project, "after_range") == (Scope.IN_SCOPE, None)  # 끝은 포함하지 않는다
    # 재정의가 제외 패턴, 제외 범위, 런타임 코드의 이름 꼴을 이긴다.
    assert scope_of(project, "legacy_keep") == (Scope.IN_SCOPE, None)
    assert scope_of(project, "memcpy") == (Scope.IN_SCOPE, None)
    assert evidence_of(project, "memcpy") == (
        "자체 코드: 설정의 scope.own_functions `memcpy`에 해당한다"
    )
    assert scope_of(project, "in_own_range") == (Scope.IN_SCOPE, None)
    assert evidence_of(project, "in_own_range") == (
        "자체 코드: 설정의 scope.own_ranges `libgame.so:0x1140-0x1180`에 든다"
    )
    assert project.store.exclusion_counts() == {"검토하지 않기로 한 범위": 4}

    # 설정을 되돌리면 분류가 따라 바뀐다.
    configure(project, "")
    lab.extract()
    assert scope_of(project, "memcpy") == (Scope.EXCLUDED, ExclusionReason.RUNTIME)
    for name in ("legacy_old", "table", "in_range", "last_in_range", "in_own_range"):
        assert scope_of(project, name) == (Scope.IN_SCOPE, None)
        assert evidence_of(project, name) is None


def narrow_records(lab) -> None:
    lab.add(
        [
            fn(0x1000, "app_main"),
            fn(0x1040, "helper"),
            fn(0x1080, "other"),
            fn(0x10C0, "__stack_chk_fail"),
        ],
        pointer_slots=[slot(0x8000, 0x1080)],
    )
    lab.add([fn(0x1000, "app_codec")], name="libcodec.so")


def test_only_settings_narrow_the_scope_and_can_be_undone(project, lab):
    """SCP-14: 고르지 않은 단위는 읽지 않고 `검토하지 않기로 한 범위`로 뺀다."""
    narrow_records(lab)
    lab.extract()
    assert project.store.coverage_counts()["total_units"] == 5

    configure(
        project,
        "[scope]\n"
        'only_binaries = ["libgame.so"]\n'
        'only_functions = ["app_*"]\n'
        'only_ranges = ["libgame.so:0x1040-0x1080"]\n',
    )
    lab.extract()
    not_selected = (Scope.EXCLUDED, ExclusionReason.NOT_SELECTED)
    # 이름이 맞거나 범위에 든 것만 남는다. 고르지 않은 대상의 것은 이름이 맞아도 빠진다.
    assert scope_of(project, "app_main") == (Scope.IN_SCOPE, None)
    assert scope_of(project, "helper") == (Scope.IN_SCOPE, None)
    assert scope_of(project, "other") == not_selected
    assert scope_of(project, "table") == not_selected
    assert scope_of(project, "app_codec") == not_selected
    assert evidence_of(project, "other") == (
        "설정의 scope.only_binaries, only_functions, only_ranges로 좁힌 범위에 들지 않는다"
    )
    # 다른 사유로 빠진 것은 그 사유 그대로이다.
    assert scope_of(project, "__stack_chk_fail") == (Scope.EXCLUDED, ExclusionReason.RUNTIME)
    assert project.store.coverage_counts()["total_units"] == 2
    assert project.store.exclusion_counts() == {"검토하지 않기로 한 범위": 3, "런타임 코드": 1}

    configure(project, '[scope]\nonly_binaries = ["libcodec.so"]\n')
    lab.extract()
    assert scope_of(project, "app_codec") == (Scope.IN_SCOPE, None)
    assert scope_of(project, "app_main") == not_selected

    configure(project, "")
    lab.extract()
    assert project.store.coverage_counts()["total_units"] == 5
    assert project.store.exclusion_counts() == {"런타임 코드": 1}


def big_table_project(project, lab):
    configure(project, "[extract]\nbig_table_slots = 2\n")
    lab.add(
        [fn(0x1000 + 0x40 * n, f"method_{n}") for n in range(4)],
        pointer_slots=[
            *[slot(0x8000 + 8 * n, 0x1000 + 0x40 * n) for n in range(3)],
            *[slot(0x9000 + 8 * n, 0x1000 + 0x40 * n, group=1) for n in range(2)],
        ],
    )
    return lab.extract()


def test_big_pointer_table_is_asked_about_and_stays_in_scope_meanwhile(project, lab):
    big_table_project(project, lab)
    key = pending_key(project, BIG_TABLE_PREFIX)
    assert key.startswith(f"{BIG_TABLE_PREFIX}{sha16(project)}:")
    request = request_for(project, BIG_TABLE_PREFIX)
    assert request.type is RequestType.DECISION and request.blocking
    assert request.options == [BIG_TABLE_SKIP, BIG_TABLE_REVIEW]
    assert "libgame.so에 칸이 2개를 넘는 함수 포인터 표가 1개 있다" in request.reason
    assert "  - table@0x8000: 칸 3개" in request.reason and "table@0x9000" not in request.reason
    assert "extract.big_table_slots" in request.todo
    # 응답하기 전에는 검토 대상에 둔다.
    assert {unit.scope for unit in all_units(project)} == {Scope.IN_SCOPE}


@pytest.mark.parametrize("choice", [BIG_TABLE_SKIP, BIG_TABLE_REVIEW])
def test_big_pointer_table_is_handled_per_the_answer(project, lab, choice):
    big_table_project(project, lab)
    answer(project, BIG_TABLE_PREFIX, choice)
    summary = lab.extract()
    found = {unit.symbol: unit for unit in all_units(project)}
    big, small = found["table@0x8000"], found["table@0x9000"]
    assert small.scope is Scope.IN_SCOPE
    if choice == BIG_TABLE_SKIP:
        assert (big.scope, big.exclusion_reason) == (Scope.EXCLUDED, ExclusionReason.NOT_SELECTED)
        assert big.scope_evidence.startswith("칸이 3개인 함수 포인터 표이다. 사용자가 검토에서")
        assert any("칸이 2개를 넘는 표 1개를 사용자의 응답에 따라" in n for n in summary.notes)
    else:
        assert big.scope is Scope.IN_SCOPE
    # 표가 가리키는 함수는 표와 관계없이 각각 검토 단위로 남는다.
    functions = [unit for unit in all_units(project) if unit.kind is UnitKind.NATIVE_FUNCTION]
    assert len(functions) == 4 and all(unit.scope is Scope.IN_SCOPE for unit in functions)
    assert not [k for k in project.requests.pending_keys() if k.startswith(BIG_TABLE_PREFIX)]


def test_exclusion_list_names_what_was_left_out_and_why(project, lab):
    """SCP-03: 제외한 것의 이름, 판별 근거, 수를 증적 묶음에 목록으로 남긴다."""
    configure(project, '[scope]\nexclude_patterns = ["legacy_*"]\n')
    lab.add(
        [
            *zlib_records(),
            fn(0x1300, "legacy_a"),
            fn(0x1340, "legacy_b"),
            thunk(0x1380, "j_main", 0x1000),
        ],
        **ZLIB_TABLES,
    )
    lab.extract()
    answer(project, REQUEST_PREFIX, TREATMENT_LOOKUP)
    lab.extract()
    listing = read_json(project, EXCLUSIONS_JSON)
    assert listing == [
        {
            "binaries": ["libgame.so"],
            "name": "exclude_patterns `legacy_*`",
            "reason": "검토하지 않기로 한 범위",
            "samples": ["legacy_a", "legacy_b"],
            "units": 2,
        },
        {
            "binaries": ["libgame.so"],
            "name": "컴파일러 보조 함수",
            "reason": "런타임 코드",
            "samples": ["__stack_chk_fail"],
            "units": 1,
        },
        {
            # 경계 코드로 남은 함수는 목록에 들지 않는다.
            "binaries": ["libgame.so"],
            "name": "zlib [zlib]",
            "reason": "식별된 오픈소스",
            "samples": ["inflate_fast", "adler32", "sub_1200"],
            "units": 3,
        },
        {
            "binaries": ["libgame.so"],
            "name": "연결용 함수",
            "reason": "연결용 함수",
            "samples": ["j_main"],
            "units": 1,
        },
    ]
    recorded = {row["bundle_path"]: row for row in project.store.list_artifacts()}
    assert (recorded[EXCLUSIONS_JSON]["tool"], recorded[EXCLUSIONS_JSON]["tool_version"]) == (
        "sat",
        "unit-classifier",
    )


def test_classifying_again_changes_nothing(project, lab):
    lab.add(zlib_records(), **ZLIB_TABLES)
    lab.extract()
    answer(project, REQUEST_PREFIX, TREATMENT_LOOKUP)
    lab.extract()
    before = {name: unit.model_dump() for name, unit in units(project).items()}
    listing = (project.directory / "evidence" / EXCLUSIONS_JSON).read_bytes()
    summary = classify_units(project)
    assert (summary.changed, summary.units, summary.in_scope, summary.boundary) == (0, 9, 5, 2)
    assert summary.excluded == {"런타임 코드": 1, "식별된 오픈소스": 3}
    assert select_boundary(project).removed == 0
    assert classify_units(project).changed == 0
    assert {name: unit.model_dump() for name, unit in units(project).items()} == before
    assert (project.directory / "evidence" / EXCLUSIONS_JSON).read_bytes() == listing


def test_decisions_made_elsewhere_are_not_overwritten(project, lab):
    """면제, ABI 중복, 미확보, 중복, 검토 불가는 사용자나 추출 단계가 정한 것이다."""
    ghost = {"status": "no-function", "code": None, "ea": None, "text": "함수를 만들 수 없다"}
    lab.add(
        [
            fn(0x1000, "exempted"),
            fn(0x1040, "memcpy"),
            fn(0x1080, "other_abi"),
            fn(0x10C0, "packed"),
            fn(0x1100, "same"),
            fn(0x1140, "ghost", "no-function", decompile=ghost, asm=[], size=0, chunks=[]),
            fn(0x1180, "plain"),
        ]
    )
    lab.extract()
    fixed = {
        "exempted": ExclusionReason.EXEMPTED,
        "memcpy": ExclusionReason.EXEMPTED,  # 런타임 코드의 이름이어도 면제가 남는다
        "other_abi": ExclusionReason.ABI_DUPLICATE,
        "packed": ExclusionReason.UNOBTAINED,
        "same": ExclusionReason.DUPLICATE,
    }
    for name, reason in fixed.items():
        project.store.set_unit_scope(units(project)[name].id, Scope.EXCLUDED, reason, "시험")
    assert units(project)["ghost"].scope is Scope.UNREVIEWABLE

    configure(project, '[scope]\nexclude_patterns = ["*"]\n')
    summary = classify_units(project)
    assert summary.changed == 1 and summary.units == 7
    for name, reason in fixed.items():
        assert scope_of(project, name) == (Scope.EXCLUDED, reason)
        assert evidence_of(project, name) == "시험"
    assert units(project)["ghost"].scope is Scope.UNREVIEWABLE
    assert evidence_of(project, "ghost") == "디스어셈블리를 얻지 못함: 함수를 만들 수 없다"
    assert scope_of(project, "plain") == (Scope.EXCLUDED, ExclusionReason.NOT_SELECTED)

    configure(project, "")
    lab.extract()
    for name, reason in fixed.items():
        assert scope_of(project, name) == (Scope.EXCLUDED, reason)
    assert scope_of(project, "plain") == (Scope.IN_SCOPE, None)


# ---------------------------------------------------------------- 경계 코드 (SCP-12)


def test_boundary_code_goes_away_when_it_is_no_longer_called(project, lab):
    lab.add(zlib_records(), **ZLIB_TABLES)
    lab.extract()
    answer(project, REQUEST_PREFIX, TREATMENT_LOOKUP)
    lab.extract()
    found = units(project)
    assert found["inflate"].boundary and found["deflate"].boundary

    # 자체 코드가 더는 부르지 않으면 경계 코드에서 빠지고, 분류를 다시 돌리면 제외로 돌아간다.
    project.store.execute(
        "DELETE FROM call_edges WHERE caller = ? AND callee = ?",
        [found["app_main"].id, found["inflate"].id],
    )
    summary = select_boundary(project)
    assert (summary.exported_units, summary.called_units, summary.removed) == (1, 0, 1)
    assert not units(project)["inflate"].boundary
    assert classify_units(project).boundary == 1
    assert scope_of(project, "inflate") == (Scope.EXCLUDED, ExclusionReason.OPEN_SOURCE)
    assert units(project)["deflate"].boundary  # 내보낸 함수는 그대로 경계 코드이다
    assert project.store.coverage_counts()["total_units"] == 4

    # 추출을 다시 실행해도 같은 결과로 모인다.
    lab.extract()
    assert scope_of(project, "inflate") == (Scope.EXCLUDED, ExclusionReason.OPEN_SOURCE)
    assert (units(project)["deflate"].scope, units(project)["deflate"].boundary) == (
        Scope.IN_SCOPE,
        True,
    )


def test_only_what_own_code_calls_directly_is_boundary_code(project, lab):
    """구성요소 안쪽으로 한 걸음 더 들어간 함수와, 경계 코드가 부르는 함수는 들이지 않는다."""
    lab.add(
        [
            fn(0x1000, "app_main", calls=[call(0x1100, "j_inflate")]),
            thunk(0x1100, "j_inflate", 0x1140),
            fn(0x1140, "inflate", calls=[call(0x1180, "inflate_fast")]),
            fn(0x1180, "inflate_fast", calls=[call(0x11C0, "inflate_table")]),
            fn(0x11C0, "inflate_table"),
        ]
    )
    lab.extract()
    answer(project, REQUEST_PREFIX, TREATMENT_LOOKUP)
    lab.extract()
    found = units(project)
    # 연결용 함수를 거쳐 불러도 직접 호출이다.
    assert (found["inflate"].scope, found["inflate"].boundary) == (Scope.IN_SCOPE, True)
    assert found["inflate"].scope_evidence == EVIDENCE_CALLED
    for name in ("inflate_fast", "inflate_table"):
        assert scope_of(project, name) == (Scope.EXCLUDED, ExclusionReason.OPEN_SOURCE)
        assert not found[name].boundary
    assert scope_of(project, "j_inflate") == (Scope.EXCLUDED, ExclusionReason.THUNK)
    # 층은 검토 대상끼리만 매긴다.
    assert (found["inflate"].layer, found["app_main"].layer) == (0, 1)


# ---------------------------------------------------------------- 원문을 얻지 못한 함수 (COV-07)

NO_FUNCTION = {"status": "no-function", "code": None, "ea": None, "text": "함수를 만들 수 없다"}


def ghost(va: int, name: str) -> dict:
    """이름표가 가리키지만 함수로 만들지 못한 주소. 디스어셈블리도 없다."""
    return fn(va, name, "no-function", decompile=NO_FUNCTION, asm=[], size=0, chunks=[])


def test_address_inside_another_function_is_left_to_that_function(project, lab):
    lab.add(
        [
            fn(0x1000, "outer", size=0x40, chunks=[[0x1000, 0x1040]]),
            ghost(0x1010, "inner"),
            fn(0x1040, "next"),
        ]
    )
    summary = lab.extract()
    inner = units(project)["inner"]
    assert (inner.scope, inner.exclusion_reason) == (Scope.EXCLUDED, ExclusionReason.DUPLICATE)
    assert inner.scope_evidence.startswith("`outer@0x1000`의 범위 안에 있는 주소이다")
    assert any("따로 함수가 되지 못한 주소 1개" in note for note in summary.notes)
    # 감싼 함수의 원문에 들어 있으므로 사용자에게 묻지 않는다.
    assert project.requests.pending() == []
    assert lab.extract().requests_created == []
    assert scope_of(project, "inner") == (Scope.EXCLUDED, ExclusionReason.DUPLICATE)


@pytest.mark.parametrize("choice", ["해당 항목 면제", "그대로 둔다"])
def test_function_without_any_source_is_exempted_only_by_the_user(project, lab, choice):
    """COV-07: `검토 불가`는 사용자가 면제하기 전까지 분모에 남는다."""
    lab.add([fn(0x1000, "plain"), ghost(0x2000, "lost_a"), ghost(0x2040, "lost_b")])
    lab.extract()
    lost = [units(project)[name] for name in ("lost_a", "lost_b")]
    assert all(unit.scope is Scope.UNREVIEWABLE for unit in lost)
    assert project.store.coverage_counts()["total_units"] == 3
    key = pending_key(project, "no-source:")
    assert key.startswith(f"no-source:{sha16(project)}:")
    request = request_for(project, "no-source:")
    assert request.type is RequestType.DECISION and request.blocking
    assert request.options == ["해당 항목 면제", "그대로 둔다"]
    assert request.affected_units == [unit.id for unit in lost]
    assert "원문(의사코드와 디스어셈블리)을 얻지 못한 함수가 2개 있다" in request.reason

    answer(project, "no-source:", choice)
    summary = lab.extract()
    assert summary.requests_created == [] and project.requests.pending() == []
    if choice == "해당 항목 면제":
        for name in ("lost_a", "lost_b"):
            assert scope_of(project, name) == (Scope.EXCLUDED, ExclusionReason.EXEMPTED)
        assert project.store.coverage_counts()["total_units"] == 1
    else:
        assert all(units(project)[n].scope is Scope.UNREVIEWABLE for n in ("lost_a", "lost_b"))
        assert project.store.coverage_counts()["total_units"] == 3


# ---------------------------------------------------------------- 알려진 취약점 (SCP-10, SCP-11)

PNG_REPOS = ("https://github.com/pnggroup/libpng", "https://github.com/glennrp/libpng")


def component(name: str, version: str | None = None, *, approved: bool = True, **more) -> Component:
    fields = dict(
        binary_id="B-000001",
        name=name,
        label=name,
        version=version,
        version_evidence="버전 문자열 (주소 0x8800)" if version else None,
        evidence=["시험"],
        functions=3,
        approved=approved,
        treatment=TREATMENT_LOOKUP if approved else None,
    )
    return Component(**{**fields, **more})


def save_components(project, *components: Component) -> None:
    for item in components:
        project.store.save_component(item)


def lookup_states(project) -> dict[str, str]:
    return {c.name: c.vuln_lookup for c in project.store.list_components()}


class FakeOsv:
    """OSV 서버를 흉내 내는 조회 함수. 받은 요청을 모두 적어 둔다.

    `records`는 저장소 주소 → {버전 → 그 버전에 걸리는 기록의 ID}이다. 버전 자리의 `None`은
    버전 없이 물었을 때 돌려줄, 그 저장소의 모든 기록이다.
    """

    def __init__(self, records: dict[str, dict[str | None, list[str]]] | None = None) -> None:
        self.records = records or {}
        self.calls: list[tuple[str, dict | None]] = []

    def __call__(self, url: str, body: dict | None = None) -> dict:
        self.calls.append((url, body))
        if url == f"{OSV_API}/v1/querybatch":
            results = []
            for query in body["queries"]:
                known = self.records.get(query["package"]["name"], {})
                ids = known.get(query.get("version"), [])
                results.append({"vulns": [{"id": vuln_id} for vuln_id in ids]})
            return {"results": results}
        vuln_id = url.rsplit("/", 1)[-1]
        return {"id": vuln_id, "summary": f"{vuln_id}의 요약", "modified": "2024-03-04T00:00:00Z"}

    @property
    def queries(self) -> list[dict]:
        return [query for _url, body in self.calls if body for query in body["queries"]]


def never(url, body=None):
    raise AssertionError(f"조회하면 안 된다: {url}")


def test_only_approved_components_with_a_repository_and_version_are_looked_up(project):
    save_components(
        project,
        component("zlib", "1.2.11"),
        component("libpng", "1.6.37", approved=False),
        component("freetype"),
        component("file:libvendor.so", "2.0"),
    )
    libraries, skipped = lookup_targets(project)
    assert libraries == [
        OsvLibrary(
            binary_id="B-000001",
            component="zlib",
            label="zlib",
            version="1.2.11",
            repos=(ZLIB_REPO,),
            evidence="버전 문자열 (주소 0x8800)",
        )
    ]
    assert skipped == {
        ("B-000001", "libpng"): "사용자가 승인하지 않은 후보이다",
        ("B-000001", "freetype"): "버전을 식별하지 못해 OSV에 조회하지 않았다",
        ("B-000001", "file:libvendor.so"): "상류 저장소를 알 수 없어 OSV에 조회하지 않았다",
    }
    # 조회할 것이 없으면 서버에 묻지 않는다.
    project.store.delete_component("B-000001", "zlib")
    summary = match_known_vulnerabilities(project, never)
    assert (summary.libraries, summary.skipped, summary.source) == (0, 3, None)
    assert summary.states == {STATE_NOT_QUERIED: 3}


def test_each_component_gets_one_of_the_lookup_states(project):
    """조회가 비었다고 취약점이 없는 것이 아니다. 왜 비었는지를 구성요소마다 적는다."""
    save_components(
        project,
        component("zlib", "1.2.11"),
        component("libpng", "1.6.37"),
        component("libexpat", "2.4.1"),
        component("freetype"),
    )
    fetch = FakeOsv(
        {
            ZLIB_REPO: {None: ["CVE-2018-25032", "CVE-2022-37434"], "1.2.11": ["CVE-2018-25032"]},
            PNG_REPOS[1]: {None: ["CVE-2019-7317"]},
        }
    )
    summary = match_known_vulnerabilities(project, fetch)
    assert (summary.libraries, summary.skipped, summary.source) == (3, 1, SOURCE_ONLINE)
    assert (summary.records, summary.registered, summary.error) == (1, 1, None)
    assert summary.request is None and summary.data_modified == "2024-03-04T00:00:00Z"
    assert summary.states == {
        STATE_NO_MATCH: 1,
        STATE_NO_RECORDS: 1,
        STATE_NOT_QUERIED: 1,
        STATE_MATCHED: 1,
    }
    assert lookup_states(project) == {
        "zlib": STATE_MATCHED,
        "libpng": STATE_NO_MATCH,
        "libexpat": STATE_NO_RECORDS,
        "freetype": STATE_NOT_QUERIED,
    }
    details = {c.name: c.vuln_lookup_detail for c in project.store.list_components()}
    assert details["zlib"] == f"{ZLIB_REPO}에 버전 1.2.11으로 물어 1건이 걸렸다"
    assert "기록 1건이 있으나 버전 1.6.37을 영향 범위에 넣은 것은 없다" in details["libpng"]
    assert "기록이 없다. 취약점이 없다는 뜻이 아니다" in details["libexpat"]
    assert details["freetype"] == "버전을 식별하지 못해 OSV에 조회하지 않았다"
    assert not any("취약점 없음" in text for text in details.values())
    meta = project.store.get_meta(META_VULN_DATA)
    assert (meta["source"], meta["records"]) == (SOURCE_ONLINE, 1)
    assert meta["repos"] == sorted([ZLIB_REPO, *PNG_REPOS, "https://github.com/libexpat/libexpat"])
    assert meta["newest_modified"] == "2024-03-04T00:00:00Z"


def broken_connection(url, body=None):
    raise OSError("연결이 거부되었다")


def short_answer(url, body=None):
    return {"results": []}


def cut_connection(url, body=None):
    raise http.client.IncompleteRead(b"{")


def list_answer(url, body=None):
    return []


@pytest.mark.parametrize("fetch", [broken_connection, short_answer, cut_connection, list_answer])
def test_failed_lookup_is_recorded_as_failed_and_asks_for_data(project, fetch):
    save_components(project, component("zlib", "1.2.11"), component("freetype"))
    summary = match_known_vulnerabilities(project, fetch)
    assert summary.error and summary.registered == 0
    assert summary.states == {STATE_NOT_QUERIED: 1, STATE_FAILED: 1}
    assert lookup_states(project) == {"zlib": STATE_FAILED, "freetype": STATE_NOT_QUERIED}
    assert project.store.list_findings(FindingKind.KNOWN_VULN) == []
    # 자료 공급 요청은 다른 작업을 막지 않는다. 다시 실패해도 요청이 쌓이지 않는다.
    (request,) = project.requests.pending()
    assert request.id == summary.request.id
    assert request.type is RequestType.MATERIAL and not request.blocking
    assert request.options == [OPTION_SUPPLIED, OPTION_SKIP]
    assert request.error_text == summary.error
    assert "OSV 서버 조회에 실패했다" in request.reason and "tools.vuln_data" in request.todo
    match_known_vulnerabilities(project, fetch)
    assert len(project.requests.history()) == 1


def test_matches_become_findings_marked_as_not_verified(project):
    """SCP-11, SCP-18: 버전 표기로만 대조했다. 수정 여부를 확인한 것처럼 적지 않는다."""
    save_components(project, component("zlib", "1.2.11"))
    fetch = FakeOsv({ZLIB_REPO: {None: ["CVE-2018-25032"], "1.2.11": ["CVE-2018-25032"]}})
    assert match_known_vulnerabilities(project, fetch).registered == 1
    (finding,) = project.store.list_findings(FindingKind.KNOWN_VULN)
    assert (finding.kind, finding.category) == (FindingKind.KNOWN_VULN, CATEGORY)
    assert CATEGORY == "알려진 취약점"
    assert finding.rationale == "zlib 1.2.11 [zlib]: CVE-2018-25032의 요약"
    assert finding.known_vuln.model_dump() == {
        "library": "zlib",
        "version": "1.2.11",
        "vuln_id": "CVE-2018-25032",
        "version_evidence": "버전 문자열 (주소 0x8800)",
        "binary_id": "B-000001",
        "component": "zlib",
        "repo": ZLIB_REPO,
        "patch_checked": False,
    }
    assert finding.unverified == [UNVERIFIED_BACKPORT, UNVERIFIED_PATCH, UNVERIFIED_REACH]
    assert UNVERIFIED_PATCH == "수정 여부를 원문으로 확인하지 않음"
    assert finding.verified == [
        "바이너리 안의 버전 표기로 OSV 서버에 물은 결과 이 버전이 영향 범위에 든다"
    ]
    assert (finding.location, finding.origin.stage) == ([], "S1")
    # 부실 코드와 따로 센다. 다시 조회해도 같은 기록을 두 번 등록하지 않는다.
    assert project.store.list_findings(FindingKind.SLOPPY) == []
    assert match_known_vulnerabilities(project, fetch).registered == 0
    assert len(project.store.list_findings()) == 1


def test_osv_is_asked_with_the_repository_and_version_only(project):
    """NFR-07: 보내는 것은 대응표의 저장소 주소와 상류 버전뿐이다. 상대는 OSV 하나이다."""
    save_components(project, component("zlib", "1.2.11"), component("libpng", "1.6.37"))
    fetch = FakeOsv({ZLIB_REPO: {"1.2.11": ["CVE-2018-25032"]}})
    match_known_vulnerabilities(project, fetch)
    assert [url for url, _ in fetch.calls] == [
        f"{OSV_API}/v1/querybatch",
        f"{OSV_API}/v1/vulns/CVE-2018-25032",
    ]
    # 저장소 주소마다 버전을 넣은 질의와, 빈 결과의 뜻을 가릴 버전 없는 질의를 함께 보낸다.
    assert fetch.queries == [
        query
        for repo, version in (
            (PNG_REPOS[0], "1.6.37"),
            (PNG_REPOS[1], "1.6.37"),
            (ZLIB_REPO, "1.2.11"),
        )
        for query in (
            {"package": {"name": repo, "ecosystem": "GIT"}, "version": version},
            {"package": {"name": repo, "ecosystem": "GIT"}},
        )
    ]
    sent = json.dumps([body for _url, body in fetch.calls], ensure_ascii=False)
    assert "B-000001" not in sent and "0x8800" not in sent and "libgame" not in sent


def test_osv_pages_are_followed():
    pages = iter(
        [
            {"results": [{"vulns": [{"id": "CVE-1"}], "next_page_token": "more"}, {"vulns": []}]},
            {"results": [{"vulns": [{"id": "CVE-2"}]}]},
        ]
    )
    asked = []

    def fetch(url, body=None):
        asked.append((url, body))
        return next(pages) if body else {"id": url.rsplit("/", 1)[-1]}

    library = OsvLibrary("B-000001", "zlib", "zlib", "1.2.11", (ZLIB_REPO,), "버전 문자열")
    lookups, records = query_osv([library], fetch)
    assert lookups[library].matched == {"CVE-1": ZLIB_REPO, "CVE-2": ZLIB_REPO}
    assert sorted(records) == ["CVE-1", "CVE-2"]
    assert asked[1][1] == {
        "queries": [
            {
                "package": {"name": ZLIB_REPO, "ecosystem": "GIT"},
                "version": "1.2.11",
                "page_token": "more",
            }
        ]
    }


def test_lookup_goes_to_the_osv_server_only():
    """NFR-07: 조회 상대는 고정된 주소 하나뿐이다. 다른 주소는 연결하기 전에 막는다."""
    with pytest.raises(ValueError, match="허용하지 않은 주소"):
        http_json("https://example.invalid/v1/querybatch", {})
    with pytest.raises(ValueError, match="허용하지 않은 주소"):
        http_json(f"{OSV_API}.example.invalid/v1/querybatch", {})


def osv_record(vuln_id: str, repo: str, versions: list[str], modified: str = "2022-03-28") -> dict:
    return {
        "id": vuln_id,
        "summary": f"{vuln_id}의 요약",
        "modified": modified,
        "affected": [
            {"ranges": [{"type": "GIT", "repo": repo, "events": []}], "versions": versions}
        ],
    }


@pytest.mark.parametrize(
    ("repo", "versions", "expected"),
    [
        (ZLIB_REPO, ["v1.2.10", "v1.2.11"], True),
        (ZLIB_REPO, ["1.2.11"], True),
        (ZLIB_REPO.upper() + ".git/", ["R_1_2_11"], True),  # 주소는 대소문자와 꼬리를 가리지 않는다
        (ZLIB_REPO, ["v1.2.1", "v1.2.110"], False),
        (ZLIB_REPO, [], False),  # 커밋 범위만 있는 기록은 저장소 사본 없이 판정하지 못한다
        ("https://github.com/other/zlib", ["v1.2.11"], False),
    ],
)
def test_local_record_matches_by_repository_and_version_tag(repo, versions, expected):
    library = OsvLibrary("B-000001", "zlib", "zlib", "1.2.11", (ZLIB_REPO,), "버전 문자열")
    assert is_affected(library, osv_record("CVE-X", repo, versions)) is expected


def test_local_data_is_used_instead_of_the_server(project, tmp_path):
    """SCP-10: 사용자가 받아 둔 OSV 형식의 파일이 있으면 그것과 대조하고 서버에 묻지 않는다."""
    folder = tmp_path / "osv"
    folder.mkdir()
    records = [
        osv_record("CVE-2018-25032", ZLIB_REPO, ["v1.2.11"], "2023-01-01"),
        osv_record("CVE-2022-37434", ZLIB_REPO, ["v1.2.12"], "2023-06-01"),
        osv_record("CVE-2019-7317", PNG_REPOS[1], ["v1.6.36"]),
    ]
    for record in records:
        (folder / f"{record['id']}.json").write_text(json.dumps(record), encoding="utf-8")
    (folder / "broken.json").write_text("{", encoding="utf-8")
    configure(project, f'[tools]\nvuln_data = "{folder}"\n')
    save_components(
        project,
        component("zlib", "1.2.11"),
        component("libpng", "1.6.37"),
        component("libexpat", "2.4.1"),
    )
    summary = match_known_vulnerabilities(project, never)
    assert (summary.source, summary.records, summary.registered) == (SOURCE_LOCAL, 3, 1)
    assert summary.data_modified == "2023-06-01"
    assert lookup_states(project) == {
        "zlib": STATE_MATCHED,
        "libpng": STATE_NO_MATCH,
        "libexpat": STATE_NO_RECORDS,
    }
    (finding,) = project.store.list_findings(FindingKind.KNOWN_VULN)
    assert (finding.known_vuln.vuln_id, finding.known_vuln.repo) == ("CVE-2018-25032", None)
    assert finding.known_vuln.patch_checked is False
    assert "로컬 파일" in finding.verified[0]
    assert finding.unverified == [UNVERIFIED_BACKPORT, UNVERIFIED_PATCH, UNVERIFIED_REACH]


def test_local_only_setting_asks_the_user_for_data(project):
    configure(project, '[tools]\nvuln_lookup = "local"\n')
    save_components(project, component("zlib", "1.2.11"))
    summary = match_known_vulnerabilities(project, never)
    assert (summary.source, summary.error, summary.registered) == (None, None, 0)
    (request,) = project.requests.pending()
    assert request.type is RequestType.MATERIAL and not request.blocking
    assert "tools.vuln_lookup" in request.reason
    # 대조하지 않겠다고 답하면 다시 묻지 않는다.
    project.requests.respond(request.id, OPTION_SKIP)
    assert match_known_vulnerabilities(project, never).request is None
    assert project.requests.pending() == []


def test_data_request_is_withdrawn_once_the_lookup_works(project):
    save_components(project, component("zlib", "1.2.11"))
    failed = match_known_vulnerabilities(project, broken_connection)
    assert project.requests.pending_keys() == {REQUEST_KEY: failed.request.id}
    summary = match_known_vulnerabilities(project, FakeOsv())
    assert summary.withdrawn == failed.request.id
    assert project.requests.pending() == []
    assert project.requests.get(failed.request.id).response == WITHDRAWN
    assert lookup_states(project) == {"zlib": STATE_NO_RECORDS}


def test_extraction_looks_up_only_what_the_user_approved(project, lab, monkeypatch):
    """추출 흐름: 승인하기 전에는 서버에 묻지 않고, 승인한 뒤에 조회해 발견으로 등록한다."""
    fetch = FakeOsv({ZLIB_REPO: {None: ["CVE-2018-25032"], "1.2.11": ["CVE-2018-25032"]}})
    monkeypatch.setattr("sat.extract.osv.http_json", fetch)
    lab.add(zlib_records(), **ZLIB_TABLES)
    summary = lab.extract()
    assert fetch.calls == []
    assert lookup_states(project) == {"zlib": STATE_NOT_QUERIED}
    assert any(
        "조회할 수 있는 구성요소가 없다 (조회하지 않은 구성요소 1개" in n for n in summary.notes
    )

    answer(project, REQUEST_PREFIX, TREATMENT_LOOKUP)
    summary = lab.extract()
    assert lookup_states(project) == {"zlib": STATE_MATCHED}
    (finding,) = project.store.list_findings(FindingKind.KNOWN_VULN)
    assert (finding.known_vuln.component, finding.known_vuln.version) == ("zlib", "1.2.11")
    assert (
        f"[알려진 취약점] 구성요소 1개를 조회해 ({SOURCE_ONLINE}, 기록 1건) 1건을 새로 등록함. "
        f"구성요소별 상태: {STATE_MATCHED} 1개"
    ) in summary.notes
    # 다시 추출해도 같은 발견이 쌓이지 않고, 조회의 상태가 남는다.
    lab.extract()
    assert len(project.store.list_findings(FindingKind.KNOWN_VULN)) == 1
    assert lookup_states(project) == {"zlib": STATE_MATCHED}
    assert read_json(project, BIN_MAP_JSON)["binaries"][0]["components"][0]["vuln_lookup"] == (
        STATE_MATCHED
    )


def test_extraction_without_network_records_the_failed_lookup(project, lab):
    """시험에서는 조회 함수가 연결 실패를 낸다 (conftest). "없음"으로 적지 않고 요청을 만든다."""
    lab.add(zlib_records(), **ZLIB_TABLES)
    lab.extract()
    answer(project, REQUEST_PREFIX, TREATMENT_FULL)
    summary = lab.extract()
    assert lookup_states(project) == {"zlib": STATE_FAILED}
    assert project.store.list_findings(FindingKind.KNOWN_VULN) == []
    assert any(
        n.startswith("[알려진 취약점] 버전이 식별된 구성요소 1개. OSV 서버 조회에 실패함")
        for n in summary.notes
    )
    assert list(project.requests.pending_keys()) == [REQUEST_KEY]
    # 자료 공급 요청은 막지 않는 요청이다.
    assert project.requests.pending(blocking_only=True) == []


# ---------------------------------------------------------------- 바이너리 지도 (EXT-17, EXT-22)

GO_SECTION = {
    "name": ".gopclntab",
    "start": 0x5000,
    "end": 0x5100,
    "perm": "r--",
    "kind": "data",
    "file_offset": 0x5000,
}
CLANG_MARK = "Android (7714059, based on r416183c1) clang version 12.0.8"


def bin_map(project) -> dict:
    return read_json(project, BIN_MAP_JSON)


def map_records(lab) -> None:
    lab.add(
        [fn(0x1000, "run", calls=[imported("recv")]), fn(0x1100, "helper"), fn(0x1200)],
        exports=[export("run", 0x1000)],
        imports=[{"va": 0xF000, "name": "recv", "module": "libc.so"}],
        strings=[string(0x8800, CLANG_MARK)],
        exec_coverage=coverage(0xF00, 0x40, 0x20),
    )


def test_bin_map_describes_each_target_binary(project, lab):
    map_records(lab)
    summary = lab.extract()
    found = bin_map(project)
    assert sorted(found) == ["attack_surfaces", "binaries", "targets"]
    assert found["attack_surfaces"] == ["all"]
    (binary,) = project.store.list_binaries()
    assert found["targets"] == [
        {"name": "libgame.so", "sha256": binary.sha256, "size": binary.size}
    ]
    (entry,) = found["binaries"]
    # ELF에서 읽은 것.
    for key in ("id", "name", "container_path", "sha256", "size", "soname", "needed", "stripped"):
        assert entry[key] == getattr(binary, key)
    assert (entry["format"], entry["machine"], entry["bits"]) == ("공유 객체", "arm64", 64)
    assert (entry["big_endian"], entry["symbol_source"]) == (False, "정적 심볼 표")
    assert (entry["exported_functions"], entry["imported_symbols"]) == (1, 1)
    assert [p["label"] for p in entry["protections"]] == [p.label for p in binary.protections]
    assert len(entry["protections"]) == 12
    assert all(sorted(p) == ["detail", "label", "state"] for p in entry["protections"])
    # 내보내기 기록에서 읽은 것.
    assert (entry["extracted"], entry["extractor"], entry["decompiler"]) == (True, "fake 0", True)
    assert (entry["language"], entry["language_basis"]) == (LANG_C, "다른 언어의 표지가 없다")
    assert entry["toolchain"] == CLANG_MARK
    assert (entry["imports"], entry["exports"]) == (["recv"], ["run"])
    # 검토 단위와 분류.
    assert (entry["functions"], entry["unit_counts"]) == (3, {"검토 대상": 3})
    assert entry["source_kinds"] == {"의사코드": 3}
    assert entry["components"] == []
    # EXT-22: 함수에 속하지 않는 실행 코드의 크기. 알 수 없는 바이트도 읽히지 않는 쪽에 센다.
    assert (entry["exec_bytes"], entry["exec_in_functions"]) == (0x1000, 0xF00)
    assert entry["code_outside_functions"] == 0x60
    assert (
        "[바이너리 지도] libgame.so: 실행 영역 4,096바이트 가운데 함수에 속하지 않는 코드 "
        "96바이트 (2.34%). 이 부분은 읽히지 않는다"
    ) in summary.notes
    # SRF-01: 진입점 후보의 요약과, 정적으로 알 수 없는 것.
    run = units(project)["run"]
    assert entry["entry_candidates"] == {
        "total": 1,
        "by_group": {GROUP_DIRECT: 1},
        "by_kind": {KIND_EXPORT: 1, KIND_INPUT: 1},
        "by_route": {"exported-api": 1, "network": 1},
        "direct": [
            {"unit_id": run.id, "symbol": "run@0x1000", "routes": ["exported-api", "network"]}
        ],
        "direct_omitted": 0,
    }
    assert entry["static_unknowns"] == [UNKNOWN_CALLBACKS]

    # 대상 바이너리의 기록에도 채운다 (부록 A.4).
    assert (binary.extractor, binary.functions, binary.language) == ("fake 0", 3, LANG_C)
    assert (binary.exec_bytes, binary.code_outside_functions) == (0x1000, 0x60)
    assert (binary.unit_counts, binary.static_unknowns) == ({"검토 대상": 3}, [UNKNOWN_CALLBACKS])
    # 지도는 증적 묶음의 산출물로 기록된다. 기준값을 넘지 않으면 묻지 않는다.
    recorded = {row["bundle_path"]: row["tool"] for row in project.store.list_artifacts()}
    assert recorded[BIN_MAP_JSON] == "sat"
    assert project.requests.pending() == []


def test_same_input_gives_the_same_bin_map(tmp_path, monkeypatch):
    """NFR-01: 같은 입력에서는 같은 지도가 나온다. 다시 만들어도 같다."""
    seen = []
    for name in ("one", "two"):
        with create_project(tmp_path / name, "demo") as p:
            bench = Lab(p, monkeypatch, tmp_path)
            map_records(bench)
            bench.extract()
            path = p.directory / "evidence" / BIN_MAP_JSON
            first = path.read_bytes()
            build_bin_map(p)
            bench.extract()
            assert path.read_bytes() == first
            seen.append(first)
    assert seen[0] == seen[1]


def test_bin_map_counts_units_by_how_they_were_classified(project, lab):
    lab.add(zlib_records(), **ZLIB_TABLES)
    lab.extract()
    (entry,) = bin_map(project)["binaries"]
    assert entry["unit_counts"] == {"검토 대상": 8, "제외: 런타임 코드": 1}
    assert entry["components"] == [
        {
            "name": "zlib",
            "label": "zlib",
            "version": "1.2.11",
            "functions": 5,
            "whole_binary": False,
            "treatment": "승인을 기다림 (자체 코드로 둔다)",
            "vuln_lookup": STATE_NOT_QUERIED,
        }
    ]
    answer(project, REQUEST_PREFIX, TREATMENT_LOOKUP)
    lab.extract()
    (entry,) = bin_map(project)["binaries"]
    assert entry["unit_counts"] == {
        "검토 대상": 3,
        "검토 대상 (경계 코드)": 2,
        "제외: 런타임 코드": 1,
        "제외: 식별된 오픈소스": 3,
    }
    assert (entry["functions"], sum(entry["unit_counts"].values())) == (8, 9)
    assert entry["components"][0]["treatment"] == TREATMENT_LOOKUP
    # 시험에서는 OSV 조회가 실패한다. 지도에도 "없음"이 아니라 실패로 남는다.
    assert entry["components"][0]["vuln_lookup"] == STATE_FAILED
    assert project.store.list_binaries()[0].unit_counts == entry["unit_counts"]


def test_binary_not_extracted_yet_is_listed_as_such(project, lab):
    """디컴파일 전의 확인(EXT-27)을 기다리는 동안에도 지도에는 대상이 빠지지 않는다."""
    map_records(lab)
    run_extraction(project)
    assert [key.split(":")[0] for key in project.requests.pending_keys()] == ["native-scope"]
    (entry,) = bin_map(project)["binaries"]
    assert (entry["name"], entry["format"], entry["extracted"]) == (
        "libgame.so",
        "공유 객체",
        False,
    )
    assert (entry["language"], entry["language_basis"]) == (None, "추출하지 못했다")
    assert (entry["functions"], entry["unit_counts"], entry["extractor"]) == (0, {}, None)
    assert len(entry["protections"]) == 12


def go_names() -> list[dict]:
    functions = [fn(0x1000, "runtime.main")]
    return functions + [fn(0x1100 + 0x10 * n, f"main.handler{n}") for n in range(20)]


def rust_names() -> list[dict]:
    return [fn(0x1000 + 0x10 * n, f"_ZN4core3fmt5write17h{n:016x}E") for n in range(21)]


@pytest.mark.parametrize(
    ("plan", "language", "basis"),
    [
        (
            dict(records=[fn(0x1000, "run")], head={"segments": [TEXT, DATA, GO_SECTION]}),
            LANG_GO,
            "Go의 구역(.gopclntab, .go.buildinfo)이 있다",
        ),
        (dict(records=go_names()), LANG_GO, "Go 런타임의 이름을 가진 함수가 21개 있다"),
        (dict(records=go_names()[:-1]), LANG_C, "다른 언어의 표지가 없다"),
        (
            dict(records=[fn(0x1000, "run")], strings=[string(0x8800, "Go build ID: abc/def")]),
            LANG_GO,
            "Go 빌드 표지 문자열이 있다",
        ),
        (dict(records=rust_names()), LANG_RUST, "Rust의 이름 꼴을 가진 함수가 21개 있다"),
        (
            dict(records=[fn(0x1000, "rust_eh_personality")]),
            LANG_RUST,
            "Rust 런타임의 함수 `rust_eh_personality`가 있다",
        ),
        (
            dict(
                records=[fn(0x1000, "run")],
                strings=[string(0x8800, "/rustc/9eb3afe9e/library/core/src/str/mod.rs")],
            ),
            LANG_RUST,
            "Rust 툴체인의 경로 문자열(/rustc/)이 있다",
        ),
        (
            dict(records=[fn(0x1000, "run")], name="libil2cpp.so"),
            LANG_IL2CPP,
            "파일 이름이 IL2CPP의 것(libil2cpp.so)이다",
        ),
        (
            dict(records=[fn(0x1000, "il2cpp_init")], exports=[export("il2cpp_init", 0x1000)]),
            LANG_IL2CPP,
            "IL2CPP 런타임의 내보낸 함수(il2cpp_init)가 있다",
        ),
        (
            dict(records=[fn(0x1000, "_ZN4Game3runEv"), fn(0x1100, "plain")]),
            LANG_CPP,
            "C++의 이름 꼴(_Z…)을 가진 함수가 1개 있다",
        ),
        (dict(records=[fn(0x1000, "run")]), LANG_C, "다른 언어의 표지가 없다"),
    ],
)
def test_language_is_told_from_names_sections_and_strings(project, lab, plan, language, basis):
    """EXT-25: 작성 언어는 남아 있는 이름, 구역, 문자열로만 가린다."""
    plan = dict(plan)
    lab.add(plan.pop("records"), **plan)
    summary = lab.extract()
    (entry,) = bin_map(project)["binaries"]
    assert entry["language"] == language and entry["language_basis"].startswith(basis)
    (binary,) = project.store.list_binaries()
    assert binary.language == language
    index = project.directory / "evidence" / native.target_dir(binary.sha256, binary.name) / "index"
    assert detect_language(index, binary.name) == (language, entry["language_basis"])
    # 디컴파일 품질이 크게 떨어지는 언어일 때만 진행 여부를 묻는다.
    asked = [key for key in project.requests.pending_keys() if key.startswith(LANGUAGE_PREFIX)]
    poor = language in (LANG_GO, LANG_RUST)
    assert asked == ([f"{LANGUAGE_PREFIX}{binary.sha256[:16]}"] if poor else [])
    noted = f"[바이너리 지도] {binary.name}: 작성 언어가 {language}로 보인다" in summary.notes
    assert noted is poor


def go_project(project, lab):
    lab.add(
        [fn(0x1000, "run", calls=[call(0x1100, "other")]), fn(0x1100, "other")],
        head={"segments": [TEXT, DATA, GO_SECTION]},
        exports=[export("run", 0x1000)],
    )
    return lab.extract()


def test_poor_language_is_asked_about_and_reviewed_meanwhile(project, lab):
    go_project(project, lab)
    request = request_for(project, LANGUAGE_PREFIX)
    assert request.type is RequestType.DECISION and request.blocking
    assert request.options == [OPTION_PROCEED, LANGUAGE_SKIP]
    assert "libgame.so(B-000001)는 Go로 작성된 것으로 보인다" in request.reason
    assert "SAT는 C와 C++를 지원한다" in request.reason
    assert f"`{LANGUAGE_SKIP}`를 고르면" in request.todo
    assert {unit.scope for unit in all_units(project)} == {Scope.IN_SCOPE}
    # 답이 없는 동안 다시 추출해도 요청이 쌓이지 않는다.
    assert lab.extract().requests_created == []
    assert len(project.requests.pending()) == 1


@pytest.mark.parametrize("choice", [OPTION_PROCEED, LANGUAGE_SKIP])
def test_poor_language_target_is_handled_per_the_answer(project, lab, choice):
    go_project(project, lab)
    answer(project, LANGUAGE_PREFIX, choice)
    summary = lab.extract()
    assert summary.requests_created == [] and project.requests.pending() == []
    (entry,) = bin_map(project)["binaries"]
    if choice == OPTION_PROCEED:
        assert {unit.scope for unit in all_units(project)} == {Scope.IN_SCOPE}
        assert entry["unit_counts"] == {"검토 대상": 2}
        assert len(candidates(project)) == 1
    else:
        for unit in all_units(project):
            assert (unit.scope, unit.exclusion_reason) == (
                Scope.EXCLUDED,
                ExclusionReason.NOT_SELECTED,
            )
            assert unit.scope_evidence.startswith("작성 언어 때문에 사용자가 이 대상을 검토에서")
        assert entry["unit_counts"] == {"제외: 검토하지 않기로 한 범위": 2}
        assert project.store.coverage_counts()["total_units"] == 0
        assert any("검토하지 않기로 한 범위 2개" in note for note in summary.notes)
    # 언어의 판정은 답과 관계없이 지도에 남는다.
    assert entry["language"] == LANG_GO


def unrecognized_project(project, lab):
    lab.add([fn(0x1000, "run")], exec_coverage=coverage(0x800, 0x400, 0x100))
    return lab.extract()


def test_too_much_code_outside_functions_is_asked_about(project, lab):
    """EXT-22: 함수로 인식되지 않은 실행 코드가 기준값을 넘으면 진행 여부를 묻는다."""
    summary = unrecognized_project(project, lab)
    assert pending_key(project, UNRECOGNIZED_PREFIX) == f"{UNRECOGNIZED_PREFIX}{sha16(project)}"
    request = request_for(project, UNRECOGNIZED_PREFIX)
    assert request.type is RequestType.DECISION and request.blocking
    assert request.options == [OPTION_PROCEED]
    assert (
        "실행 영역 4,096바이트 가운데 1,280바이트(31.25%)가 어느 함수에도 속하지" in request.reason
    )
    assert "기준값 5%를 넘는다" in request.reason
    assert "extract.unrecognized_code_ratio" in request.todo
    assert any("함수에 속하지 않는 코드 1,280바이트 (31.25%)" in n for n in summary.notes)
    assert project.store.list_binaries()[0].code_outside_functions == 0x500

    answer(project, UNRECOGNIZED_PREFIX, OPTION_PROCEED)
    summary = lab.extract()
    assert summary.requests_created == [] and project.requests.pending() == []
    # 진행하기로 해도 크기는 지도와 기록에 남는다.
    assert bin_map(project)["binaries"][0]["code_outside_functions"] == 0x500
    assert any("함수에 속하지 않는 코드 1,280바이트" in note for note in summary.notes)


def test_code_outside_functions_at_the_limit_is_not_asked_about(project, lab):
    configure(project, "[extract]\nunrecognized_code_ratio = 0.3125\n")
    unrecognized_project(project, lab)
    assert project.requests.pending() == []
    assert bin_map(project)["binaries"][0]["code_outside_functions"] == 0x500


# ---------------------------------------------------------------- 추출 흐름 (EXT-08, EXT-13, T1-12)


def state_of(project) -> dict:
    """다시 추출해도 바뀌지 않아야 하는 것."""
    store = project.store
    evidence = project.directory / "evidence"
    return {
        "units": [unit.model_dump() for unit in all_units(project)],
        "edges": [tuple(row) for row in store.query("SELECT * FROM call_edges ORDER BY 1, 2")],
        "candidates": [c.model_dump() for c in store.list_entry_candidates()],
        "components": [c.model_dump() for c in store.list_components()],
        "binaries": [b.model_dump() for b in store.list_binaries()],
        "findings": [f.model_dump() for f in store.list_findings()],
        "requests": [r.model_dump() for r in project.requests.history()],
        "pending": project.requests.pending_keys(),
        "coverage": store.coverage_counts(),
        "exclusions": store.exclusion_counts(),
        "bin_map": (evidence / BIN_MAP_JSON).read_bytes(),
        "exclusion_list": (evidence / EXCLUSIONS_JSON).read_bytes(),
    }


def busy_project(project, lab) -> None:
    """요청이 여럿 생기는 대상: 구성요소 후보, 큰 표, 원문 없는 함수, 인식되지 않은 코드."""
    configure(project, "[extract]\nbig_table_slots = 2\n")
    slots = [slot(0x9000 + 8 * n, 0x1100 + 0x40 * n, group=1) for n in range(3)]
    lab.add(
        [*zlib_records(), ghost(0x2000, "lost")],
        exports=ZLIB_TABLES["exports"],
        strings=ZLIB_TABLES["strings"],
        pointer_slots=[*ZLIB_TABLES["pointer_slots"], *slots],
        exec_coverage=coverage(0x800, 0x400),
    )


def test_extracting_again_gives_the_same_units_and_the_same_requests(project, lab):
    """EXT-08, NFR-01: 다시 실행해도 단위, 분류, 요청이 늘거나 바뀌지 않는다."""
    busy_project(project, lab)
    lab.extract()
    assert sorted(key.split(":")[0] for key in project.requests.pending_keys()) == [
        "big-tables",
        "components",
        "no-source",
        "unrecognized",
    ]
    first = state_of(project)
    for _ in range(2):
        summary = lab.extract()
        assert summary.units_added == {"native": 0}
        assert summary.requests_created == []
        assert not any("거두었다" in note for note in summary.notes)
        assert state_of(project) == first

    # 답한 뒤에도 같다. 답이 반영된 상태에서 다시 실행해도 요청이 다시 생기지 않는다.
    answer(project, REQUEST_PREFIX, TREATMENT_FULL)
    answer(project, BIG_TABLE_PREFIX, BIG_TABLE_REVIEW)
    answer(project, "no-source:", "그대로 둔다")
    answer(project, UNRECOGNIZED_PREFIX, OPTION_PROCEED)
    summary = lab.extract()
    # OSV 조회가 실패해 생기는 자료 공급 요청 하나만 새로 생긴다.
    assert [project.requests.get(r).type for r in summary.requests_created] == [
        RequestType.MATERIAL
    ]
    assert list(project.requests.pending_keys()) == [REQUEST_KEY]
    settled = state_of(project)
    summary = lab.extract()
    assert summary.requests_created == [] and state_of(project) == settled
    assert len(project.requests.history()) == 6


def test_requests_whose_reason_is_gone_are_withdrawn(project, lab):
    """사정이 없어진 요청은 사용자의 응답 없이 시스템이 거두고, 응답과 구분해 남긴다."""
    busy_project(project, lab)
    lab.extract()
    waiting = project.requests.pending_keys()
    big = waiting[pending_key(project, BIG_TABLE_PREFIX)]
    unrecognized = waiting[pending_key(project, UNRECOGNIZED_PREFIX)]
    configure(project, "[extract]\nbig_table_slots = 10\nunrecognized_code_ratio = 0.5\n")
    summary = lab.extract()
    for request_id in (big, unrecognized):
        closed = project.requests.get(request_id)
        assert closed.response == WITHDRAWN and closed.responded_at
        assert closed.response_note == "요청한 사정이 없어져 시스템이 거두었다"
        assert f"요청 {request_id}을 거두었다 (사정이 없어짐)" in summary.notes
    # 사정이 남아 있는 요청은 그대로 기다린다.
    assert sorted(key.split(":")[0] for key in project.requests.pending_keys()) == [
        "components",
        "no-source",
    ]
    assert summary.requests_created == []
    # 사정이 다시 생기면 새 요청으로 묻는다. 거둔 요청을 답으로 치지 않는다.
    configure(project, "[extract]\nbig_table_slots = 2\n")
    summary = lab.extract()
    assert len(summary.requests_created) == 2
    assert {project.requests.get(r).response for r in summary.requests_created} == {None}
    assert not {big, unrecognized} & set(project.requests.pending_keys().values())


def test_review_does_not_start_while_a_blocking_request_waits(project, lab):
    """EXT-13: 차단 요청이 남아 있으면 사용자가 검토 시작을 확인했어도 G1이 열리지 않는다."""
    lab.add(zlib_records(), **ZLIB_TABLES)
    summary = run_extraction(project)
    # 디컴파일 전의 확인 요청부터 막는다.
    assert summary.stage is stages.Stage.S1
    assert not stages.gate_g1(stages.read_snapshot(project.store)).open

    summary = lab.extract()
    project.store.set_meta(stages.META_REVIEW_CONFIRMED, True)
    gate = stages.gate_g1(stages.read_snapshot(project.store))
    assert (gate.open, gate.reasons) == (False, ("응답을 기다리는 차단 요청이 1건 있다",))
    assert stages.try_advance(project.store) is stages.Stage.S1

    # 답한 뒤에는 열린다. 막지 않는 요청(취약점 데이터)은 남아 있어도 된다.
    answer(project, REQUEST_PREFIX, TREATMENT_LOOKUP)
    lab.extract()
    assert list(project.requests.pending_keys()) == [REQUEST_KEY]
    gate = stages.gate_g1(stages.read_snapshot(project.store))
    assert (gate.open, gate.reasons) == (True, ())
    assert stages.try_advance(project.store) is stages.Stage.S2


def test_gate_also_waits_for_the_users_go_ahead(project, lab):
    lab.add([fn(0x1000, "run")])
    lab.extract()
    gate = stages.gate_g1(stages.read_snapshot(project.store))
    assert gate.reasons == ("사용자가 검토 시작을 확인하지 않았다",)


def test_strings_holding_line_separators_do_not_break_the_analysis(project, lab):
    """문자열 표의 글자에는 U+2028, U+0085처럼 줄의 끝으로 읽히는 것이 섞여 있을 수 있다."""
    odd = [string(0x8700, "앞 뒤\u0085끝 "), string(0x8780, "\x0b\x0c\x1c\x1d\x1e")]
    lab.add(zlib_records(), **{**ZLIB_TABLES, "strings": [*odd, *ZLIB_TABLES["strings"]]})
    lab.extract()
    (found,) = project.store.list_components()
    assert (found.name, found.version) == ("zlib", "1.2.11")
    assert bin_map(project)["binaries"][0]["language"] == LANG_C
    assert candidates(project)


def test_store_of_the_previous_version_is_upgraded(tmp_path):
    path = tmp_path / "state.sqlite"
    Store(path).close()
    conn = sqlite3.connect(path)
    conn.executescript("DROP TABLE call_edges; PRAGMA user_version = 1;")
    conn.close()
    with Store(path) as store:
        assert store.scalar("PRAGMA user_version") == SCHEMA_VERSION
        assert store.scalar("SELECT COUNT(*) FROM call_edges") == 0
    conn = sqlite3.connect(path)
    conn.executescript("DROP TABLE assessments; DROP TABLE escalations; PRAGMA user_version = 2;")
    conn.close()
    with Store(path) as store:
        assert store.scalar("PRAGMA user_version") == SCHEMA_VERSION
        assert store.scalar("SELECT COUNT(*) FROM assessments") == 0
        assert store.scalar("SELECT COUNT(*) FROM escalations") == 0


def test_confirm_records_the_users_go_ahead_and_shows_what_is_left(tmp_path):
    """EXT-13, T1-14."""
    runner = CliRunner()
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        p.store.upsert_file("libgame.so!/libgame.so", "ab" * 32)  # 분류되지 않은 파일
    result = runner.invoke(app, ["confirm", "demo", "--root", str(root)])
    assert result.exit_code == 0
    assert "분류되지 않은 파일이 1개 있다" in result.output
    assert "코드 추출을 다시 실행해야 응답이 반영되고" in result.output
    with open_project(root, "demo") as p:
        p.store.upsert_file("libgame.so!/libgame.so", "ab" * 32, FileType.ELF, Scope.IN_SCOPE)
    result = runner.invoke(app, ["confirm", "demo", "--root", str(root)])
    assert "현재 단계: S2 코드 검토" in result.output


def test_gate_says_to_extract_again_only_when_nothing_waits_for_an_answer():
    answered = stages.gate_g1(stages.Snapshot(stage=stages.Stage.S1, unclassified_files=84))
    assert stages.REASON_EXTRACT_AGAIN in answered.reasons
    waiting = stages.gate_g1(
        stages.Snapshot(stage=stages.Stage.S1, unclassified_files=84, blocking_requests=2)
    )
    assert stages.REASON_EXTRACT_AGAIN not in waiting.reasons
    assert "응답을 기다리는 차단 요청이 2건 있다" in waiting.reasons


# ---------------------------------------------------------------- 고친 결함의 회귀 시험


def test_own_function_that_only_mentions_the_version_mark_stays_own_code(project, lab):
    """표지 문자열을 참조한다는 것만으로 자체 함수가 구성요소에 끌려 들어가면 안 된다.

    `조회만`으로 승인하면 그 함수가 검토에서 빠진다. 문자열 씨앗도 이름으로 가린 함수처럼 자체
    코드를 부르면 무리에서 뺀다.
    """
    records = zlib_records() + [
        fn(0x1240, "app_print_version", calls=[call(0x1000, "app_main")], refs=[0x8810])
    ]
    lab.add(records, **ZLIB_TABLES)
    lab.extract()
    answer(project, REQUEST_PREFIX, TREATMENT_LOOKUP)
    lab.extract()
    found = units(project)
    assert found["app_print_version"].component is None
    assert (found["app_print_version"].scope, found["app_print_version"].boundary) == (
        Scope.IN_SCOPE,
        False,
    )
    assert found["inflate_fast"].exclusion_reason is ExclusionReason.OPEN_SOURCE


def test_string_seeds_join_the_cluster_unless_they_call_own_code():
    graph = {"reader": {"app"}, "inflate": {"helper"}}
    nodes = [
        node("inflate", "inflate"),
        node("helper", "sub_1000", FLAG_AUTO_NAME),
        node("banner", "sub_2000", FLAG_AUTO_NAME),  # 표지 문자열만 참조한다
        node("reader", "sub_3000", FLAG_AUTO_NAME),  # 표지 문자열을 참조하고 자체 코드를 부른다
        node("app", "app_main"),
    ]
    (cluster,) = find_clusters(nodes, graph, set(), {"zlib": {"banner", "reader"}})
    assert cluster.members == {"inflate", "helper", "banner"}
    assert (cluster.named, cluster.dropped) == (1, 1)
    # 이름으로 가릴 것이 없는 구성요소도 문자열 씨앗만으로 후보가 된다.
    (only,) = find_clusters(nodes[2:3], {}, set(), {"zlib": {"banner"}})
    assert only.members == {"banner"} and only.named == 0


def test_boundary_mark_is_cleared_when_the_component_is_reviewed_in_full(project, lab):
    lab.add(zlib_records(), **ZLIB_TABLES)
    lab.extract()
    answer(project, REQUEST_PREFIX, TREATMENT_LOOKUP)
    lab.extract()
    assert units(project)["inflate"].boundary and units(project)["deflate"].boundary

    configure(project, '[scope]\nfull_review_components = ["zlib"]\n')
    summary = lab.extract()
    found = units(project)
    for name in ZLIB_FUNCTIONS:
        assert (found[name].scope, found[name].boundary) == (Scope.IN_SCOPE, False)
    assert not (found["inflate"].scope_evidence or "").startswith("경계 코드")
    (note,) = [n for n in summary.notes if n.startswith("[분류] 검토 대상")]
    assert "경계 코드 2개" not in note and "내보낸 함수 0개" in note
    (entry,) = bin_map(project)["binaries"]
    assert "검토 대상 (경계 코드)" not in json.dumps(entry, ensure_ascii=False)


def test_call_to_a_thunk_exported_by_another_target_reaches_the_real_function(project, lab):
    """다른 대상이 내보낸 것이 연결용 함수이면 그것이 가리키는 함수로 잇는다."""
    lab.add([fn(0x1000, "caller", calls=[imported("shared_api")])], name="libgame.so")
    lab.add(
        [thunk(0x1000, "shared_api", 0x1100), fn(0x1100, "shared_api_impl")],
        name="libcodec.so",
        exports=[export("shared_api", 0x1000)],
    )
    lab.extract()
    assert edges(project) == {("caller", "shared_api_impl")}
    assert units(project)["shared_api"].exclusion_reason is ExclusionReason.THUNK
    assert units(project)["caller"].layer == 1


def test_component_function_exported_through_a_thunk_is_boundary_code(project, lab):
    records = zlib_records() + [thunk(0x1300, "deflate_entry", 0x1180)]
    tables = {**ZLIB_TABLES, "exports": [export("deflate_entry", 0x1300)]}
    lab.add(records, **tables)
    lab.extract()
    answer(project, REQUEST_PREFIX, TREATMENT_LOOKUP)
    lab.extract()
    deflate = units(project)["deflate"]
    assert (deflate.scope, deflate.boundary) == (Scope.IN_SCOPE, True)
    assert deflate.scope_evidence == EVIDENCE_EXPORTED


def test_runtime_name_patterns_may_hold_a_space(project):
    patterns = dict(default_runtime_names())
    assert "operator" not in patterns
    assert patterns["operator new*"] == "C++ 표준 라이브러리"
    match = runtime_matcher(project.config)
    assert match("operator new(unsigned long)") is not None
    assert match("operator") is None
    # 범주는 모두 정해진 넷 가운데 하나이다. 칸이 밀리면 패턴의 뒷부분이 범주에 붙는다.
    assert set(patterns.values()) <= {
        "시작·종료 코드",
        "컴파일러 보조 함수",
        "C 표준 라이브러리",
        "C++ 표준 라이브러리",
    }


def test_big_table_already_outside_the_narrowed_scope_is_not_asked_about(project, lab):
    """응답이 결과를 바꾸지 않는 질문으로 G1을 막지 않는다."""
    configure(project, '[extract]\nbig_table_slots = 2\n[scope]\nonly_functions = ["method_0"]\n')
    lab.add(
        [fn(0x1000 + 0x40 * n, f"method_{n}") for n in range(4)],
        pointer_slots=[slot(0x8000 + 8 * n, 0x1000 + 0x40 * n) for n in range(3)],
    )
    lab.extract()
    assert not [k for k in project.requests.pending_keys() if k.startswith(BIG_TABLE_PREFIX)]
    table = next(u for u in all_units(project) if u.symbol.startswith("table@"))
    assert (table.scope, table.exclusion_reason) == (Scope.EXCLUDED, ExclusionReason.NOT_SELECTED)
    assert scope_of(project, "method_0") == (Scope.IN_SCOPE, None)


def test_data_request_is_withdrawn_when_nothing_is_left_to_look_up(project):
    save_components(project, component("zlib", "1.2.11"))
    failed = match_known_vulnerabilities(project, broken_connection)
    assert project.requests.pending_keys() == {REQUEST_KEY: failed.request.id}
    save_components(project, component("zlib", "1.2.11", approved=False))
    summary = match_known_vulnerabilities(project, never)
    assert summary.withdrawn == failed.request.id
    assert project.requests.pending() == []


def test_local_only_setting_without_data_says_why_nothing_was_looked_up(project):
    configure(project, '[tools]\nvuln_lookup = "local"\n')
    save_components(project, component("zlib", "1.2.11"))
    summary = match_known_vulnerabilities(project, never)
    assert summary.states == {STATE_NOT_QUERIED: 1}
    (saved,) = project.store.list_components()
    assert saved.vuln_lookup == STATE_NOT_QUERIED
    assert "tools.vuln_lookup" in saved.vuln_lookup_detail


def test_empty_functions_named_by_the_decompiler_do_not_count_as_own_code(project, lab):
    """SCP-11: `nullsub_N`은 디컴파일러가 지은 이름이다. 그것을 불러도 무리가 열리지 않는다."""
    records = zlib_records() + [fn(0x1300, "nullsub_7", name_from="label")]
    for record in records:
        if record["name"] in ("inflate", "inflate_fast", "deflate"):
            record["calls"] = [*record["calls"], call(0x1300, "nullsub_7")]
    records[0]["calls"].append(call(0x1300, "nullsub_7"))  # 자체 코드도 부른다
    lab.add(records, **ZLIB_TABLES)
    lab.extract()
    found = units(project)
    assert FLAG_AUTO_NAME in found["nullsub_7"].flags
    assert found["nullsub_7"].component is None
    for name in ("inflate", "inflate_fast", "deflate"):
        assert found[name].component == "zlib"
    (component,) = project.store.list_components()
    assert not any("무리에서 뺀" in reason for reason in component.evidence)
    # 사람이 붙인 이름은 꼴이 비슷해도 남아 있는 이름이다.
    assert FLAG_AUTO_NAME not in found["app_main"].flags
