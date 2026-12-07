"""T1-05 네이티브 추출기 (EXT-05, EXT-07, EXT-18, EXT-19, EXT-21, EXT-24, EXT-26, EVD-03)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from elfbuild import shared_object
from fake_ida_export import TABLES, function_record, header
from helpers import make_elf
from sat.config import CONFIG_FILENAME
from sat.extract import native
from sat.extract.base import FileEntry
from sat.extract.elf import ElfKind, jni_class, read_elf
from sat.extract.filetypes import FileType
from sat.extract.idaexport import (
    EXPORT_FILE,
    FUNCTIONS_FILE,
    TABLES_FILE,
    ExportError,
    ExportOutcome,
)
from sat.extract.inventory import add_target
from sat.extract.native import (
    CLASS_OWN,
    LIBRARIES_JSON,
    NAMES_SUFFIX,
    SYMBOLS_DIR,
    Library,
    NativeExtractor,
    build_target,
    scope_digest,
    target_dir,
)
from sat.extract.pipeline import run_extraction
from sat.extract.sandbox import NO_NETWORK_PROFILE, network_block_available, no_network
from sat.models.records import RequestType, Scope, SourceKind, UnitKind
from sat.project import create_project, open_project
from sat.userreq.requests import OPTION_PROCEED

SHA = "a" * 64


def library(name: str = "libgame.so", sha: str = SHA, info=None) -> Library:
    entry = FileEntry(
        container_path=f"{name}!/{name}",
        bundle_path=f"raw/{name}/{name}",
        sha256=sha,
        file_type=FileType.ELF,
        size=100,
        binary_id="B-000001",
    )
    return Library(entry=entry, name=name, info=info)


# ---------------------------------------------------------------- ELF 읽기


@pytest.mark.parametrize(
    ("symbol", "expected"),
    [
        ("Java_com_example_Native_run", "com.example.Native"),
        ("Java_com_example_my_1lib_Native_run", "com.example.my_lib.Native"),
        ("Java_com_example_Native_run__I", "com.example.Native"),
        ("JNI_OnLoad", None),
        ("helper", None),
    ],
)
def test_jni_export_names_give_the_java_class(symbol, expected):
    assert jni_class(symbol) == expected


def test_exports_are_read_from_the_dynamic_symbol_table(tmp_path):
    path = tmp_path / "libgame.so"
    path.write_bytes(make_elf(["JNI_OnLoad", "Java_com_example_Native_run", "helper"]))
    info = read_elf(path)
    assert info.machine == "arm64"
    assert info.exported_functions == ("JNI_OnLoad", "Java_com_example_Native_run", "helper")
    assert info.jni_classes == ("com.example.Native",)
    assert info.registers_natives_dynamically


def test_non_elf_is_not_read(tmp_path):
    path = tmp_path / "x.so"
    path.write_bytes(b"not an elf" * 10)
    assert read_elf(path) is None


def test_scope_digest_changes_with_the_targets():
    assert scope_digest([library("libgame.so")]) == scope_digest([library("libgame.so")])
    assert scope_digest([library("libgame.so")]) != scope_digest([library("libgame.so", "b" * 64)])
    assert scope_digest([library("libgame.so")]) != scope_digest([library("libother.so")])


def test_output_directory_is_named_by_hash_and_normalised_name():
    """EXT-26: 이름이 같아도 해시가 다르면 다른 곳에 쓴다. 경로에 못 쓰는 글자는 바꾼다."""
    assert target_dir(SHA, "libgame.so") == f"extracted/native/{SHA[:16]}-libgame.so"
    assert target_dir(SHA, "lib game(1).so").endswith("-lib_game_1_.so")
    assert target_dir(SHA, "a.so") != target_dir("b" * 64, "a.so")


# ---------------------------------------------------------------- 내보내기 기록 만들기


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
    "end": 0x8100,
    "perm": "rw-",
    "kind": "data",
    "file_offset": 0x4000,
}
BSS = {
    "name": ".bss",
    "start": 0x9000,
    "end": 0x9100,
    "perm": "rw-",
    "kind": "bss",
    "file_offset": -1,
}


def fn(va: int, name: str | None = None, status: str = "ok", **changes) -> dict:
    record = function_record(va, status)
    if name:
        record["name"] = name
    record.update(changes)
    return record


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


def write_export(out: Path, records: list[dict], *, head: dict | None = None, **tables) -> Path:
    """손으로 만든 내보내기 기록을 놓는다."""
    out.mkdir(parents=True, exist_ok=True)
    first = {**header(len(records)), "segments": [TEXT, DATA, BSS], **(head or {})}
    lines = [first, *records]
    (out / FUNCTIONS_FILE).write_text(
        "".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8"
    )
    (out / TABLES_FILE).write_text(json.dumps({**TABLES, **tables}), encoding="utf-8")
    (out / EXPORT_FILE).write_text(json.dumps({"launches": 1, "timeouts": []}), encoding="utf-8")
    return out


def build(tmp_path: Path, records: list[dict], lib: Library | None = None, **kwargs):
    export = write_export(tmp_path / "export", records, **kwargs)
    evidence = tmp_path / "evidence"
    return build_target(evidence, export, lib or library()), evidence


def lines_of(evidence: Path, path: str) -> list[str]:
    return (evidence / path).read_text(encoding="utf-8").split("\n")


# ---------------------------------------------------------------- 단위 만들기


def test_decompiled_function_is_a_pseudocode_unit_with_its_disassembly(tmp_path):
    """EVD-03, 부록 A.3: 단위마다 주소, 파일 오프셋, 크기, 디스어셈블리의 자리가 있다."""
    built, evidence = build(
        tmp_path,
        [fn(0x1000, "init", signature="void init(void)"), fn(0x1040, "run", file_offset=0x40)],
    )
    first, second = built.units
    assert first.symbol == "init@0x1000" and first.kind is UnitKind.NATIVE_FUNCTION
    assert first.bundle_path == f"extracted/native/{SHA[:16]}-libgame.so/pseudo/part-0001.c"
    text = lines_of(evidence, first.bundle_path)
    assert (
        text[first.line_start - 1] == "// ==== init | va 0x1000 | file offset 0x1000 | size 8 ===="
    )
    assert text[first.line_start] == "// 시그니처: void init(void)"
    assert text[first.line_end - 1] == "}"
    assert first.line_count == first.line_end - first.line_start + 1

    place = first.native
    assert place.source_kind is SourceKind.PSEUDO and place.complete
    assert (place.binary_sha256, place.size, place.section) == (SHA, 8, ".text")
    assert second.native.file_offset == 0x40 and second.native.virtual_address == 0x1040
    asm = lines_of(evidence, place.asm_path)
    assert asm[place.asm_line_start - 1].startswith("; ==== init | va 0x1000")
    assert asm[place.asm_line_start : place.asm_line_end] == ["00001000  NOP", "00001004  RET"]
    assert f"// 디스어셈블리: {place.asm_path}:{place.asm_line_start}-{place.asm_line_end}" in text
    assert (built.functions, built.pseudo, built.unreviewable) == (2, 2, 0)


def test_pseudocode_lines_are_tied_to_instruction_addresses(tmp_path):
    """EXT-18: 의사코드의 줄에서 그 줄이 나온 명령의 주소로 갈 수 있다."""
    built, evidence = build(tmp_path, [fn(0x1000, "init")])
    (unit,) = built.units
    side = lines_of(evidence, unit.bundle_path.replace(".c", ".lines.tsv"))
    rows = dict(row.split("\t") for row in side if row)
    text = lines_of(evidence, unit.bundle_path)
    brace = next(n for n, line in enumerate(text, start=1) if line == "{")
    assert rows[str(brace)] == "0x1000"
    assert rows[str(unit.line_end)] == "0x1004"


@pytest.mark.parametrize(
    ("status", "reason"),
    [
        ("failed", "디컴파일 실패"),
        ("timeout", "시간 상한 초과"),
        ("no-decompiler", "이 아키텍처의 디컴파일러 없음"),
    ],
)
def test_function_that_was_not_decompiled_keeps_its_disassembly(tmp_path, status, reason):
    """EXT-21: 함수를 빠뜨리지 않는다. 디스어셈블리가 원문인 단위가 된다."""
    detail = {"status": status, "code": None, "ea": None, "text": "call analysis failed"}
    built, evidence = build(tmp_path, [fn(0x2000, "hard", status, decompile=detail)])
    (unit,) = built.units
    assert unit.native.source_kind is SourceKind.ASM_FALLBACK
    assert unit.bundle_path.endswith("/asm/part-0001.s")
    assert (unit.bundle_path, unit.line_start) == (unit.native.asm_path, unit.native.asm_line_start)
    text = lines_of(evidence, unit.bundle_path)
    assert (
        text[unit.line_start] == f"; {reason} (call analysis failed). 이 디스어셈블리가 원문이다."
    )
    assert text[unit.line_end - 1] == "00002004  RET"
    assert built.fallback == {reason: 1} and built.pseudo == 0
    assert unit.scope is Scope.IN_SCOPE


def test_function_without_disassembly_is_registered_as_unreviewable(tmp_path):
    """이름표가 가리키지만 함수로 만들 수 없던 곳도 빠뜨리지 않는다."""
    detail = {"status": "no-function", "code": None, "ea": None, "text": "다른 함수의 안이다"}
    record = fn(0x2000, "Game$$Run", "no-function", decompile=detail, asm=[], size=0)
    built, _ = build(tmp_path, [record])
    (unit,) = built.units
    assert unit.scope is Scope.UNREVIEWABLE
    assert "다른 함수의 안이다" in unit.scope_evidence
    assert built.unreviewable == 1


def test_function_without_a_body_in_the_file_is_counted_not_registered(tmp_path):
    built, evidence = build(tmp_path, [fn(0x9000, ".malloc", file_offset=-1), fn(0x1000, "run")])
    assert [u.symbol for u in built.units] == ["run@0x1000"]
    assert (built.functions, built.no_body) == (2, 1)
    listing = lines_of(evidence, f"{library().directory}/index/functions.jsonl")
    rows = [json.loads(row) for row in listing if row]
    assert [row["symbol"] for row in rows] == [".malloc@0x9000", "run@0x1000"]
    assert rows[0]["pseudo"] is None and rows[1]["pseudo"][0].endswith("part-0001.c")


def test_full_name_is_preferred_for_the_symbol(tmp_path):
    built, _ = build(tmp_path, [fn(0x1000, "_ZN4Game3RunEv", full_name="Game::Run(void)")])
    assert built.units[0].symbol == "Game::Run(void)@0x1000"


def test_decompiler_warnings_are_shown_unless_listed_as_hidden(tmp_path):
    """EXT-18: 경고를 머리 주석에 싣는다. 숨길 번호는 데이터 파일이 정한다."""
    hidden = min(native.hidden_warnings())
    warnings = [
        {"ea": 0x1004, "id": 99, "text": "variable may be uninitialized"},
        {"ea": 0x1000, "id": hidden, "text": "guessed type"},
    ]
    built, evidence = build(tmp_path, [fn(0x1000, "run", warnings=warnings), fn(0x1040, "quiet")])
    text = "\n".join(lines_of(evidence, built.units[0].bundle_path))
    assert "// 디컴파일러 경고 [99]: variable may be uninitialized (주소 0x1004)" in text
    assert "guessed type" not in text
    assert built.warned == 1


def test_long_output_is_split_at_function_boundaries(tmp_path, monkeypatch):
    monkeypatch.setattr(native, "SHARD_MAX_LINES", 12)
    built, evidence = build(tmp_path, [fn(0x1000 + 0x10 * n, f"f{n}") for n in range(4)])
    assert len({unit.bundle_path for unit in built.units}) > 1
    for unit in built.units:
        text = lines_of(evidence, unit.bundle_path)
        assert text[unit.line_start - 1].startswith(f"// ==== {unit.symbol.split('@')[0]} ")
        assert text[unit.line_end - 1] == "}"
        asm = lines_of(evidence, unit.native.asm_path)
        assert asm[unit.native.asm_line_start - 1].startswith("; ==== ")
        assert asm[unit.native.asm_line_end - 1].endswith("RET")
    assert all((evidence / path).is_file() for path in built.files)


def test_same_record_gives_the_same_files(tmp_path):
    """EXT-10: 같은 기록에서 같은 산출물이 나온다. 다시 만들어도 덮어쓸 수 있다."""
    records = [fn(0x1000, "a"), fn(0x1040, "b", "failed")]
    first, evidence = build(tmp_path, records, pointer_slots=[slot(0x8000, 0x1000)])
    before = {path: (evidence / path).read_bytes() for path in first.files}
    second, _ = build(tmp_path, records, pointer_slots=[slot(0x8000, 0x1000)])
    assert first.files == second.files
    assert before == {path: (evidence / path).read_bytes() for path in second.files}
    assert [u.model_dump() for u in first.units] == [u.model_dump() for u in second.units]


# ---------------------------------------------------------------- 데이터 단위 (EXT-07)


def test_pointer_table_is_a_data_unit(tmp_path):
    slots = [
        slot(0x8000, 0x1000),
        slot(0x8008, 0x1044, "inside", owner=0x1040),
        slot(0x8010, 0x2800, "none", owner=None),
        slot(0x8040, 0x1040, group=1),
    ]
    built, evidence = build(tmp_path, [fn(0x1000, "a"), fn(0x1040, "b")], pointer_slots=slots)
    table, other = [u for u in built.units if u.kind is UnitKind.DATA]
    assert table.symbol == "table@0x8000" and other.symbol == "table@0x8040"
    assert table.native.source_kind is SourceKind.DATA and table.native.complete
    assert (table.native.file_offset, table.native.size) == (0x4000, 24)
    assert table.native.section == ".data.rel.ro"
    text = lines_of(evidence, table.bundle_path)[table.line_start - 1 : table.line_end]
    assert text[0] == (
        "// ==== 함수 포인터 표 | va 0x8000 | file offset 0x4000 | 칸 3개 | 섹션 .data.rel.ro ===="
    )
    assert text[2:] == [
        "0x8000  0x1000  a@0x1000",
        "0x8008  0x1044  b@0x1040의 안 (+0x4)",
        "0x8010  0x2800  함수가 아닌 실행 영역",
    ]
    assert (built.data_units, built.slots) == (2, 4)


def test_init_and_fini_arrays_are_their_own_data_units(tmp_path):
    info = SimpleNamespace(
        arrays=[
            SimpleNamespace(address=0x8000, array="init"),
            SimpleNamespace(address=0x8008, array="fini"),
        ],
        kind=ElfKind.SHARED,
        code_pointers=(),
    )
    slots = [slot(0x8000, 0x1000), slot(0x8008, 0x1040), slot(0x8010, 0x1000)]
    built, evidence = build(
        tmp_path, [fn(0x1000, "a"), fn(0x1040, "b")], library(info=info), pointer_slots=slots
    )
    data = [u for u in built.units if u.kind is UnitKind.DATA]
    assert [u.symbol for u in data] == ["init_array@0x8000", "fini_array@0x8008", "table@0x8010"]
    assert "초기화 배열" in lines_of(evidence, data[0].bundle_path)[data[0].line_start - 1]


def test_slots_outside_the_file_are_counted_not_registered(tmp_path):
    slots = [slot(0x9000, 0x1000, segment=".bss")]
    built, _ = build(tmp_path, [fn(0x1000, "a")], pointer_slots=slots)
    assert not [u for u in built.units if u.kind is UnitKind.DATA]
    assert (built.slots, built.slots_without_file) == (1, 1)


# ---------------------------------------------------------------- 보조 인덱스 (EXT-19)


def test_index_holds_strings_symbols_types_and_cross_references(tmp_path):
    calls = [
        {"at": 0x1000, "kind": "direct", "tail": False, "target": 0x1040, "name": "b", "via": None},
        {
            "at": 0x1004,
            "kind": "imported",
            "tail": True,
            "target": 0x9000,
            "name": "read",
            "via": 1,
        },
        {
            "at": 0x1008,
            "kind": "indirect",
            "tail": False,
            "target": None,
            "name": None,
            "via": None,
        },
    ]
    built, evidence = build(
        tmp_path,
        [fn(0x1000, "a", calls=calls, refs=[0x8104, 0x8200]), fn(0x1040, "b")],
        strings=[{"va": 0x8100, "length": 8, "type": "C", "text": "hello\tx"}],
        imports=[{"name": "read", "va": 0x9000, "module": "libc.so"}],
        exports=[{"name": "a", "va": 0x1000}],
        data_names=[{"va": 0x8200, "name": "g_state", "segment": ".data"}],
        address_taken={"4160": [0x8000]},
        types="struct S { int a; };\n",
    )
    index = evidence / library().directory / "index"
    rows = [row.split("\t") for row in (index / "xrefs.tsv").read_text("utf-8").splitlines()]
    assert rows[0] == ["from", "from_name", "kind", "at", "target", "target_name"]
    assert rows[1] == ["0x1000", '"a@0x1000"', '"direct"', "0x1000", "0x1040", '"b@0x1040"']
    assert rows[2][2:] == ['"imported-tail"', "0x1004", "0x9000", '"read"']
    assert rows[3][2:] == ['"indirect"', "0x1008", "", ""]
    # 문자열의 가운데를 가리키는 참조도 그 문자열로 적는다. 탭은 칸을 깨지 않는다.
    assert rows[4][2:] == ['"data"', "", "0x8104", '"hello\\tx"']
    assert rows[5][5] == '"g_state"'
    assert (index / "types.h").read_text("utf-8") == "struct S { int a; };\n"
    assert '"hello\\tx"' in (index / "strings.tsv").read_text("utf-8")
    assert (index / "address_taken.tsv").read_text("utf-8").splitlines()[1] == (
        '0x1040\t"b@0x1040"\t"0x8000"'
    )
    assert json.loads((index / "header.json").read_text("utf-8"))["ptr_size"] == 8
    for name in ("imports.tsv", "exports.tsv", "data_names.tsv", "pointer_slots.tsv"):
        assert f"{library().directory}/index/{name}" in built.files


# ---------------------------------------------------------------- 네트워크 차단 (EXT-11, NFR-07)


@pytest.mark.skipif(not network_block_available(), reason="macOS의 sandbox-exec가 필요하다")
def test_tools_are_wrapped_in_a_no_network_sandbox():
    command = no_network(["python", "x.py"])
    assert command[:3] == ["/usr/bin/sandbox-exec", "-p", NO_NETWORK_PROFILE]
    assert command[3:] == ["python", "x.py"]
    assert "deny network" in NO_NETWORK_PROFILE


# ---------------------------------------------------------------- 사용자 확인 (EXT-27)


def register(project, tmp_path, name: str = "libgame.so", data: bytes | None = None) -> None:
    source = tmp_path / name
    source.write_bytes(data or make_elf(["Java_com_example_game_Native_run"]))
    add_target(project, source)


def all_units(project) -> list:
    return [project.store.get_unit(unit_id) for unit_id in project.store.list_unit_ids()]


def scopes(project) -> dict[str, tuple[str | None, str | None]]:
    return {r["container_path"]: (r["scope"], r["reason"]) for r in project.store.list_files()}


def test_nothing_is_decompiled_before_the_user_confirms(tmp_path):
    """EXT-27: 디컴파일하기 전에 대상의 목록을 보이고 진행 확인을 받는다."""
    with create_project(tmp_path / "projects", "demo") as project:
        register(project, tmp_path)
        summary = run_extraction(project, [NativeExtractor()])

        (request,) = project.requests.pending()
        assert summary.requests_created == [request.id]
        assert request.type is RequestType.DECISION and request.blocking
        assert "B-000001 libgame.so" in request.reason
        assert "arm64 64비트" in request.reason
        assert summary.units_added == {"native": 0}
        # 확인 전에는 분류하지 않는다. 분류되지 않은 파일이 있으면 G1이 열리지 않는다.
        assert scopes(project)["libgame.so!/libgame.so"][0] is None

        (listed,) = json.loads((project.directory / "evidence" / LIBRARIES_JSON).read_text())
        assert (listed["name"], listed["class"], listed["binary_id"]) == (
            "libgame.so",
            CLASS_OWN,
            "B-000001",
        )
        assert listed["directory"] == target_dir(listed["sha256"], "libgame.so")
        assert listed["jni_classes"] == ["com.example.game.Native"]

        # 다시 실행해도 같은 요청이 쌓이지 않는다.
        run_extraction(project, [NativeExtractor()])
        assert len(project.requests.pending()) == 1


def test_files_that_are_not_targets_are_not_decompiled(tmp_path):
    with create_project(tmp_path / "projects", "demo") as project:
        source = tmp_path / "notes.txt"
        source.write_text("plain words\n")
        add_target(project, source)
        summary = run_extraction(project, [NativeExtractor()])
        assert project.requests.pending() == []
        assert summary.units_added == {}
        assert scopes(project)["notes.txt!/notes.txt"][0] == Scope.EXCLUDED


def test_missing_ida_becomes_a_tool_request_after_confirmation(tmp_path):
    root = tmp_path / "projects"
    with create_project(root, "demo") as project:
        register(project, tmp_path)
        run_extraction(project, [NativeExtractor()])
        (request,) = project.requests.pending()
        project.requests.respond(request.id, OPTION_PROCEED)
        (project.directory / CONFIG_FILENAME).write_text(
            '[tools]\nida_dir = "/nonexistent/ida"\n', encoding="utf-8"
        )

    with open_project(root, "demo") as project:
        summary = run_extraction(project, [NativeExtractor()])
        (request,) = project.requests.pending()
        assert request.type is RequestType.TOOL
        assert "IDA" in request.reason
        assert summary.units_added == {"native": 0}
        assert scopes(project)["libgame.so!/libgame.so"][0] is None


def test_names_table_is_found_and_shown_before_the_user_confirms(tmp_path):
    """TGT-09: 사용자가 둔 이름표를 찾아, 붙일 것과 내보낼 범위를 확인 요청에 보인다."""
    with create_project(tmp_path / "projects", "demo") as project:
        symbols = project.directory / SYMBOLS_DIR
        symbols.mkdir(exist_ok=True)
        table = {"only": True, "functions": [{"va": 16, "name": "Game$$Run", "signature": None}]}
        (symbols / f"libgame.so{NAMES_SUFFIX}").write_text(json.dumps(table), encoding="utf-8")
        register(project, tmp_path)
        run_extraction(project, [NativeExtractor()])
        (request,) = project.requests.pending()
        assert f"`{SYMBOLS_DIR}/libgame.so{NAMES_SUFFIX}`" in request.reason
        assert "함수 1개. 이름표에 있는 함수만 내보낸다" in request.reason


# ---------------------------------------------------------------- 내보내기 기록에서 단위까지


def with_sections() -> bytes:
    """실행 섹션이 있는 공유 객체. `make_elf`의 것에는 섹션 표가 없다."""
    b = shared_object()
    b.dynamic(b.dyn)
    return b.build()


def run_with_export(project, monkeypatch, tmp_path, make, data: bytes | None = None, **outcome):
    """확인을 받은 뒤, IDA 대신 손으로 만든 기록을 놓는 가짜 내보내기로 추출한다.

    `make`는 작업 명세를 받아 (머리 기록에 덮어쓸 값, 함수 기록들, 표에 덮어쓸 값)을 준다.
    """
    jobs = []

    def fake_export(job, ida_dir, *, progress=None, **_):
        jobs.append(job)
        if not (job.out_dir / EXPORT_FILE).is_file():
            head, records, tables = make(job)
            write_export(job.out_dir, records, head={"input_sha256": job.sha256, **head}, **tables)
        return ExportOutcome(out_dir=job.out_dir, launches=1, isolated=True, **outcome)

    monkeypatch.setattr(native, "find_ida_dir", lambda configured: tmp_path)
    monkeypatch.setattr(native, "network_block_available", lambda: True)
    monkeypatch.setattr(native, "run_export", fake_export)
    if not project.store.list_files():
        register(project, tmp_path, data=data or with_sections())
        run_extraction(project, [NativeExtractor()])
        (request,) = project.requests.pending()
        project.requests.respond(request.id, OPTION_PROCEED)
    return run_extraction(project, [NativeExtractor()]), jobs


def plain(job):
    return (
        {},
        [fn(0x1000, "a"), fn(0x1040, "b", "failed")],
        {"pointer_slots": [slot(0x8000, 0x1000)]},
    )


def test_every_function_becomes_a_unit_and_the_summary_counts_them(tmp_path, monkeypatch):
    """EXT-24, AC-29: 대상 바이너리별로 수를 알린다."""
    with create_project(tmp_path / "projects", "demo") as project:
        summary, (job,) = run_with_export(project, monkeypatch, tmp_path, plain)
        assert summary.units_added == {"native": 3}
        assert project.requests.pending() == []
        assert job.out_dir == project.directory / ".cache" / "native-export" / job.sha256
        assert not job.relocatable
        (note,) = [n for n in summary.notes if "의사코드 단위" in n]
        assert (
            "함수 2개 가운데 의사코드 단위 1개, 디스어셈블리 대체 단위 1개, 검토 불가 0개" in note
        )
        assert "데이터 단위 1개(포인터 칸 1개)" in note
        assert any("디컴파일 실패 1개" in n for n in summary.notes)
        scope, reason = scopes(project)["libgame.so!/libgame.so"]
        assert scope == Scope.IN_SCOPE and "함수 2개" in reason

        units = all_units(project)
        assert sorted(u.symbol for u in units) == ["a@0x1000", "b@0x1040", "table@0x8000"]
        for unit in units:
            assert (project.directory / "evidence" / unit.bundle_path).is_file()
            assert unit.native.binary_sha256 == job.sha256

        # 다시 실행해도 단위가 늘지 않는다.
        again, _ = run_with_export(project, monkeypatch, tmp_path, plain)
        assert again.units_added == {"native": 0}
        assert len(all_units(project)) == 3


def test_unreviewable_function_is_registered_with_its_reason(tmp_path, monkeypatch):
    detail = {"status": "no-function", "code": None, "ea": None, "text": "다른 함수의 안이다"}

    def make(job):
        return (
            {},
            [fn(0x1000, "a"), fn(0x1004, "ghost", "no-function", decompile=detail, asm=[])],
            {},
        )

    with create_project(tmp_path / "projects", "demo") as project:
        summary, _ = run_with_export(project, monkeypatch, tmp_path, make)
        assert summary.units_added == {"native": 2}
        ghost = next(u for u in all_units(project) if u.symbol.startswith("ghost"))
        assert ghost.scope is Scope.UNREVIEWABLE and "다른 함수의 안이다" in ghost.scope_evidence


def test_named_only_export_says_what_it_leaves_out(tmp_path, monkeypatch):
    """이름표에 있는 함수만 든 기록을 쓰면, 줄어든 범위를 수와 함께 남긴다."""

    def make(job):
        coverage = [
            {
                "segment": ".text",
                "start": 0x1000,
                "end": 0x3000,
                "in_function": 8,
                "code_outside": 0x100,
                "data": 0,
                "unknown": 0,
                "code_outside_runs": 1,
            }
        ]
        return (
            {"only_named": True, "named": 1},
            [fn(0x1000, "Game$$Run")],
            {"exec_coverage": coverage},
        )

    with create_project(tmp_path / "projects", "demo") as project:
        summary, _ = run_with_export(project, monkeypatch, tmp_path, make)
        assert summary.units_added == {"native": 1}
        (note,) = [n for n in summary.notes if "이름표에 있는 함수(1개)만" in n]
        assert ".text " in note and "함수 1개" in note
        scope, reason = scopes(project)["libgame.so!/libgame.so"]
        assert scope == Scope.IN_SCOPE and "이름표에 있는 함수만" in reason


def test_full_export_reports_code_outside_functions(tmp_path, monkeypatch):
    """EXT-22: 함수로 인식되지 않은 코드의 크기를 알린다."""

    def make(job):
        coverage = [
            {
                "segment": ".text",
                "start": 0x1000,
                "end": 0x2000,
                "in_function": 0x800,
                "code_outside": 0x400,
                "data": 0,
                "unknown": 0x400,
                "code_outside_runs": 2,
            }
        ]
        return {}, [fn(0x1000, "a")], {"exec_coverage": coverage}

    with create_project(tmp_path / "projects", "demo") as project:
        summary, _ = run_with_export(project, monkeypatch, tmp_path, make)
        assert not [n for n in summary.notes if "이름표" in n]
        assert any("함수에 속하지 않는 코드가 1,024바이트(25.0%)" in n for n in summary.notes)


def test_export_of_another_file_is_not_used(tmp_path, monkeypatch):
    """캐시에 놓인 기록이 이 파일의 것이 아니면 단위를 만들지 않는다."""
    with create_project(tmp_path / "projects", "demo") as project:
        summary, _ = run_with_export(
            project,
            monkeypatch,
            tmp_path,
            lambda job: ({"input_sha256": "f" * 64}, [fn(0x1000)], {}),
        )
        assert summary.units_added == {"native": 0}
        (request,) = project.requests.pending()
        assert request.type is RequestType.TOOL and "대상과 맞지 않는다" in request.reason
        assert scopes(project)["libgame.so!/libgame.so"][0] is None


def test_export_read_with_another_word_size_is_not_used(tmp_path, monkeypatch):
    with create_project(tmp_path / "projects", "demo") as project:
        summary, _ = run_with_export(
            project, monkeypatch, tmp_path, lambda job: ({"bits": 32}, [fn(0x1000)], {})
        )
        assert summary.units_added == {"native": 0}
        (request,) = project.requests.pending()
        assert "32비트" in request.reason


def test_failed_export_becomes_a_tool_request(tmp_path, monkeypatch):
    with create_project(tmp_path / "projects", "demo") as project:
        run_with_export(project, monkeypatch, tmp_path, plain)

    def broken(job, ida_dir, **_):
        raise ExportError("IDA가 종료 코드 1로 끝났다")

    with create_project(tmp_path / "projects", "other") as project:
        register(project, tmp_path, data=with_sections())
        run_extraction(project, [NativeExtractor()])
        (request,) = project.requests.pending()
        project.requests.respond(request.id, OPTION_PROCEED)
        monkeypatch.setattr(native, "run_export", broken)
        summary = run_extraction(project, [NativeExtractor()])
        (request,) = project.requests.pending()
        assert request.type is RequestType.TOOL and "추출에 실패했다" in request.reason
        assert "종료 코드 1" in request.error_text
        assert summary.units_added == {"native": 0}


def test_interrupted_export_and_shared_user_dir_are_noted(tmp_path, monkeypatch):
    def make(job):
        return {}, [fn(0x1000, "a")], {}

    with create_project(tmp_path / "projects", "demo") as project:
        monkeypatch.setattr(native, "find_ida_dir", lambda configured: tmp_path)
        monkeypatch.setattr(native, "network_block_available", lambda: True)

        def fake_export(job, ida_dir, **_):
            write_export(job.out_dir, [fn(0x1000, "a")], head={"input_sha256": job.sha256})
            (job.out_dir / EXPORT_FILE).write_text(json.dumps({"launches": 3}), encoding="utf-8")
            return ExportOutcome(out_dir=job.out_dir, launches=3, isolated=False)

        monkeypatch.setattr(native, "run_export", fake_export)
        register(project, tmp_path, data=with_sections())
        run_extraction(project, [NativeExtractor()])
        (request,) = project.requests.pending()
        project.requests.respond(request.id, OPTION_PROCEED)
        summary = run_extraction(project, [NativeExtractor()])
        assert any("3번에 나뉘어" in n for n in summary.notes)
        assert any("사용자 폴더를 그대로 썼다" in n for n in summary.notes)


def test_names_table_and_settings_reach_the_export_job(tmp_path, monkeypatch):
    with create_project(tmp_path / "projects", "demo") as project:
        symbols = project.directory / SYMBOLS_DIR
        symbols.mkdir(exist_ok=True)
        table = {"only": False, "functions": [{"va": 4096, "name": "Game$$Run", "signature": None}]}
        names = symbols / f"libgame.so{NAMES_SUFFIX}"
        names.write_text(json.dumps(table), encoding="utf-8")
        (project.directory / CONFIG_FILENAME).write_text(
            "[tools]\ndecompile_seconds = 30\nida_checkpoint_seconds = 0\n", encoding="utf-8"
        )

    with open_project(tmp_path / "projects", "demo") as project:
        summary, (job,) = run_with_export(project, monkeypatch, tmp_path, plain)
        assert job.names_file == names
        assert (job.function_seconds, job.checkpoint_seconds) == (30, 0)
        assert job.isolate_user_dir
        # 적용한 이름표를 증적 묶음에 함께 둔다.
        (unit,) = [u for u in all_units(project) if u.symbol == "a@0x1000"]
        copied = unit.bundle_path.split("/pseudo/")[0] + "/index/names.json"
        assert json.loads((project.directory / "evidence" / copied).read_text()) == table
        assert summary.units_added == {"native": 3}
