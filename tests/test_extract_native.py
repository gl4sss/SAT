"""T1-05 네이티브 라이브러리 추출 (EXT-05, EXT-08, EVD-03, SCP-01, SCP-02, SCP-13)."""

from __future__ import annotations

import json

import pytest

from helpers import make_elf
from sat.config import CONFIG_FILENAME
from sat.extract import native
from sat.extract.base import FileEntry
from sat.extract.elf import jni_class, read_elf
from sat.extract.filetypes import FileType
from sat.extract.inventory import add_target
from sat.extract.native import (
    CLASS_OWN,
    LIBRARIES_JSON,
    Library,
    NativeExtractor,
    build_native_units,
    scope_digest,
)
from sat.extract.pipeline import run_extraction
from sat.extract.sandbox import NO_NETWORK_PROFILE, network_block_available, no_network
from sat.extract.thirdparty import (
    match_native_name,
    match_package,
    native_patterns,
    package_prefixes,
)
from sat.models.records import RequestType, Scope
from sat.project import create_project, open_project
from sat.userreq.requests import OPTION_PROCEED


def library(name: str, sha: str = "a" * 64) -> Library:
    entry = FileEntry(
        container_path=f"{name}!/{name}",
        bundle_path=f"raw/{name}/{name}",
        sha256=sha,
        file_type=FileType.ELF,
        size=100,
        binary_id="B-000001",
    )
    return Library(entry=entry, name=name)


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


# ---------------------------------------------------------------- 서드파티 목록 (SCP-13)


def test_default_lists_load():
    assert ("libunity.so", "Unity 엔진") in native_patterns()
    assert any(prefix == "androidx." for prefix, _ in package_prefixes())


def test_library_is_matched_by_file_name_pattern():
    match = match_native_name("libFirebaseCppApp-12_10_1.so", native_patterns())
    assert match.label == "Firebase C++ SDK"
    assert match_native_name("libgame.so", native_patterns()) is None


def test_longest_package_prefix_wins():
    prefixes = [("com.google.", "Google"), ("com.google.firebase.", "Firebase")]
    assert match_package("com.google.firebase.auth.X", prefixes).label == "Firebase"
    assert match_package("com.example.X", prefixes) is None


def test_scope_digest_changes_with_the_targets():
    assert scope_digest([library("libgame.so")]) == scope_digest([library("libgame.so")])
    assert scope_digest([library("libgame.so")]) != scope_digest([library("libgame.so", "b" * 64)])
    assert scope_digest([library("libgame.so")]) != scope_digest([library("libother.so")])


# ---------------------------------------------------------------- 단위 만들기 (EXT-05, EVD-03)


def record(name: str, va: int, code: str, *, offset: int | None = None, error=None) -> dict:
    return {
        "name": name,
        "va": va,
        "file_offset": va if offset is None else offset,
        "size": 16,
        "code": code,
        "error": error,
    }


def build(records):
    return build_native_units(
        records,
        "extracted/native/app.apk/libgame.so",
        "app.apk!/lib/arm64-v8a/libgame.so",
        "lib/arm64-v8a/libgame.so",
    )


def test_each_function_is_a_unit_with_address_and_offset():
    built = build(
        [
            record("init", 0x1000, "void init()\n{\n  setup();\n}"),
            record("run", 0x1040, "int run(int a)\n{\n  return a;\n}", offset=0x40),
        ]
    )
    first, second = built.units
    assert first.symbol == "init@0x1000"
    assert (first.line_start, first.line_end, first.line_count) == (1, 5, 5)
    assert second.native.virtual_address == 0x1040
    assert second.native.file_offset == 0x40
    assert second.native.library == "lib/arm64-v8a/libgame.so"
    text = built.files[first.bundle_path].split("\n")
    assert text[0] == "// ==== init | va 0x1000 | file offset 0x1000 | size 16 ===="
    assert text[second.line_start - 1].startswith("// ==== run | va 0x1040")
    assert text[second.line_end - 1] == "}"


def test_imports_without_a_body_are_not_units():
    built = build([record(".malloc", 0x9000, None, offset=-1), record("run", 0x1000, "x")])
    assert [u.symbol for u in built.units] == ["run@0x1000"]
    assert (built.functions, built.imports) == (1, 1)


def test_failed_function_keeps_its_disassembly():
    """함수를 빠뜨리지 않는다. 디컴파일에 실패하면 디스어셈블리가 단위가 된다."""
    built = build([record("hard", 0x2000, "00002000  RET", error="call analysis failed")])
    (unit,) = built.units
    text = built.files[unit.bundle_path].split("\n")
    assert "디컴파일 실패: call analysis failed" in text[1]
    assert text[2] == "00002000  RET"
    assert built.failed == 1


def test_long_output_is_split_at_function_boundaries(monkeypatch):
    monkeypatch.setattr(native, "SHARD_MAX_LINES", 10)
    body = "\n".join(f"line{i};" for i in range(6))
    built = build([record(f"f{i}", 0x1000 + i * 0x10, body) for i in range(4)])
    assert len(built.files) == 4  # 함수 하나가 7줄이라 한 파일에 둘이 들어가지 않는다
    for unit in built.units:
        text = built.files[unit.bundle_path].split("\n")
        assert text[unit.line_start - 1].startswith(f"// ==== {unit.symbol.split('@')[0]} ")
        assert unit.line_start == 1


# ---------------------------------------------------------------- 네트워크 차단 (EXT-11, NFR-07)


@pytest.mark.skipif(not network_block_available(), reason="macOS의 sandbox-exec가 필요하다")
def test_tools_are_wrapped_in_a_no_network_sandbox():
    command = no_network(["python", "x.py"])
    assert command[:3] == ["/usr/bin/sandbox-exec", "-p", NO_NETWORK_PROFILE]
    assert command[3:] == ["python", "x.py"]
    assert "deny network" in NO_NETWORK_PROFILE


# ---------------------------------------------------------------- 사용자 확인 (REQ-07)


def register(project, tmp_path, name: str = "libgame.so") -> None:
    source = tmp_path / name
    source.write_bytes(make_elf(["Java_com_example_game_Native_run"]))
    add_target(project, source)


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
