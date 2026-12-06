"""T1-05 네이티브 라이브러리 추출 (EXT-05, EXT-08, EVD-03, SCP-01, SCP-02, SCP-13)."""

from __future__ import annotations

import io
import json
import zipfile

import pytest

from helpers import make_elf
from sat.config import CONFIG_FILENAME
from sat.extract import native
from sat.extract.base import ExtractContext, FileEntry
from sat.extract.elf import ElfInfo, jni_class, read_elf
from sat.extract.filetypes import FileType
from sat.extract.inventory import add_target
from sat.extract.native import (
    CLASS_IL2CPP,
    CLASS_OWN,
    CLASS_THIRD_PARTY,
    LIBRARIES_JSON,
    Library,
    NativeExtractor,
    build_native_units,
    choose_abi,
    classify,
    scope_digest,
    split_lib_path,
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


def entry(inner: str, sha: str = "a" * 64, size: int = 100) -> FileEntry:
    return FileEntry(
        container_path=f"app.apk!/{inner}",
        bundle_path=f"raw/app.apk/{inner}",
        sha256=sha,
        file_type=FileType.ELF,
        size=size,
    )


def library(name: str, jni: tuple[str, ...] = (), abi: str = "arm64-v8a") -> Library:
    """`jni`는 이 라이브러리가 네이티브 메서드를 구현하는 Java 클래스들이다."""
    exports = tuple("Java_" + cls.replace("_", "_1").replace(".", "_") + "_run" for cls in jni)
    return Library(
        entry=entry(f"lib/{abi}/{name}"),
        name=name,
        abi=abi,
        info=ElfInfo("arm64-v8a", True, exports),
    )


@pytest.fixture
def ctx(tmp_path):
    with create_project(tmp_path, "demo") as project:
        yield ExtractContext(project.directory, project.directory / "evidence", project.config)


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
    assert info.machine == "arm64-v8a"
    assert info.exported_functions == ("JNI_OnLoad", "Java_com_example_Native_run", "helper")
    assert info.jni_classes == ("com.example.Native",)
    assert info.registers_natives_dynamically


def test_non_elf_is_not_read(tmp_path):
    path = tmp_path / "x.so"
    path.write_bytes(b"not an elf" * 10)
    assert read_elf(path) is None


# ---------------------------------------------------------------- ABI 선택 (EXT-08)


def test_lib_path_is_split_into_abi_and_name():
    assert split_lib_path("lib/arm64-v8a/libgame.so") == ("arm64-v8a", "libgame.so")
    assert split_lib_path("assets/bin/libextra.so") == ("", "libextra.so")


def test_one_representative_abi_is_kept_per_library():
    libs = [
        library("libgame.so", abi="armeabi-v7a"),
        library("libgame.so", abi="arm64-v8a"),
        library("libgame.so", abi="x86_64"),
        library("libonly32.so", abi="armeabi-v7a"),
    ]
    chosen = {lib.name: lib for lib in choose_abi(libs, "arm64-v8a")}
    assert chosen["libgame.so"].abi == "arm64-v8a"
    assert len(chosen["libgame.so"].duplicates) == 2
    # 특정 ABI에만 있는 라이브러리는 그대로 검토 대상이다.
    assert chosen["libonly32.so"].abi == "armeabi-v7a"
    assert chosen["libonly32.so"].duplicates == []


# ---------------------------------------------------------------- 분류 (SCP-01, SCP-02, SCP-13)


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


def test_unlisted_library_is_own_code(ctx):
    """SCP-02: 판별할 수 없으면 자체 코드로 본다."""
    lib = library("libgame.so", ("com.example.game.Native",))
    classify(lib, ctx)
    assert lib.klass == CLASS_OWN


def test_library_whose_jni_classes_are_all_third_party_is_third_party(ctx):
    lib = library("libsigner.so", ("com.adjust.sdk.sig.NativeLibHelper",))
    classify(lib, ctx)
    assert lib.klass == CLASS_THIRD_PARTY
    assert "Adjust" in lib.evidence and "com.adjust.sdk.sig.NativeLibHelper" in lib.evidence


def test_mixed_jni_classes_stay_own_code(ctx):
    lib = library("libmixed.so", ("com.adjust.sdk.X", "com.example.game.Native"))
    classify(lib, ctx)
    assert lib.klass == CLASS_OWN


def test_il2cpp_body_is_set_aside(ctx):
    lib = library("libil2cpp.so")
    classify(lib, ctx)
    assert lib.klass == CLASS_IL2CPP


def test_scope_digest_changes_with_the_classification():
    a, b = library("libgame.so"), library("libgame.so")
    b.klass = CLASS_THIRD_PARTY
    assert scope_digest([a]) == scope_digest([library("libgame.so")])
    assert scope_digest([a]) != scope_digest([b])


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


def make_apk() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        game = make_elf(["Java_com_example_game_Native_run"])
        zf.writestr("lib/arm64-v8a/libgame.so", game)
        game32 = make_elf(["Java_com_example_game_Native_run"], 0x28)
        zf.writestr("lib/armeabi-v7a/libgame.so", game32)
        zf.writestr("lib/arm64-v8a/libunity.so", make_elf(["UnityMain"]))
        zf.writestr("lib/arm64-v8a/libsdk.so", make_elf(["Java_com_google_firebase_X_y"]))
    return buffer.getvalue()


def scopes(project) -> dict[str, tuple[str | None, str | None]]:
    return {r["container_path"]: (r["scope"], r["reason"]) for r in project.store.list_files()}


def test_nothing_is_decompiled_before_the_user_confirms_the_scope(tmp_path):
    source = tmp_path / "app.apk"
    source.write_bytes(make_apk())
    with create_project(tmp_path / "projects", "demo") as project:
        add_target(project, source)
        summary = run_extraction(project, [NativeExtractor()])

        (request,) = project.requests.pending()
        assert summary.requests_created == [request.id]
        assert request.type is RequestType.DECISION and request.blocking
        assert "libgame.so" in request.reason and "자체 코드" in request.reason
        assert summary.units_added == {"native": 0}

        state = scopes(project)
        assert state["app.apk!/lib/arm64-v8a/libgame.so"][0] is None  # 확인 전에는 분류하지 않는다
        assert state["app.apk!/lib/armeabi-v7a/libgame.so"][0] == Scope.EXCLUDED
        assert "ABI 중복" in state["app.apk!/lib/armeabi-v7a/libgame.so"][1]
        assert "Unity 엔진" in state["app.apk!/lib/arm64-v8a/libunity.so"][1]
        assert "JNI 클래스" in state["app.apk!/lib/arm64-v8a/libsdk.so"][1]

        listing = json.loads((project.directory / "evidence" / LIBRARIES_JSON).read_text())
        assert {lib["name"]: lib["class"] for lib in listing} == {
            "libgame.so": CLASS_OWN,
            "libsdk.so": CLASS_THIRD_PARTY,
            "libunity.so": CLASS_THIRD_PARTY,
        }

        # 다시 실행해도 같은 요청이 쌓이지 않는다.
        run_extraction(project, [NativeExtractor()])
        assert len(project.requests.pending()) == 1


def test_missing_ida_becomes_a_tool_request_after_confirmation(tmp_path):
    source = tmp_path / "app.apk"
    source.write_bytes(make_apk())
    root = tmp_path / "projects"
    with create_project(root, "demo") as project:
        add_target(project, source)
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
        assert scopes(project)["app.apk!/lib/arm64-v8a/libgame.so"][0] is None


def test_line_counter_reads_only_what_was_added(tmp_path):
    """내보낸 함수 수로 진행을 알린다. 커지는 파일을 거듭 처음부터 읽지 않는다."""
    from sat.extract.native import _LineCounter

    path = tmp_path / "export.jsonl"
    counter = _LineCounter(path)
    assert counter.count() == 0  # 아직 파일이 없다
    path.write_text("header\none\n")
    assert counter.count() == 2
    with open(path, "a") as handle:
        handle.write("two\nthree\npartial")
    assert counter.count() == 4 and counter.offset == path.stat().st_size
