"""T1-08 ~ T1-14: 분류, 호출 그래프, 경계 코드, 남은 파일, 알려진 취약점, 추출 확인."""

from __future__ import annotations

import io
import json
import os
import sqlite3
import zipfile

import pytest
from typer.testing import CliRunner

from helpers import make_unit
from sat.cli import app
from sat.config import CONFIG_FILENAME, Config
from sat.extract.appmap import detect_runtimes
from sat.extract.boundary import EVIDENCE_CALLED, EVIDENCE_EXPORTED, select_boundary
from sat.extract.callgraph import (
    assign_layers,
    compute_layers,
    java_calls,
    native_calls,
    normalize,
    script_calls,
    smali_calls,
)
from sat.extract.classify import Classifier, class_of, classify_units
from sat.extract.detect import (
    OPTION_EXCLUDE_DATA,
    LeftoverExtractor,
    entropy,
    find_packers,
)
from sat.extract.filetypes import FileType
from sat.extract.inventory import add_target
from sat.extract.osv import (
    OSV_API,
    SOURCE_LOCAL,
    SOURCE_ONLINE,
    Library,
    http_json,
    identify_libraries,
    is_affected,
    match_known_vulnerabilities,
    query_osv,
    version_key,
)
from sat.extract.pipeline import run_extraction
from sat.models.records import FindingKind, RequestType, Scope
from sat.project import create_project, open_project
from sat.store import SCHEMA_VERSION, Store
from sat.userreq.requests import OPTION_EXEMPT, OPTION_SUPPLIED, WITHDRAWN

OPAQUE = bytes(range(256)) * 32
RANDOM = os.urandom(64 * 1024)


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        yield p


def method(n: int, symbol: str, **extra):
    return make_unit(n, symbol=symbol, **extra)


def scope_of(project, unit_id: str):
    unit = project.store.get_unit(unit_id)
    return unit.scope, unit.exclusion_reason, unit.scope_evidence


# ---------------------------------------------------------------- 분류 (T1-09)


def test_class_is_taken_from_the_unit_identifier():
    assert class_of("com.a.B$C.run(I)V", "메서드") == "com.a.B$C"
    assert class_of("com.a.B$C", "필드·초기화 블록") == "com.a.B$C"


@pytest.mark.parametrize(
    ("class_name", "reason"),
    [
        ("androidx.core.app.ActivityCompat", "서드파티"),
        ("com.google.firebase.auth.FirebaseAuth", "서드파티"),
        ("com.example.app.R", "보일러플레이트 생성 코드"),
        ("com.example.app.R$string", "보일러플레이트 생성 코드"),
        ("com.example.app.di.Repository_Factory", "보일러플레이트 생성 코드"),
        ("com.example.app.Hilt_MainActivity", "보일러플레이트 생성 코드"),
        ("com.example.app.databinding.ActivityMainBinding", "보일러플레이트 생성 코드"),
    ],
)
def test_known_third_party_and_boilerplate_are_excluded_with_a_reason(class_name, reason):
    decision = Classifier(Config()).classify_class(class_name)
    assert decision.scope is Scope.EXCLUDED
    assert decision.reason == reason
    assert decision.evidence  # SCP-01: 판별 근거를 기록한다


@pytest.mark.parametrize(
    "class_name",
    [
        "com.example.app.MainActivity",
        "a.b",  # 난독화되어 판별할 수 없으면 검토 대상이다 (SCP-02, SCP-06)
        "com.example.app.BuildConfig",  # 앱 고유 값이 실리는 생성 코드는 검토한다 (SCP-05)
        "com.example.app.data.UserDao_Impl",
        "com.example.app.IRemote$Stub",
    ],
)
def test_everything_else_stays_in_scope(class_name):
    assert Classifier(Config()).classify_class(class_name).scope is Scope.IN_SCOPE


def test_units_are_classified_and_reclassified_when_settings_change(tmp_path):
    """SCP-07, SCP-08: 설정을 고치면 분류가 따라 바뀐다."""
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        p.store.add_units(
            [
                method(1, "com.example.app.Main.run()V"),
                method(2, "androidx.core.A.b()V"),
                method(3, "com.vendor.sdk.Tracker.send()V"),
                method(4, "com.example.old.Legacy.run()V"),
                make_unit(
                    5,
                    symbol="META-INF/androidx.core_core.version",
                    kind="설정 파일",
                    code_kind="설정 파일",
                ),
                method(6, "x.y.z()V", scope="제외", exclusion_reason="검토 불가(면제 승인됨)"),
            ]
        )
        summary = classify_units(p)
        assert (summary.in_scope, summary.third_party) == (3, 2)
        assert scope_of(p, "U-000002")[:2] == (Scope.EXCLUDED, "서드파티")
        assert "AndroidX" in scope_of(p, "U-000002")[2]
        assert scope_of(p, "U-000005")[:2] == (Scope.EXCLUDED, "서드파티")
        assert scope_of(p, "U-000003")[0] is Scope.IN_SCOPE
        # 사용자 결정은 건드리지 않는다.
        assert scope_of(p, "U-000006")[1] == "검토 불가(면제 승인됨)"
        assert classify_units(p).changed == 0
        (p.directory / CONFIG_FILENAME).write_text(
            '[scope]\nthird_party_packages = ["com.vendor.sdk."]\n'
            'own_packages = ["androidx.core."]\nexclude_patterns = ["com.example.old.*"]\n',
            encoding="utf-8",
        )
    with open_project(root, "demo") as p:
        summary = classify_units(p)
        assert summary.changed == 3
        assert scope_of(p, "U-000003")[:2] == (Scope.EXCLUDED, "서드파티")
        assert scope_of(p, "U-000002")[0] is Scope.IN_SCOPE
        assert scope_of(p, "U-000004")[1] == "보일러플레이트 생성 코드"
        listing = json.loads(
            (p.directory / "evidence" / "extracted" / "third-party.json").read_text()
        )
        assert {
            "name": "사용자 설정(third_party_packages)",
            "packages": ["com.vendor.sdk"],
            "units": 1,
        } in listing  # SCP-03


# ---------------------------------------------------------------- 호출 목록 (T1-10)

JAVA = b"""package a;
class Box {
    private final Helper helper = new Helper();

    int grow(int by) {
        check(by);
        return this.helper.add(by, Math.max(1, by));
    }
}
"""


def test_java_calls_are_method_names_and_constructors():
    found = java_calls(JAVA)
    assert (3, "new Helper") in found
    assert sorted(name for line, name in found if line >= 5) == ["add", "check", "max"]


def test_script_calls():
    names = {name for _, name in script_calls(b"var x = a.b.load(1); new Foo(x); run();")}
    assert names == {"load", "new Foo", "run"}


def test_smali_calls():
    lines = [
        ".method public run()V",
        "    new-instance v0, Lcom/a/Helper;",
        "    invoke-direct {v0}, Lcom/a/Helper;-><init>()V",
        "    invoke-virtual {v0, p1}, Lcom/a/Helper;->add(I)I",
        ".end method",
    ]
    assert smali_calls(lines, 1, 5) == ["<init>", "add", "new Helper"]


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


def test_names_are_compared_ignoring_the_symbols_the_tools_rewrite():
    assert normalize("Game.Battle<T>$$Step") == normalize("Game_Battle_T___Step")


# ---------------------------------------------------------------- 층 (REV-23)


def test_leaves_come_first_and_callers_above_their_callees():
    layers = compute_layers(["a", "b", "c", "d"], {"a": {"b"}, "b": {"c"}})
    assert layers == {"c": 0, "b": 1, "a": 2, "d": 0}


def test_mutually_recursive_units_share_a_layer():
    edges = {"top": {"x"}, "x": {"y"}, "y": {"x", "leaf"}}
    layers = compute_layers(["leaf", "top", "x", "y"], edges)
    assert layers["x"] == layers["y"] == 1
    assert (layers["leaf"], layers["top"]) == (0, 2)


def test_calls_to_units_outside_the_set_do_not_count():
    assert compute_layers(["a"], {"a": {"third.party"}}) == {"a": 0}


def test_layering_handles_a_long_chain_without_recursion():
    nodes = [f"n{i:05d}" for i in range(5000)]
    edges = {nodes[i]: {nodes[i + 1]} for i in range(len(nodes) - 1)}
    layers = compute_layers(nodes, edges)
    assert (layers[nodes[0]], layers[nodes[-1]]) == (4999, 0)


# ---------------------------------------------------------------- 경계 코드 (T1-11)


def set_edges(project, edges) -> None:
    with project.store.transaction():
        project.store.execute("DELETE FROM call_edges")
        project.store.conn.executemany("INSERT INTO call_edges VALUES (?, ?)", edges)


def write_manifest(project, exported: list[str]) -> None:
    path = project.directory / "evidence" / "extracted" / "config" / "app.apk" / "manifest.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    components = [{"name": name, "exported": True} for name in exported]
    path.write_text(json.dumps({"components": components}), encoding="utf-8")


def test_boundary_code_is_brought_back_into_scope(project):
    """SCP-12."""
    project.store.add_units(
        [
            method(1, "com.example.app.Main.run()V"),
            method(2, "com.vendor.sdk.Api.send(Ljava/lang/String;)V"),
            method(3, "com.vendor.sdk.internal.Queue.push()V"),
            method(4, "kotlin.collections.CollectionsKt.listOf()Ljava/util/List;"),
            method(5, "com.vendor.sdk.PushReceiver.onReceive()V"),
            method(6, "com.vendor.sdk.PushReceiver$1.run()V"),
        ]
    )
    (project.directory / CONFIG_FILENAME).write_text(
        '[scope]\nthird_party_packages = ["com.vendor.sdk."]\n', encoding="utf-8"
    )
    project.config = __import__("sat.config", fromlist=["load_config"]).load_config(
        project.directory
    )
    classify_units(project)
    write_manifest(project, ["com.vendor.sdk.PushReceiver"])
    # 자체 코드 → Api.send → Queue.push, 자체 코드 → kotlin
    set_edges(
        project, [("U-000001", "U-000002"), ("U-000002", "U-000003"), ("U-000001", "U-000004")]
    )

    summary = select_boundary(project)
    assert (summary.called_method_units, summary.exported_component_units) == (1, 2)
    assert scope_of(project, "U-000002") == (Scope.IN_SCOPE, None, EVIDENCE_CALLED)
    assert scope_of(project, "U-000005") == (Scope.IN_SCOPE, None, EVIDENCE_EXPORTED)
    assert scope_of(project, "U-000006")[2] == EVIDENCE_EXPORTED  # 공개 컴포넌트의 안쪽 클래스
    assert project.store.get_unit("U-000002").boundary
    # 한 단계 더 들어간 내부와 표준 라이브러리는 넣지 않는다.
    assert scope_of(project, "U-000003")[1] == "서드파티"
    assert scope_of(project, "U-000004")[1] == "서드파티"

    assert assign_layers(project) == 2
    assert project.store.get_unit("U-000001").layer == 1
    assert project.store.get_unit("U-000002").layer == 0
    assert project.store.get_unit("U-000003").layer is None  # 검토 대상이 아니면 층이 없다

    # 호출이 사라지면 경계 코드에서 빠지고, 분류를 다시 돌리면 서드파티로 돌아간다.
    set_edges(project, [])
    assert select_boundary(project).removed == 1
    classify_units(project)
    assert scope_of(project, "U-000002")[1] == "서드파티"


# ---------------------------------------------------------------- 남은 파일 (T1-06, T1-08, T1-14)


def make_zip(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buffer.getvalue()


def add(project, tmp_path, entries: dict[str, bytes]) -> None:
    source = tmp_path / "app.apk"
    source.write_bytes(make_zip(entries))
    add_target(project, source)


def leftover(project):
    return run_extraction(project, [LeftoverExtractor()])


def file_scopes(project) -> dict[str, tuple]:
    return {r["container_path"]: (r["scope"], r["reason"]) for r in project.store.list_files()}


def test_entropy_tells_random_bytes_from_plain_data():
    assert entropy(RANDOM) > 7.9
    assert entropy(b"aaaa" * 1000) == 0.0
    assert entropy(b"") == 0.0


def test_unknown_files_are_excluded_only_after_the_user_says_so(project, tmp_path):
    """EXT-03: 유형을 알 수 없는 파일을 임의로 제외하지 않는다."""
    add(project, tmp_path, {"assets/data/a.bin": OPAQUE, "assets/data/b.bin": OPAQUE + b"x"})
    leftover(project)
    (request,) = project.requests.pending()
    assert request.type is RequestType.DECISION
    assert "assets/data (unknown): 2개" in request.reason
    assert file_scopes(project)["app.apk!/assets/data/a.bin"][0] is None

    project.requests.respond(request.id, OPTION_EXCLUDE_DATA)
    summary = leftover(project)
    assert file_scopes(project)["app.apk!/assets/data/a.bin"][0] == Scope.EXCLUDED
    assert summary.unclassified_files == 0


def test_code_bearing_formats_are_never_offered_for_bulk_exclusion(project, tmp_path):
    hermes = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f" + b"\x00" * 64
    add(project, tmp_path, {"assets/index.android.bundle": hermes, "assets/x.bin": OPAQUE})
    leftover(project)
    by_type = {r.type: r for r in project.requests.pending()}
    assert "Hermes 바이트코드" in by_type[RequestType.MATERIAL].reason
    assert "index.android.bundle" not in by_type[RequestType.DECISION].reason

    project.requests.respond(by_type[RequestType.MATERIAL].id, OPTION_EXEMPT)
    leftover(project)
    scope, reason = file_scopes(project)["app.apk!/assets/index.android.bundle"]
    assert scope == Scope.EXCLUDED and "면제 승인됨" in reason


def test_packer_traces_mark_encrypted_files_as_unobtained(project, tmp_path):
    """EXT-09."""
    elf = b"\x7fELF\x02\x01\x01" + b"\x00" * 64
    plain = b"\x00\x09\x08\x07" * 4096  # 유형은 알 수 없지만 암호화된 것처럼 보이지는 않는다
    add(
        project,
        tmp_path,
        {"lib/arm64-v8a/libjiagu.so": elf, "assets/payload": RANDOM, "assets/plain": plain},
    )
    leftover(project)
    state = file_scopes(project)
    assert state["app.apk!/assets/payload"][0] == Scope.UNOBTAINED
    assert "패커" in state["app.apk!/lib/arm64-v8a/libjiagu.so"][1]
    assert state["app.apk!/assets/plain"][0] is None  # 암호화로 보이지 않는 것은 따로 묻는다
    material = [r for r in project.requests.pending() if r.type is RequestType.MATERIAL]
    assert len(material) == 1 and not material[0].blocking  # REQ-08: 비차단


def test_packer_library_names_are_matched():
    from sat.extract.base import FileEntry

    entries = [
        FileEntry(f"a!/lib/arm64-v8a/{n}", f"raw/a/{n}", "0" * 64, FileType.ELF, 10)
        for n in ("libjiagu_64.so", "libgame.so")
    ]
    assert [(e.inner_path, label) for e, label in find_packers(entries)] == [
        ("lib/arm64-v8a/libjiagu_64.so", "Qihoo 360 Jiagu")
    ]


def test_request_is_withdrawn_when_its_reason_is_gone(project, tmp_path):
    add(project, tmp_path, {"assets/data/a.bin": OPAQUE})
    run_extraction(project)
    (request,) = [r for r in project.requests.pending() if r.type is RequestType.DECISION]
    project.store.set_file_scope("app.apk!/assets/data/a.bin", Scope.EXCLUDED, "시험")
    run_extraction(project)
    assert project.requests.get(request.id).response == WITHDRAWN
    assert [r for r in project.requests.pending() if r.type is RequestType.DECISION] == []


def test_runtimes_are_detected_from_the_inventory():
    def files(*items):
        return [{"container_path": f"a.apk!/{path}", "file_type": kind} for path, kind in items]

    assert detect_runtimes(files(("classes.dex", FileType.DEX))) == ["Android (DEX)"]
    unity = files(("lib/arm64-v8a/libil2cpp.so", FileType.ELF))
    assert detect_runtimes(unity) == ["Unity (IL2CPP)"]
    rn = files(("assets/index.android.bundle", FileType.HERMES))
    assert detect_runtimes(rn) == ["React Native (Hermes)"]
    assert "Cordova" in detect_runtimes(files(("assets/www/index.html", FileType.HTML)))
    assert "Flutter (지원하지 않음)" in detect_runtimes(
        files(("lib/arm64-v8a/libflutter.so", FileType.ELF))
    )


# ---------------------------------------------------------------- 알려진 취약점 (T1-13)


def test_versions_are_ordered_the_way_maven_orders_them():
    ordered = ["1.0.0-alpha1", "1.0.0-rc1", "1.0.0", "1.0.1", "1.2.0", "1.10.0", "2.0"]
    assert sorted(ordered, key=version_key) == ordered


RECORD = {
    "id": "GHSA-test-0001",
    "summary": "예시 취약점",
    "modified": "2026-10-01T00:00:00Z",
    "affected": [
        {
            "package": {"ecosystem": "Maven", "name": "com.example:lib"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}],
        }
    ],
}


@pytest.mark.parametrize(
    ("coordinate", "version", "expected"),
    [
        ("com.example:lib", "1.1.9", True),
        ("com.example:lib", "1.2.0", False),
        ("com.example:lib", "2.0.0", False),
        ("com.example:other", "1.0.0", False),
    ],
)
def test_affected_range(coordinate, version, expected):
    assert is_affected(Library(coordinate, version, "x"), RECORD) is expected


LIBRARY_FILES = {
    "META-INF/com.example_lib.version": b"1.1.0\n",
    "META-INF/maven/org.sample/tool/pom.properties": b"version=3.0\ngroupId=x\n",
}


def library_project(tmp_path, config: str = ""):
    """버전 표기가 둘 든 앱으로 프로젝트를 만들어 추출까지 한 뒤 닫는다."""
    root = tmp_path / "projects"
    source = tmp_path / "app.apk"
    source.write_bytes(make_zip(LIBRARY_FILES))
    with create_project(root, "demo") as p:
        if config:
            (p.directory / CONFIG_FILENAME).write_text(config, encoding="utf-8")
    with open_project(root, "demo") as p:
        add_target(p, source)
        run_extraction(p, [])
    return root


class FakeOsv:
    """OSV 서버를 흉내 낸다. 받은 요청을 기록한다."""

    def __init__(self, vulns: dict[str, list[str]], paged: bool = False) -> None:
        self.vulns = vulns  # "이름@버전" → 취약점 ID
        self.paged = paged
        self.calls: list[tuple[str, dict | None]] = []

    def __call__(self, url: str, body: dict | None = None) -> dict:
        self.calls.append((url, body))
        if url == f"{OSV_API}/v1/querybatch":
            results = []
            for query in body["queries"]:
                key = f"{query['package']['name']}@{query['version']}"
                ids = self.vulns.get(key, [])
                if self.paged and len(ids) > 1:
                    # 한 쪽에 하나씩만 준다.
                    index = int(query.get("page_token", "0"))
                    result = {"vulns": [{"id": ids[index], "modified": "x"}]}
                    if index + 1 < len(ids):
                        result["next_page_token"] = str(index + 1)
                    results.append(result)
                else:
                    found = [{"id": i, "modified": "x"} for i in ids]
                    results.append({"vulns": found} if found else {})
            return {"results": results}
        vuln_id = url.rsplit("/", 1)[-1]
        return {"id": vuln_id, "summary": f"{vuln_id} 요약", "modified": "2026-11-01T00:00:00Z"}


def test_libraries_are_identified_from_version_marks(tmp_path):
    with open_project(library_project(tmp_path), "demo") as p:
        assert [(lib.coordinate, lib.version) for lib in identify_libraries(p)] == [
            ("com.example:lib", "1.1.0"),
            ("org.sample:tool", "3.0"),
        ]


def test_odd_version_marks_are_read_or_dropped(tmp_path):
    root = tmp_path / "projects"
    source = tmp_path / "app.apk"
    source.write_bytes(
        make_zip(
            {
                "META-INF/kotlinx_coroutines_core.version": b"1.10.2\n",
                "META-INF/kotlinx_coroutines_play_services.version": b"1.10.2\n",
                "META-INF/androidx.arch.core_core-runtime.version": b"task ':x' property\n",
            }
        )
    )
    with create_project(root, "demo") as p:
        add_target(p, source)
        run_extraction(p, [])
        assert [(lib.coordinate, lib.version) for lib in identify_libraries(p)] == [
            ("org.jetbrains.kotlinx:kotlinx-coroutines-core", "1.10.2"),
            ("org.jetbrains.kotlinx:kotlinx-coroutines-play-services", "1.10.2"),
        ]


def test_local_data_is_used_when_given(tmp_path):
    """SCP-10, SCP-11: 로컬 파일이 있으면 그것과 대조하고, 서버에 묻지 않는다."""
    data = tmp_path / "osv"
    data.mkdir()
    (data / "GHSA-test-0001.json").write_text(json.dumps(RECORD), encoding="utf-8")
    root = library_project(tmp_path, f'[tools]\nvuln_data = "{data}"\n')
    with open_project(root, "demo") as p:
        osv = FakeOsv({})
        first = match_known_vulnerabilities(p, osv)
        assert (first.source, first.records, first.registered) == (SOURCE_LOCAL, 1, 1)
        (finding,) = p.store.list_findings(FindingKind.KNOWN_VULN)
        assert finding.known_vuln.vuln_id == "GHSA-test-0001"
        assert finding.known_vuln.version == "1.1.0"
        assert "버전 표기" in finding.known_vuln.version_evidence
        assert finding.unverified  # 도달 여부는 확인하지 않았음을 밝힌다
        again = match_known_vulnerabilities(p, osv)
        assert (again.source, again.records, again.registered) == (SOURCE_LOCAL, 1, 0)
        assert osv.calls == []
        meta = p.store.get_meta("vuln_data")
        assert meta["newest_modified"] == "2026-10-01T00:00:00Z" and meta["source"] == SOURCE_LOCAL


def test_local_only_setting_asks_the_user_for_data(tmp_path):
    """SCP-10: 로컬 파일만 쓰게 해 두었는데 데이터가 없으면 자료 공급을 요청한다."""
    root = library_project(tmp_path, '[tools]\nvuln_lookup = "local"\n')
    with open_project(root, "demo") as p:
        osv = FakeOsv({})
        first = match_known_vulnerabilities(p, osv)
        assert first.request is not None and not first.request.blocking
        assert first.request.type == RequestType.MATERIAL and first.error is None
        assert match_known_vulnerabilities(p, osv).request is not None  # 같은 요청이 쌓이지 않는다
        assert len(p.requests.pending()) == 1
        assert osv.calls == []
        p.requests.respond(first.request.id, OPTION_SUPPLIED)
        assert match_known_vulnerabilities(p, osv).request is None  # 응답한 뒤에는 다시 묻지 않는다


def test_osv_server_is_asked_with_names_and_versions_only(tmp_path):
    """SCP-10 (명세 v1.2): 로컬 파일이 없으면 OSV 서버에 묻는다. 보내는 것은 이름과 버전뿐이다."""
    with open_project(library_project(tmp_path), "demo") as p:
        # 시험에서는 네트워크가 막혀 있어, 조회가 실패하고 요청이 생긴다.
        failed = match_known_vulnerabilities(p)
        assert failed.error and failed.registered == 0
        (request,) = p.requests.pending()
        assert "실패" in request.reason and request.error_text

        osv = FakeOsv({"com.example:lib@1.1.0": ["GHSA-aaaa-0001", "CVE-2026-0001"]})
        summary = match_known_vulnerabilities(p, osv)
        assert (summary.source, summary.records, summary.registered) == (SOURCE_ONLINE, 2, 2)
        assert summary.withdrawn == request.id  # 데이터를 얻었으므로 요청을 거둔다
        assert p.requests.pending() == []
        assert p.requests.get(request.id).response == WITHDRAWN

        (batch_url, batch), *details = osv.calls
        assert batch_url == f"{OSV_API}/v1/querybatch"
        assert batch == {
            "queries": [
                {"package": {"name": "com.example:lib", "ecosystem": "Maven"}, "version": "1.1.0"},
                {"package": {"name": "org.sample:tool", "ecosystem": "Maven"}, "version": "3.0"},
            ]
        }
        assert [url for url, body in details] == [
            f"{OSV_API}/v1/vulns/CVE-2026-0001",
            f"{OSV_API}/v1/vulns/GHSA-aaaa-0001",
        ]
        assert all(url.startswith(OSV_API + "/") for url, _ in osv.calls)

        findings = p.store.list_findings(FindingKind.KNOWN_VULN)
        assert sorted(f.known_vuln.vuln_id for f in findings) == ["CVE-2026-0001", "GHSA-aaaa-0001"]
        assert all(f.known_vuln.library == "com.example:lib" for f in findings)
        assert all("OSV 서버" in f.verified[0] and f.unverified for f in findings)
        assert match_known_vulnerabilities(p, osv).registered == 0  # 다시 돌려도 중복되지 않는다
        meta = p.store.get_meta("vuln_data")
        assert meta["source"] == SOURCE_ONLINE and meta["checked_at"]


def test_osv_pages_are_followed():
    library = Library("com.example:lib", "1.1.0", "x")
    osv = FakeOsv({"com.example:lib@1.1.0": ["A-1", "A-2", "A-3"]}, paged=True)
    ids, records = query_osv([library], osv)
    assert ids[library] == ["A-1", "A-2", "A-3"] and sorted(records) == ["A-1", "A-2", "A-3"]
    tokens = [body["queries"][0].get("page_token") for url, body in osv.calls if body]
    assert tokens == [None, "1", "2"]


def test_failed_lookup_leaves_a_request_and_registers_nothing(tmp_path):
    with open_project(library_project(tmp_path), "demo") as p:

        def broken(url, body=None):
            return {"results": []}  # 결과 수가 질의 수와 다르다

        summary = match_known_vulnerabilities(p, broken)
        assert summary.error and summary.registered == 0
        assert len(p.requests.pending()) == 1
        assert p.store.list_findings(FindingKind.KNOWN_VULN) == []


def test_lookup_goes_to_the_osv_server_only():
    """NFR-07: 조회 상대는 고정된 주소 하나뿐이다."""
    with pytest.raises(ValueError, match="허용하지 않은 주소"):
        http_json("https://example.invalid/v1/querybatch", {})


# ---------------------------------------------------------------- 저장소 판본, 확인 명령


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
        p.store.upsert_file("classes.dex", "ab" * 32)  # 분류되지 않은 파일
    result = runner.invoke(app, ["confirm", "demo", "--root", str(root)])
    assert result.exit_code == 0
    assert "분류되지 않은 파일이 1개 있다" in result.output
    # 응답을 기다리는 요청이 없으면, 추출을 다시 실행해야 한다는 것을 알려 준다.
    assert "코드 추출을 다시 실행해야 응답이 반영되고" in result.output
    with open_project(root, "demo") as p:
        p.store.upsert_file("classes.dex", "ab" * 32, "dex", "검토 대상")
    result = runner.invoke(app, ["confirm", "demo", "--root", str(root)])
    assert "현재 단계: S2 코드 검토" in result.output


def test_gate_says_to_extract_again_only_when_nothing_waits_for_an_answer():
    """응답은 추출을 다시 실행할 때 반영된다. 그 안내가 없으면 다음에 할 일을 알 수 없다."""
    from sat.orchestrator.stages import REASON_EXTRACT_AGAIN, Snapshot, Stage, gate_g1

    answered = gate_g1(Snapshot(stage=Stage.S1, unclassified_files=84))
    assert REASON_EXTRACT_AGAIN in answered.reasons
    waiting = gate_g1(Snapshot(stage=Stage.S1, unclassified_files=84, blocking_requests=2))
    assert REASON_EXTRACT_AGAIN not in waiting.reasons
    assert "응답을 기다리는 차단 요청이 2건 있다" in waiting.reasons


def test_only_the_selected_code_kinds_are_reviewed(tmp_path):
    """큰 앱에서 Java 쪽만 먼저 볼 때. 빠진 종류는 읽지 않은 것으로 남고, 되돌릴 수 있다."""
    from sat.config import ConfigError

    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        p.store.add_units(
            [
                method(1, "com.example.app.Main.run()V"),
                method(2, "androidx.core.A.b()V"),
                make_unit(
                    3,
                    symbol="sub_1000@0x1000",
                    kind="네이티브 함수",
                    code_kind="네이티브 의사코드",
                    native={"library": "libapp.so", "virtual_address": 4096, "file_offset": 4096},
                ),
                make_unit(4, symbol="AndroidManifest.xml", kind="설정 파일", code_kind="설정 파일"),
            ]
        )
        assert classify_units(p).in_scope == 3
        text = '[scope]\nreview_code_kinds = ["java", "smali", "config"]\n'
        (p.directory / CONFIG_FILENAME).write_text(text, encoding="utf-8")
    with open_project(root, "demo") as p:
        summary = classify_units(p)
        assert (summary.in_scope, summary.third_party, summary.not_selected) == (2, 1, 1)
        scope, reason, evidence = scope_of(p, "U-000003")
        assert (scope, reason) == (Scope.EXCLUDED, "검토하지 않기로 한 코드 종류")
        assert "review_code_kinds" in evidence
        assert scope_of(p, "U-000002")[1] == "서드파티"  # 다른 사유는 그대로이다
        assert p.store.coverage_counts()["total_units"] == 2  # 커버리지의 분모에서 빠진다
        assert p.store.exclusion_counts()["검토하지 않기로 한 코드 종류"] == 1
        (p.directory / CONFIG_FILENAME).write_text("", encoding="utf-8")
    with open_project(root, "demo") as p:
        assert classify_units(p).in_scope == 3  # 설정을 지우면 돌아온다
        assert scope_of(p, "U-000003")[0] is Scope.IN_SCOPE
        (p.directory / CONFIG_FILENAME).write_text(
            '[scope]\nreview_code_kinds = ["kotlin"]\n', encoding="utf-8"
        )
    with pytest.raises(ConfigError, match="모르는 코드 종류"):
        open_project(root, "demo").__enter__()
