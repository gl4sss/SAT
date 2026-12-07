"""T1-01 입력 수용과 파일 인벤토리 (EXT-01, EXT-02, EXT-03, EXT-10, NFR-01, NFR-03)."""

from __future__ import annotations

import io
import os
import stat
import zipfile

import pytest

from elfbuild import shared_object
from sat.extract.base import ExtractionError, ExtractionResult, UnitDraft, sha256_file
from sat.extract.filetypes import FileType, detect
from sat.extract.inventory import add_target, disk_paths, load_entries, run_inventory
from sat.extract.pipeline import run_extraction
from sat.models.records import CodeKind, NativeLocation, Scope, SourceKind, UnitKind
from sat.orchestrator import stages
from sat.project import create_project

DEX = b"dex\n035\x00" + b"\x00" * 64
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
ELF = b"\x7fELF\x02\x01\x01" + b"\x00" * 64
OPAQUE = bytes(range(256)) * 4


def make_zip(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buffer.getvalue()


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        yield p


def add(project, tmp_path, name: str, data: bytes):
    source = tmp_path / name
    source.write_bytes(data)
    return add_target(project, source)


# ---------------------------------------------------------------- 유형 판별 (EXT-02)


@pytest.mark.parametrize(
    ("data", "name", "expected"),
    [
        (DEX, "logo.png", FileType.DEX),  # 확장자를 바꿔도 내용으로 판별한다
        (PNG, "classes.dex", FileType.PNG),
        (ELF, "data.bin", FileType.ELF),
        (b"PK\x03\x04rest", "movie.mp4", FileType.ZIP),
        (b"\x03\x00\x08\x00rest", "AndroidManifest.xml", FileType.BINARY_XML),
        (b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f", "index.android.bundle", FileType.HERMES),
        (b"!<arch>\n", "libfoo.a", FileType.AR),
        (b"!<thin>\n", "data.bin", FileType.AR),
        (b"\xca\xfe\xba\xbe\x00\x00\x00\x34", "A.class", FileType.JAVA_CLASS),
        (b"\xca\xfe\xba\xbe\x00\x00\x00\x02", "App", FileType.UNKNOWN),
        (b'{"key": 1}', "settings.dat", FileType.JSON),
        (b"<?xml version='1.0'?><a/>", "x.txt", FileType.XML),
        (b"function f(){return 1}", "app.js", FileType.JAVASCRIPT),
        (b"key=value\n", "app.properties", FileType.PROPERTIES),
        (b"plain words\n", "README", FileType.TEXT),
        (b"", "empty", FileType.EMPTY),
        (OPAQUE, "blob", FileType.UNKNOWN),
    ],
)
def test_type_is_decided_by_content(data, name, expected):
    assert detect(data, name) is expected


# ---------------------------------------------------------------- 입력 수용 (EXT-01)


def test_target_is_copied_and_hashed(project, tmp_path):
    record = add(project, tmp_path, "app.apk", make_zip({"classes.dex": DEX}))
    assert len(record["sha256"]) == 64
    copied = project.directory / "input" / "app.apk"
    assert copied.is_file()
    assert not os.stat(copied).st_mode & stat.S_IWUSR  # 읽기 전용
    assert add(project, tmp_path, "app.apk", make_zip({"classes.dex": DEX})) == record


def test_same_name_with_other_content_is_refused(project, tmp_path):
    add(project, tmp_path, "app.apk", make_zip({"classes.dex": DEX}))
    with pytest.raises(ExtractionError):
        add(project, tmp_path, "app.apk", make_zip({"classes.dex": DEX + b"x"}))


def test_inventory_needs_a_target(project):
    with pytest.raises(ExtractionError):
        run_inventory(project)


# ---------------------------------------------------------------- 인벤토리 (EXT-02, EXT-03)


def test_every_file_is_listed_including_nested_archives(project, tmp_path):
    inner = make_zip({"classes.dex": DEX, "note.txt": b"hello\n"})
    add(
        project,
        tmp_path,
        "app.apk",
        make_zip({"classes.dex": DEX, "res/a.png": PNG, "assets/payload.bin": inner}),
    )
    summary, skipped = run_inventory(project)
    entries = {e.container_path: e for e in load_entries(project)}
    assert skipped == []
    assert set(entries) == {
        "app.apk!/classes.dex",
        "app.apk!/res/a.png",
        "app.apk!/assets/payload.bin",
        "app.apk!/assets/payload.bin!/classes.dex",
        "app.apk!/assets/payload.bin!/note.txt",
    }
    assert summary.files == 5
    assert entries["app.apk!/assets/payload.bin"].file_type is FileType.ZIP
    assert entries["app.apk!/assets/payload.bin!/classes.dex"].file_type is FileType.DEX
    assert entries["app.apk!/classes.dex"].bundle_path == "raw/app.apk/classes.dex"
    assert all(len(e.sha256) == 64 for e in entries.values())


def test_colliding_names_are_unpacked_to_separate_paths(project, tmp_path):
    """EXT-02, EXT-03: 대소문자만 다른 이름과, 파일과 폴더가 같은 이름을 쓰는 압축 파일.

    리소스 이름을 줄인 앱에서 흔하다.

    그대로 풀면 한쪽이 다른 쪽을 덮어쓰거나 풀리지 않는다. 모두 따로 풀리고, 기록의 해시가 풀어
    둔 파일과 맞아야 한다.
    """
    add(
        project,
        tmp_path,
        "app.apk",
        make_zip(
            {
                "hO.xml": b"upper\n",
                "ho.xml": b"lower\n",
                "io": PNG,
                "io/opentelemetry/api/Api.txt": b"api\n",
                "res/aZ": DEX,
                "res/az": b"plain\n",
            }
        ),
    )
    summary, skipped = run_inventory(project)
    assert skipped == [] and summary.files == 6 and summary.renamed == 3
    entries = {e.container_path: e for e in load_entries(project)}
    assert set(entries) == {
        "app.apk!/hO.xml",
        "app.apk!/ho.xml",
        "app.apk!/io",
        "app.apk!/io/opentelemetry/api/Api.txt",
        "app.apk!/res/aZ",
        "app.apk!/res/az",
    }
    # 폴더가 원래 이름을 갖고, 겹치는 파일에는 번호가 붙는다. 확장자는 그대로이다.
    assert entries["app.apk!/io"].bundle_path == "raw/app.apk/io~2"
    assert entries["app.apk!/io/opentelemetry/api/Api.txt"].bundle_path.startswith(
        "raw/app.apk/io/"
    )
    assert entries["app.apk!/hO.xml"].bundle_path == "raw/app.apk/hO.xml"
    assert entries["app.apk!/ho.xml"].bundle_path == "raw/app.apk/ho~2.xml"
    # 형식은 압축 파일 안의 이름과 내용으로 가린다.
    assert entries["app.apk!/io"].file_type is FileType.PNG
    assert entries["app.apk!/res/aZ"].file_type is FileType.DEX
    evidence = project.directory / "evidence"
    paths = [e.bundle_path for e in entries.values()]
    assert len({p.casefold() for p in paths}) == len(paths)
    for entry in entries.values():
        assert sha256_file(evidence / entry.bundle_path) == entry.sha256
    # 다시 실행해도 같은 경로에 풀린다.
    again, _ = run_inventory(project)
    assert again.new_or_changed == 0
    assert {e.container_path: e.bundle_path for e in load_entries(project)} == {
        key: entry.bundle_path for key, entry in entries.items()
    }


def test_leftovers_of_an_earlier_run_do_not_block_or_remain(project, tmp_path):
    """앞선 실행이 다른 이름으로 풀어 둔 파일이 길을 막거나 묶음에 남지 않는다."""
    add(project, tmp_path, "app.apk", make_zip({"io": PNG, "io/api/Api.txt": b"api\n", "hO": b"x"}))
    raw = project.directory / "evidence" / "raw" / "app.apk"
    raw.mkdir(parents=True)
    (raw / "io").write_bytes(PNG)  # 폴더가 될 자리에 남은 파일
    (raw / "ho").write_bytes(b"stale")  # 대소문자가 다른 이름으로 남은 파일
    (raw / "gone.txt").write_bytes(b"stale")  # 이번에는 풀지 않는 파일
    for path in raw.iterdir():
        path.chmod(0o444)
    run_inventory(project)
    names = sorted(p.relative_to(raw).as_posix() for p in raw.rglob("*") if p.is_file())
    assert names == ["hO", "io/api/Api.txt", "io~2"]
    assert (raw / "hO").read_bytes() == b"x"


def test_disk_paths_avoid_names_already_in_use():
    from pathlib import PurePosixPath as P

    members = [P("a.xml"), P("A.xml"), P("A~2.xml"), P("d/x"), P("D/y"), P("d")]
    placed = disk_paths(members)
    names = [path.as_posix() for path in placed.values()]
    assert len({name.casefold() for name in names}) == len(names)
    # 폴더끼리 겹치면 뒤의 폴더와 그 아래가 함께 옮겨진다.
    assert placed[P("D/y")] == P("D/y") and placed[P("d/x")] == P("d~2/x")
    assert placed[P("d")] == P("d~3")
    assert placed[P("A.xml")] == P("A.xml") and placed[P("A~2.xml")] == P("A~2.xml")
    assert placed[P("a.xml")] == P("a~3.xml")


def test_repeated_member_does_not_overwrite_the_first(project, tmp_path):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("classes.dex", DEX)
        with pytest.warns(UserWarning):
            zf.writestr("classes.dex", b"other\n")
    add(project, tmp_path, "app.apk", buffer.getvalue())
    _, skipped = run_inventory(project)
    assert len(skipped) == 1 and "같은 이름의 항목" in skipped[0]
    (entry,) = load_entries(project)
    assert entry.file_type is FileType.DEX


def test_unpacked_files_are_read_only(project, tmp_path):
    """EXT-10."""
    add(project, tmp_path, "app.apk", make_zip({"classes.dex": DEX}))
    run_inventory(project)
    path = project.directory / "evidence" / "raw" / "app.apk" / "classes.dex"
    assert path.read_bytes() == DEX
    assert not os.stat(path).st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)


def test_names_that_escape_the_folder_are_not_written(project, tmp_path):
    """NFR-03: 대상 파일은 신뢰하지 않는 데이터로 다룬다."""
    add(
        project,
        tmp_path,
        "app.apk",
        make_zip({"../escape.txt": b"x", "/abs.txt": b"x", "ok.txt": b"fine\n"}),
    )
    _, skipped = run_inventory(project)
    assert [e.container_path for e in load_entries(project)] == ["app.apk!/ok.txt"]
    assert len(skipped) == 2
    assert not (project.directory / "evidence" / "escape.txt").exists()
    assert not (project.directory / "evidence" / "raw" / "escape.txt").exists()


def test_non_archive_input_is_one_file(project, tmp_path):
    add(project, tmp_path, "dumped.dex", DEX)
    run_inventory(project)
    (entry,) = load_entries(project)
    assert entry.container_path == "dumped.dex!/dumped.dex"
    assert entry.file_type is FileType.DEX


def test_files_that_cannot_be_targets_are_classified_up_front(project, tmp_path):
    """EXT-03: ELF도 아카이브도 아닌 파일은 `대상이 아닌 파일`이다. 후보는 남겨 둔다."""
    add(
        project,
        tmp_path,
        "app.apk",
        make_zip(
            {
                "classes.dex": DEX,
                "res/a.png": PNG,
                "META-INF/CERT.RSA": OPAQUE,
                "assets/blob": OPAQUE,
                "lib/arm64-v8a/libfoo.so": ELF,
                "inner.zip": make_zip({"x.txt": b"words"}),
            }
        ),
    )
    run_inventory(project)
    rows = {r["container_path"]: (r["scope"], r["reason"]) for r in project.store.list_files()}
    assert rows["app.apk!/res/a.png"] == (Scope.EXCLUDED, "대상이 아닌 파일 (png)")
    assert rows["app.apk!/META-INF/CERT.RSA"] == (Scope.EXCLUDED, "대상이 아닌 파일 (서명 파일)")
    assert rows["app.apk!/assets/blob"] == (Scope.EXCLUDED, "대상이 아닌 파일 (unknown)")
    assert rows["app.apk!/classes.dex"][0] == Scope.EXCLUDED
    assert "호출자 문맥" in rows["app.apk!/classes.dex"][1]
    assert rows["app.apk!/inner.zip"] == (Scope.EXCLUDED, "압축 파일. 안의 파일을 따로 분류함")
    assert rows["app.apk!/inner.zip!/x.txt"][0] == Scope.EXCLUDED
    assert rows["app.apk!/lib/arm64-v8a/libfoo.so"] == (None, None)  # 대상을 정할 때 분류한다


def test_archive_that_could_not_be_opened_is_not_called_a_non_target(project, tmp_path):
    """안을 보지 못한 압축 파일을 `대상이 아닌 파일`로 적지 않는다."""
    add(project, tmp_path, "app.apk", make_zip({"broken.zip": b"PK\x03\x04" + b"\x00" * 64}))
    _, skipped = run_inventory(project)
    (row,) = project.store.list_files()
    assert (row["scope"], row["reason"]) == (
        Scope.UNREVIEWABLE,
        "압축을 풀 수 없어 안을 보지 못했다",
    )
    assert any("broken.zip" in line for line in skipped)


def test_unclassified_file_keeps_g1_closed(project, tmp_path):
    """대상 후보가 분류되지 않은 채로 있으면 G1이 열리지 않는다."""
    add(project, tmp_path, "libfoo.so", ELF)
    run_inventory(project)
    project.store.set_meta(stages.META_REVIEW_CONFIRMED, True)
    gate = stages.gate_g1(stages.read_snapshot(project.store))
    assert not gate.open
    assert "분류되지 않은 파일이 1개 있다" in gate.reasons


def test_folder_is_not_accepted_yet(project, tmp_path):
    folder = tmp_path / "firmware"
    folder.mkdir()
    with pytest.raises(ExtractionError, match="폴더는 아직"):
        add_target(project, folder)


def test_running_again_keeps_decisions_and_changes_nothing(project, tmp_path):
    add(project, tmp_path, "app.apk", make_zip({"classes.dex": DEX, "res/a.png": PNG}))
    first, _ = run_inventory(project)
    project.store.set_file_scope("app.apk!/classes.dex", Scope.IN_SCOPE, "시험")
    second, _ = run_inventory(project)
    assert (first.new_or_changed, second.new_or_changed) == (2, 0)
    scopes = {row["container_path"]: row["scope"] for row in project.store.list_files()}
    assert scopes["app.apk!/classes.dex"] == Scope.IN_SCOPE


def test_changed_input_is_detected(project, tmp_path):
    add(project, tmp_path, "app.apk", make_zip({"classes.dex": DEX}))
    copied = project.directory / "input" / "app.apk"
    copied.chmod(0o644)
    copied.write_bytes(make_zip({"classes.dex": DEX + b"tampered"}))
    with pytest.raises(ExtractionError):
        run_inventory(project)


# ---------------------------------------------------------------- 추출 흐름


class FakeNativeExtractor:
    """ELF마다 함수 두 개짜리 의사코드를 내는 가짜 추출기."""

    name = "fake-native"

    def select(self, files):
        return [f for f in files if f.file_type is FileType.ELF]

    def run(self, ctx, files):
        result = ExtractionResult()
        for entry in files:
            base = f"extracted/native/{entry.sha256[:16]}"
            pseudo, asm = f"{base}/pseudo/part-0001.c", f"{base}/asm/part-0001.s"
            for bundle_path, text in (
                (pseudo, "void b() {}\nvoid a() {}\n"),
                (asm, "00001000  RET\n00001040  RET\n"),
            ):
                path = ctx.local(bundle_path)
                path.parent.mkdir(parents=True, exist_ok=True)
                if not path.exists():
                    path.write_text(text, encoding="utf-8")
            # 일부러 순서를 뒤집어 낸다.
            for line, name, address in ((2, "a", 0x1040), (1, "b", 0x1000)):
                result.units.append(
                    UnitDraft(
                        kind=UnitKind.NATIVE_FUNCTION,
                        code_kind=CodeKind.NATIVE,
                        bundle_path=pseudo,
                        line_start=line,
                        line_end=line,
                        symbol=f"{name}@{address:#x}",
                        container_path=entry.container_path,
                        line_count=1,
                        native=NativeLocation(
                            library=entry.inner_path,
                            virtual_address=address,
                            file_offset=address,
                            binary_sha256=entry.sha256,
                            size=4,
                            asm_path=asm,
                            asm_line_start=line,
                            asm_line_end=line,
                            source_kind=SourceKind.PSEUDO,
                        ),
                    )
                )
            result.file_scopes[entry.container_path] = (Scope.IN_SCOPE, "가짜 추출")
        return result


def library(name: str) -> bytes:
    """이름마다 내용이 다른 공유 객체."""
    return shared_object(soname=name).build()


def firmware(**more: bytes) -> bytes:
    return make_zip({"lib/libfoo.so": library("libfoo.so"), **more})


def unit_listing(project) -> list[tuple[str, str, int]]:
    units = [project.store.get_unit(unit_id) for unit_id in project.store.list_unit_ids()]
    return [(u.id, u.symbol, u.line_start) for u in units]


def test_unit_ids_do_not_depend_on_the_order_extractors_emit(project, tmp_path):
    add(project, tmp_path, "firmware.zip", firmware())
    summary = run_extraction(project, [FakeNativeExtractor()])
    assert summary.units_added == {"fake-native": 2}
    assert unit_listing(project) == [("U-000001", "b@0x1000", 1), ("U-000002", "a@0x1040", 2)]
    assert summary.unclassified_files == 0
    unit = project.store.get_unit("U-000001")
    assert (unit.kind, unit.code_kind) == (UnitKind.NATIVE_FUNCTION, CodeKind.NATIVE)
    assert unit.container_path == "firmware.zip!/lib/libfoo.so"
    assert (unit.native.library, unit.native.virtual_address) == ("lib/libfoo.so", 0x1000)


def test_extraction_reports_what_it_is_doing(project, tmp_path):
    """디컴파일은 오래 걸린다. 지금 무엇을 하는지 알리고, 이력에 추출기의 이름을 남긴다."""
    from sat.resume import resume_summary

    add(project, tmp_path, "firmware.zip", firmware())
    lines: list[str] = []
    run_extraction(project, [FakeNativeExtractor()], progress=lines.append)
    assert lines[0] == "대상을 풀어 파일 목록을 만든다"
    assert "대상 바이너리를 정한다" in lines
    assert "추출기 fake-native 시작: 파일 1개" in lines
    assert any(line.startswith("추출기 fake-native 끝: 새 검토 단위 2개") for line in lines)
    kinds = [
        row["kind"]
        for row in project.store.conn.execute("SELECT kind FROM events ORDER BY id")
        if row["kind"].startswith("extractor_")
    ]
    assert kinds == ["extractor_started", "extractor_finished"]
    # 추출기는 여럿이 차례로 돌 수 있다. 이력의 말에 어느 추출기인지가 들어간다.
    project.store.log_event("extractor_started", {"extractor": "native", "files": 3})
    assert resume_summary(project).last_event == "추출기를 시작함 (native)"


def test_same_input_gives_the_same_unit_list(tmp_path):
    """NFR-01."""
    listings = []
    data = firmware(**{"res/a.png": PNG, "lib/libbar.so": library("libbar.so")})
    for name in ("one", "two"):
        with create_project(tmp_path / name, "demo") as p:
            add(p, tmp_path, "firmware.zip", data)
            run_extraction(p, [FakeNativeExtractor()])
            listings.append(unit_listing(p))
    assert len(listings[0]) == 4
    assert listings[0] == listings[1]


def test_extracting_again_adds_nothing(project, tmp_path):
    add(project, tmp_path, "firmware.zip", firmware())
    run_extraction(project, [FakeNativeExtractor()])
    again = run_extraction(project, [FakeNativeExtractor()])
    assert again.units_added == {"fake-native": 0}
    assert len(project.store.list_unit_ids()) == 2


def test_new_code_supplied_later_gets_new_ids_and_keeps_old_ones(project, tmp_path):
    """COV-08, OPS-03: 사용자가 자료를 추가로 공급한 경우."""
    add(project, tmp_path, "firmware.zip", firmware())
    run_extraction(project, [FakeNativeExtractor()])
    before = unit_listing(project)
    project.store.set_meta(stages.META_STAGE, "S3")

    add(project, tmp_path, "libextra.so", library("libextra.so"))
    summary = run_extraction(project, [FakeNativeExtractor()])

    after = unit_listing(project)
    assert after[:2] == before
    assert [u[0] for u in after[2:]] == ["U-000003", "U-000004"]
    assert project.store.get_unit("U-000003").container_path == "libextra.so!/libextra.so"
    assert summary.stage == "S2"  # 분모가 늘어 코드 검토 단계로 돌아간다
