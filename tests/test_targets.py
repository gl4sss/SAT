"""대상 바이너리를 정하는 일과 제보 범위 문서 (T1-03: TGT-04 ~ TGT-06, TGT-08, TGT-12, SRF-12)."""

from __future__ import annotations

import io
import os
import random
import zipfile

import pytest

import elfbuild as eb
from elfbuild import ElfBuilder, ar_member, shared_object
from sat.extract import targets
from sat.extract.archive import MAGIC
from sat.extract.elf import parse_elf
from sat.extract.inventory import add_target
from sat.extract.pipeline import run_extraction
from sat.extract.policy import META_POLICY
from sat.extract.targets import (
    META_TARGET_COUNTS,
    STATE_ARCHIVE,
    STATE_DUPLICATE,
    STATE_NOT_SELECTED,
    STATE_PACKED,
    STATE_TARGET,
    STATE_UNSUPPORTED,
    entropy,
    packer_library,
    packer_signs,
)
from sat.models.records import RequestType, Scope
from sat.orchestrator import stages
from sat.project import create_project, open_project
from sat.userreq.requests import OPTION_EXEMPT, OPTION_PROCEED, OPTION_SUPPLIED, WITHDRAWN

RANDOM = random.Random(7).randbytes(64 * 1024)


def so(**options) -> bytes:
    b = shared_object(**options)
    b.dynamic(b.dyn)
    return b.build()


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        yield p


def add(project, tmp_path, name: str, data: bytes) -> None:
    source = tmp_path / "in" / name
    source.parent.mkdir(exist_ok=True)
    source.write_bytes(data)
    add_target(project, source)


def extract(project):
    return run_extraction(project, [])


def rows(project) -> dict[str, tuple]:
    return {r["container_path"]: (r["scope"], r["reason"]) for r in project.store.list_files()}


# ------------------------------------------------------------ 직접 등록한 파일 (TGT-04)


def test_registered_elf_becomes_a_target_without_asking(project, tmp_path):
    add(project, tmp_path, "libfoo.so", so(imports=("read", "__stack_chk_fail")))
    summary = extract(project)
    assert project.requests.pending() == []
    (binary,) = project.store.list_binaries()
    assert binary.id == "B-000001"
    assert (binary.container_path, binary.name) == ("libfoo.so!/libfoo.so", "libfoo.so")
    assert (binary.format, binary.machine, binary.bits, binary.big_endian) == (
        "공유 객체",
        "arm64",
        64,
        False,
    )
    assert binary.soname == "libdemo.so"
    assert binary.needed == ["libc.so"]
    assert binary.stripped is False
    assert binary.symbol_source == "정적 심볼 표"
    assert binary.exported_functions > 0 and binary.imported_symbols == 2
    assert summary.binaries == 1
    assert any("대상 바이너리 1개 (새로 1개)" in note for note in summary.notes)
    assert any("libfoo.so: 공유 객체, arm64 64비트 리틀 엔디언" in note for note in summary.notes)
    assert project.store.get_meta(META_TARGET_COUNTS) == {STATE_TARGET: 1}
    # 추출기가 디컴파일할 때까지 분류하지 않은 채로 둔다. 그동안 G1은 열리지 않는다.
    assert rows(project)["libfoo.so!/libfoo.so"] == (None, None)
    assert not stages.gate_g1(stages.read_snapshot(project.store)).open


def test_protections_are_written_into_the_record(project, tmp_path):
    """EXT-20."""
    add(project, tmp_path, "libfoo.so", so(imports=("read", "__stack_chk_fail")))
    extract(project)
    (binary,) = project.store.list_binaries()
    states = {p.key: p.state for p in binary.protections}
    assert len(states) == 12
    assert states["canary"] == "켜짐"
    assert states["pie"] == "켜짐"
    assert states["relro"] == "꺼짐"
    assert states["nx_stack"] == "확인 못 함"  # 읽지 못한 것을 꺼짐으로 적지 않는다
    assert all(p.detail for p in binary.protections)


def test_stripped_target_is_accepted(project, tmp_path):
    """TGT-09."""
    add(project, tmp_path, "libfoo.so", so(static_symbols=False))
    extract(project)
    (binary,) = project.store.list_binaries()
    assert binary.stripped is True
    assert binary.symbol_source == "동적 심볼 표만 (정적 심볼은 지워졌다)"


def test_kernel_module_keeps_its_module_information(project, tmp_path):
    """TGT-10."""
    b = ElfBuilder(e_type=eb.ET_REL)
    b.add(".text", eb.SHT_PROGBITS, b"\x00" * 8, flags=eb.SHF_ALLOC | eb.SHF_EXEC)
    info = b"vermagic=5.10.0 SMP\x00depends=a,b\x00parm=debug:int\x00parm=mode:charp\x00"
    b.add(".modinfo", eb.SHT_PROGBITS, info, flags=eb.SHF_ALLOC)
    add(project, tmp_path, "driver.ko", b.build())
    extract(project)
    (binary,) = project.store.list_binaries()
    assert binary.format == "커널 모듈"
    assert binary.module_info["vermagic"] == ["5.10.0 SMP"]
    assert binary.module_info["parm"] == ["debug:int", "mode:charp"]


def test_running_again_changes_nothing_and_keeps_the_ids(tmp_path):
    root = tmp_path / "projects"
    with create_project(root, "demo") as project:
        add(project, tmp_path, "libb.so", so())
        extract(project)
        add(project, tmp_path, "liba.so", so(soname="liba.so"))
        extract(project)
        first = {b.name: b for b in project.store.list_binaries()}
        assert {name: b.id for name, b in first.items()} == {
            "libb.so": "B-000001",
            "liba.so": "B-000002",
        }
    with open_project(root, "demo") as project:
        again = extract(project)
        assert {b.name: b for b in project.store.list_binaries()} == first
        assert again.binaries == 2
        assert any("새로 0개" in note for note in again.notes)


def test_new_targets_get_ids_in_the_order_of_their_paths(project, tmp_path):
    for name, soname in (("libz.so", "z"), ("liba.so", "a"), ("libm.so", "m")):
        add(project, tmp_path, name, so(soname=soname))
    extract(project)
    assert [(b.id, b.name) for b in project.store.list_binaries()] == [
        ("B-000001", "liba.so"),
        ("B-000002", "libm.so"),
        ("B-000003", "libz.so"),
    ]


# ------------------------------------------------------------ 대상이 되지 않는 것


def test_same_content_is_reviewed_once(project, tmp_path):
    """TGT-08."""
    data = so()
    add(project, tmp_path, "liba.so", data)
    add(project, tmp_path, "libb.so", data)
    summary = extract(project)
    assert [b.name for b in project.store.list_binaries()] == ["liba.so"]
    scope, reason = rows(project)["libb.so!/libb.so"]
    assert scope == Scope.EXCLUDED
    assert reason == "중복 (같은 내용: liba.so!/liba.so)"
    assert summary.binaries == 1
    assert project.store.get_meta(META_TARGET_COUNTS) == {STATE_DUPLICATE: 1, STATE_TARGET: 1}


def test_unsupported_architecture_is_unreviewable_and_asks(project, tmp_path):
    """TGT-06."""
    add(project, tmp_path, "libriscv.so", so(machine=243))
    extract(project)
    assert project.store.list_binaries() == []
    scope, reason = rows(project)["libriscv.so!/libriscv.so"]
    assert (scope, reason) == (Scope.UNREVIEWABLE, "지원하지 않는 아키텍처 (machine-243)")
    (request,) = project.requests.pending()
    assert request.type is RequestType.TOOL
    assert "machine-243" in request.reason
    assert project.store.get_meta(META_TARGET_COUNTS) == {STATE_UNSUPPORTED: 1}

    project.requests.respond(request.id, OPTION_EXEMPT)
    extract(project)
    assert project.requests.pending() == []
    assert "면제 승인됨" in rows(project)["libriscv.so!/libriscv.so"][1]


def test_file_with_only_the_elf_mark_is_not_a_target(project, tmp_path):
    add(project, tmp_path, "broken.so", b"\x7fELF" + b"\xff" * 3)
    extract(project)
    assert project.store.list_binaries() == []
    assert rows(project)["broken.so!/broken.so"][0] == Scope.UNREVIEWABLE


def test_other_files_are_not_targets(project, tmp_path):
    add(project, tmp_path, "notes.txt", b"plain words\n")
    summary = extract(project)
    assert rows(project)["notes.txt!/notes.txt"] == (Scope.EXCLUDED, "대상이 아닌 파일 (text)")
    assert summary.binaries == 0 and summary.unclassified_files == 0


def test_elf_inside_an_archive_file_is_left_out_with_its_count(project, tmp_path):
    """압축 파일 안에서 후보를 고르는 기능은 아직 없다. 조용히 넘기지 않고 수를 남긴다."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("lib/arm64-v8a/libfoo.so", so())
        zf.writestr("lib/armeabi-v7a/libfoo.so", so(machine=eb.EM_ARM, bits=32))
    add(project, tmp_path, "app.apk", buffer.getvalue())
    summary = extract(project)
    assert project.store.list_binaries() == []
    scope, reason = rows(project)["app.apk!/lib/arm64-v8a/libfoo.so"]
    assert scope == Scope.EXCLUDED and reason.startswith("대상으로 고르지 않음")
    assert project.store.get_meta(META_TARGET_COUNTS) == {STATE_NOT_SELECTED: 2}
    assert any("대상으로 고르지 않음 2개" in note for note in summary.notes)
    assert summary.unclassified_files == 0


def test_static_library_is_not_reviewed_yet_and_says_so(project, tmp_path):
    add(project, tmp_path, "libfoo.a", MAGIC + ar_member(b"a.o/", so()))
    summary = extract(project)
    scope, reason = rows(project)["libfoo.a!/libfoo.a"]
    assert scope == Scope.UNREVIEWABLE and "아직 만들지 않았다" in reason
    assert project.store.get_meta(META_TARGET_COUNTS) == {STATE_ARCHIVE: 1}
    assert any(STATE_ARCHIVE in note for note in summary.notes)


# ------------------------------------------------------------ 패킹의 징후 (TGT-12, EXT-09)


def signs_of(tmp_path, data: bytes, name: str = "libfoo.so") -> list[str]:
    path = tmp_path / name
    path.write_bytes(data)
    return packer_signs(parse_elf(data), path, name)


def test_entropy_tells_random_bytes_from_plain_data():
    assert entropy(RANDOM) > 7.9
    assert entropy(b"aaaa" * 1000) == 0.0
    assert entropy(b"") == 0.0


def test_plain_binary_has_no_signs(tmp_path):
    assert signs_of(tmp_path, so()) == []


def test_packer_library_names_are_matched():
    assert packer_library("libjiagu_64.so") == "Qihoo 360 Jiagu"
    assert packer_library("libgame.so") is None


def test_signs_of_packing(tmp_path):
    assert "패커의 라이브러리 이름" in signs_of(tmp_path, so(), "libjiagu.so")[0]
    assert "UPX" in signs_of(tmp_path, so() + b"\x00" * 8 + b"UPX!" + b"\x00" * 8)[0]


def test_executable_segment_with_scrambled_content_is_a_sign(tmp_path):
    # 보통의 기계어처럼 값이 치우친 내용은 징후가 아니다.
    plain = bytes(random.Random(1).choices(range(64), k=16384))
    assert signs_of(tmp_path, so(code=plain)) == []
    (sign,) = signs_of(tmp_path, so(code=RANDOM[:16384]))
    assert "압축되었거나 암호화된" in sign


def test_executable_segment_without_a_body_is_a_sign(tmp_path):
    b = shared_object()
    b.dynamic(b.dyn)
    b.segment(eb.PT_LOAD, 0, 0, flags=5, memsz=0x10000, vaddr=0x400000, align=0x1000)
    (sign,) = signs_of(tmp_path, b.build())
    assert "본문이 파일에 없다" in sign


def test_packed_binary_is_unobtained_until_the_user_answers(project, tmp_path):
    add(project, tmp_path, "libjiagu.so", so())
    summary = extract(project)
    assert project.store.list_binaries() == []
    scope, reason = rows(project)["libjiagu.so!/libjiagu.so"]
    assert scope == Scope.UNOBTAINED and "패킹의 징후" in reason
    (request,) = project.requests.pending()
    assert request.type is RequestType.MATERIAL and not request.blocking
    assert request.options == [OPTION_SUPPLIED, OPTION_PROCEED, OPTION_EXEMPT]
    assert summary.requests_created == [request.id]
    assert project.store.get_meta(META_TARGET_COUNTS) == {STATE_PACKED: 1}
    extract(project)
    assert len(project.requests.pending()) == 1  # 같은 요청이 쌓이지 않는다


def test_user_can_say_the_sign_is_wrong(project, tmp_path):
    add(project, tmp_path, "libjiagu.so", so())
    extract(project)
    (request,) = project.requests.pending()
    project.requests.respond(request.id, OPTION_PROCEED)
    extract(project)
    (binary,) = project.store.list_binaries()
    assert "사용자가 진행을 골랐다" in binary.problems[-1]
    assert rows(project)["libjiagu.so!/libjiagu.so"] == (None, None)  # 빼 둔 것을 되돌린다
    assert project.requests.pending() == []


@pytest.mark.parametrize(
    ("answer", "text"), [(OPTION_SUPPLIED, "따로 공급함"), (OPTION_EXEMPT, "면제 승인됨")]
)
def test_packed_binary_is_left_out_when_the_user_says_so(project, tmp_path, answer, text):
    add(project, tmp_path, "libjiagu.so", so())
    extract(project)
    (request,) = project.requests.pending()
    project.requests.respond(request.id, answer)
    extract(project)
    scope, reason = rows(project)["libjiagu.so!/libjiagu.so"]
    assert scope == Scope.EXCLUDED and text in reason
    assert project.store.list_binaries() == [] and project.requests.pending() == []


def test_request_is_withdrawn_when_its_reason_is_gone(project, tmp_path, monkeypatch):
    add(project, tmp_path, "libjiagu.so", so())
    extract(project)
    (request,) = project.requests.pending()
    monkeypatch.setattr(targets, "packer_signs", lambda *_: [])
    extract(project)
    assert project.requests.get(request.id).response == WITHDRAWN
    assert [b.name for b in project.store.list_binaries()] == ["libjiagu.so"]


# ------------------------------------------------------------ 제보 범위 문서 (SRF-12)


def test_project_works_without_policy_documents(project, tmp_path):
    add(project, tmp_path, "libfoo.so", so())
    summary = extract(project)
    assert (project.directory / "policy").is_dir()
    assert project.store.get_meta(META_POLICY) is None
    assert any("범위 판정 없이" in note for note in summary.notes)


def test_policy_documents_are_hashed_and_copied_into_the_evidence(project, tmp_path):
    add(project, tmp_path, "libfoo.so", so())
    folder = project.directory / "policy"
    (folder / "scope.md").write_text("# 범위\n펌웨어 1.2 이상\n", encoding="utf-8")
    (folder / "rules").mkdir()
    (folder / "rules" / "rules.txt").write_text("DoS는 받지 않는다\n", encoding="utf-8")
    (folder / "program.pdf").write_bytes(b"%PDF-1.7\x00\x01\x02")
    (folder / ".DS_Store").write_bytes(b"\x00\x01")
    summary = extract(project)
    documents = project.store.get_meta(META_POLICY)
    assert [d["name"] for d in documents] == ["rules/rules.txt", "scope.md"]
    copied = project.directory / "evidence" / "policy"
    assert (copied / "scope.md").read_text(encoding="utf-8").startswith("# 범위")
    assert not os.access(copied / "scope.md", os.W_OK)
    assert not (copied / "program.pdf").exists()
    assert any("program.pdf" in note and "텍스트" in note for note in summary.notes)
    recorded = {row["bundle_path"]: row["sha256"] for row in project.store.list_artifacts()}
    assert recorded["policy/scope.md"] == documents[1]["sha256"]

    # 문서를 고치거나 치우면 증적 묶음도 따라간다.
    (folder / "scope.md").write_text("# 범위\n펌웨어 2.0 이상\n", encoding="utf-8")
    (folder / "rules" / "rules.txt").unlink()
    extract(project)
    assert [d["name"] for d in project.store.get_meta(META_POLICY)] == ["scope.md"]
    assert "2.0" in (copied / "scope.md").read_text(encoding="utf-8")
    assert not (copied / "rules" / "rules.txt").exists()
    assert "policy/rules/rules.txt" not in {
        row["bundle_path"] for row in project.store.list_artifacts()
    }
