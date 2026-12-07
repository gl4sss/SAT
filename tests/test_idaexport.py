"""T1-04 IDA 내보내기의 실행과 감시, 기록의 형식 (EXT-05, EXT-18 ~ EXT-23).

앞쪽 시험은 IDA 없이 가짜 스크립트로 흐름을 본다. 뒤쪽 시험은 IDA가 있을 때만 돌며,
손으로 조립한 ARM64 공유 객체를 실제로 내보낸다. 만든 바이너리는 실행하지 않는다.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import struct
import sys
from pathlib import Path

import pytest

from elfbuild import shared_object
from fake_ida_export import function_record
from sat.extract import idaexport
from sat.extract.elf import read_elf
from sat.extract.idaexport import (
    EXPORT_FILE,
    FUNCTIONS_FILE,
    TABLES_FILE,
    ExportError,
    ExportJob,
    check_export,
    check_function,
    iter_functions,
    job_identity,
    prepare_user_dir,
    read_header,
    read_tables,
    run_export,
)
from sat.extract.native import find_ida_dir
from sat.extract.sandbox import network_block_available

FAKE = Path(__file__).with_name("fake_ida_export.py")


class Fake:
    """가짜 스크립트로 내보내기를 돌리는 틀."""

    def __init__(self, tmp_path: Path, **plan) -> None:
        self.tmp = tmp_path
        self.plan = tmp_path / "plan.json"
        self.plan.write_text(json.dumps({"functions": [16, 24, 32, 40], **plan}))
        self.source = tmp_path / "libdemo.so"
        self.source.write_bytes(b"\x7fELF demo")
        self.messages: list[str] = []

    def job(self, **options) -> ExportJob:
        options.setdefault("isolate_user_dir", False)
        return ExportJob(
            source=self.source,
            sha256=hashlib.sha256(self.source.read_bytes()).hexdigest(),
            work_dir=self.tmp / "work",
            out_dir=self.tmp / "export",
            **options,
        )

    def run(self, **options):
        return run_export(
            self.job(**options),
            None,
            progress=self.messages.append,
            command=lambda job_path: [sys.executable, str(FAKE), str(self.plan), str(job_path)],
            poll_seconds=0.05,
        )

    @property
    def launches(self) -> list[dict]:
        path = Path(str(self.plan) + ".launches")
        if not path.is_file():
            return []
        return [json.loads(line) for line in path.read_text().splitlines()]

    def states(self) -> dict[int, str]:
        return {r["va"]: r["decompile"]["status"] for r in iter_functions(self.tmp / "export")}


# ---------------------------------------------------------------- 흐름


def test_export_is_written_and_the_work_folder_is_removed(tmp_path):
    fake = Fake(tmp_path)
    outcome = fake.run()
    out = tmp_path / "export"
    assert sorted(p.name for p in out.iterdir()) == [EXPORT_FILE, FUNCTIONS_FILE, TABLES_FILE]
    assert check_export(out) == []
    assert read_header(out)["functions_total"] == 4
    assert fake.states() == {16: "ok", 24: "ok", 32: "ok", 40: "ok"}
    assert (outcome.launches, outcome.restarts, outcome.timeouts) == (1, 0, ())
    assert not outcome.reused
    assert not (tmp_path / "work").exists()


def test_finished_export_is_reused(tmp_path):
    fake = Fake(tmp_path)
    fake.run()
    assert fake.run().reused
    assert len(fake.launches) == 1


def test_changed_names_table_is_not_served_from_the_old_export(tmp_path):
    fake = Fake(tmp_path)
    fake.run()
    names = tmp_path / "names.json"
    names.write_text('{"only": false, "functions": []}')
    assert not fake.run(names_file=names).reused
    assert fake.launches[-1]["names"] == str(names)


def test_function_over_the_time_limit_is_killed_and_skipped(tmp_path):
    """EXT-21: 상한을 넘긴 함수는 죽이고, 그 함수만 건너뛰어 다시 띄운다."""
    fake = Fake(tmp_path, slow={"24": 30})
    outcome = fake.run(function_seconds=0.3)
    assert fake.states() == {16: "ok", 24: "timeout", 32: "ok", 40: "ok"}
    assert (outcome.launches, outcome.restarts, outcome.timeouts) == (2, 1, (24,))
    assert [launch["skip"] for launch in fake.launches] == [[], [24]]
    assert check_export(tmp_path / "export") == []
    assert any("0x18" in message and "건너뛴다" in message for message in fake.messages)
    recorded = json.loads((tmp_path / "export" / EXPORT_FILE).read_text())
    assert (recorded["launches"], recorded["timeouts"]) == (2, [24])


def test_restart_goes_back_to_the_last_checkpoint(tmp_path):
    """다시 띄우면 저장해 둔 데이터베이스를 열고, 기록을 그 지점으로 자른다."""
    fake = Fake(tmp_path, slow={"32": 30})
    fake.run(function_seconds=0.3, checkpoint_seconds=0)
    first, second = fake.launches
    assert first["database"] is None and first["resume_offset"] == 0
    assert second["database"] is not None and second["resume_offset"] > 0
    assert second["generation"] == 3  # 처음 한 번, 함수 둘을 쓴 뒤 한 번씩
    assert fake.states() == {16: "ok", 24: "ok", 32: "timeout", 40: "ok"}


def test_failed_run_keeps_the_work_folder_and_the_next_run_resumes(tmp_path):
    fake = Fake(tmp_path, crash_after=2)
    with pytest.raises(ExportError, match="crashed on purpose"):
        fake.run(checkpoint_seconds=0)
    assert (tmp_path / "work" / "state.json").is_file()
    assert not (tmp_path / "export").exists()

    outcome = fake.run(checkpoint_seconds=0)
    assert outcome.launches == 2
    assert fake.launches[1]["resume_offset"] > 0
    # 이어 한 기록에 같은 함수가 두 번 들어가지 않는다.
    assert [r["va"] for r in iter_functions(tmp_path / "export")] == [16, 24, 32, 40]
    assert check_export(tmp_path / "export") == []


def test_without_a_checkpoint_the_partial_record_is_thrown_away(tmp_path):
    fake = Fake(tmp_path, crash_after=2)
    with pytest.raises(ExportError):
        fake.run(checkpoint_seconds=0)
    (tmp_path / "work" / "out" / "checkpoint.json").unlink()
    fake.run(checkpoint_seconds=0)
    assert fake.launches[1]["database"] is None and fake.launches[1]["resume_offset"] == 0
    assert [r["va"] for r in iter_functions(tmp_path / "export")] == [16, 24, 32, 40]


def test_work_of_another_input_is_not_resumed(tmp_path):
    fake = Fake(tmp_path, crash_after=2)
    with pytest.raises(ExportError):
        fake.run(checkpoint_seconds=0)
    fake.source.write_bytes(b"\x7fELF another")
    fake.run(checkpoint_seconds=0)
    assert fake.launches[1]["database"] is None and fake.launches[1]["skip"] == []


def test_stale_record_is_redone_once(tmp_path):
    fake = Fake(tmp_path, stale=1)
    assert fake.run().launches == 2
    assert check_export(tmp_path / "export") == []


def test_stale_record_twice_is_an_error(tmp_path):
    fake = Fake(tmp_path, stale=2)
    with pytest.raises(ExportError, match="종료 코드 3"):
        fake.run()


def test_leftover_process_holding_the_output_blocks_a_new_run(tmp_path):
    fake = Fake(tmp_path)
    out = tmp_path / "work" / "out"
    out.mkdir(parents=True)
    (tmp_path / "work" / "state.json").write_text(
        json.dumps({"identity": job_identity(fake.job()), "skip": []})
    )
    with open(out / "lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        with pytest.raises(ExportError, match="아직 끝나지 않았다"):
            fake.run()
    assert fake.launches == []


def test_identity_follows_the_pointer_hints(tmp_path):
    fake = Fake(tmp_path)
    assert job_identity(fake.job()) == job_identity(fake.job())
    assert job_identity(fake.job()) != job_identity(fake.job(pointer_hints=((8, 16),)))


# ---------------------------------------------------------------- 사용자 폴더


def test_user_folder_copy_has_the_licence_but_no_plugins(tmp_path):
    home = tmp_path / "idapro"
    (home / "plugins").mkdir(parents=True)
    (home / "plugins" / "helper.py").write_text("print('loaded')")
    (home / "ida.reg").write_text("registry")
    (home / "idapro.hexlic").write_text("licence")
    target = tmp_path / "usr"
    assert prepare_user_dir(target, {"IDAUSR": str(home)})
    assert sorted(p.name for p in target.iterdir()) == ["ida.reg", "idapro.hexlic"]
    assert (target / "idapro.hexlic").is_symlink()
    assert (target / "ida.reg").read_text() == "registry"


def test_user_folder_without_a_registry_is_not_copied(tmp_path):
    (tmp_path / "idapro").mkdir()
    assert not prepare_user_dir(tmp_path / "usr", {"IDAUSR": str(tmp_path / "idapro")})
    assert not (tmp_path / "usr").exists()


# ---------------------------------------------------------------- 형식 점검


def test_well_formed_function_record_passes():
    assert check_function(function_record(16)) == []
    assert check_function(function_record(16, "timeout")) == []


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({"pseudo_ea": [[]]}, "줄 수"),
        ({"decompile": {"status": "done"}}, "디컴파일 상태"),
        ({"asm": [[4096, 4, "NOP"]]}, "조각 밖"),
        ({"pseudo_ea": [[], [4096], []]}, "조각 밖"),
        ({"size": 12}, "조각의 합"),
        ({"name_from": "guess"}, "이름의 출처"),
        ({"calls": [{"at": 16, "kind": "direct", "tail": False, "target": None}]}, "구분과 대상"),
        ({"calls": [{"at": 16, "kind": "jump", "target": 24}]}, "형식에 맞지 않는다"),
    ],
)
def test_malformed_function_record_is_reported(change, expected):
    record = {**function_record(16), **change}
    assert any(expected in problem for problem in check_function(record))


def test_missing_field_is_reported():
    record = function_record(16)
    del record["asm"]
    assert check_function(record) == ["함수 0x10: `asm`가 없다"]


def test_function_count_must_match_the_header(tmp_path):
    fake = Fake(tmp_path)
    fake.run()
    path = tmp_path / "export" / FUNCTIONS_FILE
    lines = path.read_text().splitlines(keepends=True)
    path.write_text("".join(lines[:-1]))
    assert check_export(tmp_path / "export") == ["함수 기록이 3개인데 머리 기록은 4개이다"]


# ---------------------------------------------------------------- 실제 IDA

needs_ida = pytest.mark.skipif(
    find_ida_dir(None) is None or not network_block_available(),
    reason="IDA와 macOS의 sandbox-exec가 필요하다",
)

RET = 0xD65F03C0
NOP = 0xD503201F


def branch(opcode: int, at: int, to: int) -> int:
    return opcode | (((to - at) >> 2) & 0x3FFFFFF)


def arm64_library() -> bytes:
    """명령 둘짜리 함수 다섯이 든 ARM64 공유 객체. 마지막 함수에는 심볼이 없다."""
    words = [
        0x52800020,  # leaf:     mov w0, #1
        RET,
        NOP,  # tail:     nop
        branch(0x14000000, 12, 0),  # b leaf
        branch(0x94000000, 16, 0),  # caller:   bl leaf
        RET,
        0xD63F0000,  # indirect: blr x0
        RET,
        0x52800040,  # (이름 없음) mov w0, #2
        RET,
    ]
    builder = shared_object(
        code=struct.pack(f"<{len(words)}I", *words),
        exports=("leaf", "tail", "caller", "indirect"),
        imports=(),
    )
    builder.dynamic(builder.dyn)
    return builder.build()


@pytest.fixture(scope="module")
def exported(tmp_path_factory):
    """손으로 조립한 공유 객체를 실제 IDA로 한 번 내보낸 결과."""
    root = tmp_path_factory.mktemp("ida")
    source = root / "libhand.so"
    source.write_bytes(arm64_library())
    info = read_elf(source)
    text = next(s for s in info.sections if s.name == ".text")
    data = next(s for s in info.sections if s.name == ".data")

    def job(tag: str, **options) -> ExportJob:
        return ExportJob(
            source=source,
            sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
            work_dir=root / f"work-{tag}",
            out_dir=root / f"export-{tag}",
            # 데이터 섹션의 첫 칸이 이름 없는 함수를 가리킨다고 알린다.
            pointer_hints=((data.addr, text.addr + 32),),
            **options,
        )

    outcome = run_export(job("a"), find_ida_dir(None), poll_seconds=0.1)
    return {"job": job, "outcome": outcome, "out": root / "export-a", "text": text.addr}


@needs_ida
def test_ida_export_matches_the_format(exported):
    out = exported["out"]
    assert check_export(out) == []
    header = read_header(out)
    assert (header["processor"], header["bits"], header["big_endian"]) == ("ARM", 64, False)
    assert header["hexrays"] and not header["relocatable"]
    assert header["input_sha256"] == exported["job"]("a").sha256
    assert exported["outcome"].launches == 1


@needs_ida
def test_ida_export_has_pseudocode_and_disassembly_for_every_function(exported):
    text = exported["text"]
    functions = {r["va"]: r for r in iter_functions(exported["out"])}
    assert [functions[text + 8 * n]["name"] for n in range(4)] == [
        "leaf",
        "tail",
        "caller",
        "indirect",
    ]
    for record in functions.values():
        assert record["decompile"]["status"] == "ok"
        assert record["pseudo"] and len(record["asm"]) == 2
        assert record["file_offset"] > 0
    # 의사코드의 줄에서 명령의 주소를 찾아갈 수 있다.
    leaf = functions[text]
    assert text in {address for line in leaf["pseudo_ea"] for address in line}
    assert [row[0] for row in leaf["asm"]] == [text, text + 4]


@needs_ida
def test_ida_export_tells_call_kinds_apart(exported):
    text = exported["text"]
    functions = {r["name"]: r for r in iter_functions(exported["out"])}

    def calls(name: str) -> list[tuple]:
        return [(c["kind"], c["tail"], c["target"]) for c in functions[name]["calls"]]

    assert calls("leaf") == []
    assert calls("caller") == [("direct", False, text)]
    assert calls("tail") == [("direct", True, text)]
    assert calls("indirect") == [("indirect", False, None)]


@needs_ida
def test_ida_export_makes_a_function_where_a_pointer_slot_points(exported):
    """심볼도 호출도 없는 함수는 포인터 칸을 근거로 함수가 되어 빠지지 않는다."""
    target = exported["text"] + 32
    functions = {r["va"]: r for r in iter_functions(exported["out"])}
    assert functions[target]["decompile"]["status"] == "ok"
    (slot,) = read_tables(exported["out"])["pointer_slots"]
    assert (slot["target"], slot["state"], slot["source"]) == (target, "start", "reloc")
    added = read_header(exported["out"])["added_functions"]
    assert added in ([], [{"va": target, "slot": slot["slot"], "source": "reloc"}])


@needs_ida
def test_ida_export_is_the_same_twice(exported):
    """NFR-01: 같은 입력을 두 번 내보낸 기록이 같다."""
    second = exported["job"]("b")
    run_export(second, find_ida_dir(None), poll_seconds=0.1)
    for name in (FUNCTIONS_FILE, TABLES_FILE):
        assert (second.out_dir / name).read_bytes() == (exported["out"] / name).read_bytes()


@needs_ida
def test_ida_function_over_the_limit_becomes_a_timeout_record(exported, monkeypatch):
    """EXT-21: 멈춘 함수만 `timeout`이 되고, 디스어셈블리와 나머지 함수는 그대로 나온다."""
    stuck = exported["text"] + 16
    monkeypatch.setenv("SAT_EXPORT_STALL", f"{stuck:#x}:60")
    job = exported["job"]("c", function_seconds=1.5)
    outcome = run_export(job, find_ida_dir(None), poll_seconds=0.1)
    assert (outcome.restarts, outcome.timeouts) == (1, (stuck,))
    assert check_export(job.out_dir) == []
    reference = {r["va"]: r for r in iter_functions(exported["out"])}
    for record in iter_functions(job.out_dir):
        if record["va"] == stuck:
            assert record["decompile"]["status"] == "timeout" and record["pseudo"] == []
            assert record["asm"] == reference[stuck]["asm"]
            assert record["calls"] == reference[stuck]["calls"]
        else:
            assert record["asm"] == reference[record["va"]]["asm"]
            assert record["decompile"]["status"] == "ok"


@needs_ida
def test_ida_runs_without_the_user_plugins(exported):
    if not (Path.home() / ".idapro" / "ida.reg").is_file():
        pytest.skip("IDA의 사용자 폴더에 등록 정보가 없다")
    assert exported["outcome"].isolated


@needs_ida
def test_ida_names_table_is_applied(exported, tmp_path):
    text = exported["text"]
    names = tmp_path / "names.json"
    table = [
        {"va": text + 16, "name": "Game.Net$$Call", "signature": "void Game_Net__Call (void);"},
        {"va": text + 36, "name": "Game.Net$$Inside", "signature": None},
    ]
    names.write_text(json.dumps({"only": True, "functions": table}))
    job = exported["job"]("d", names_file=names)
    run_export(job, find_ida_dir(None), poll_seconds=0.1)
    assert check_export(job.out_dir) == []
    header = read_header(job.out_dir)
    assert (header["named"], header["only_named"], header["functions_total"]) == (2, True, 2)
    named, inside = iter_functions(job.out_dir)
    assert (named["full_name"], named["name_from"]) == ("Game.Net$$Call", "table")
    assert named["signature"] == "void Game_Net__Call (void);"
    assert named["decompile"]["status"] == "ok"
    # 다른 함수의 안을 가리킨 항목도 빠뜨리지 않고 사유와 함께 남긴다.
    assert inside["decompile"]["status"] == "no-function"
    assert inside["full_name"] == "Game.Net$$Inside"


def test_module_constants_match_the_script():
    """스크립트는 IDA 안에서 돌아 이 패키지를 가져오지 못한다. 약속한 값을 견준다."""
    script = Path(idaexport.__file__).parents[1] / "resources" / "ida" / "export_binary.py"
    text = script.read_text(encoding="utf-8")
    for name in ("FORMAT_VERSION", "FUNCTIONS_FILE", "TABLES_FILE", "PROGRESS_FILE", "EXIT_STALE"):
        value = getattr(idaexport, name)
        assert f"{name} = {value!r}".replace("'", '"') in text
