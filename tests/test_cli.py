"""T0-01, T0-05 명령줄과 프로젝트 관리 (OPS-06, OPS-12)."""

from __future__ import annotations

import shutil

from typer.testing import CliRunner

from helpers import make_unit
from sat import __version__
from sat.cli import app
from sat.models.records import RequestType
from sat.project import STATE_FILENAME, open_project
from sat.userreq.requests import OPTION_EXEMPT, OPTION_RETRY

runner = CliRunner()


def run(*args: str):
    return runner.invoke(app, list(args))


def test_version():
    result = run("--version")
    assert result.exit_code == 0
    assert result.output.strip() == f"sat {__version__}"


def test_new_creates_a_self_contained_project_directory(tmp_path):
    result = run("new", "demo", "--root", str(tmp_path))
    assert result.exit_code == 0, result.output
    project = tmp_path / "demo"
    sidecar = STATE_FILENAME + "-"  # SQLite가 곁에 두는 WAL 파일
    assert sorted(p.name for p in project.iterdir() if not p.name.startswith(sidecar)) == [
        "evidence",
        "input",
        "policy",
        "sat.toml",
        STATE_FILENAME,
    ]


def test_new_refuses_duplicates_and_bad_names(tmp_path):
    assert run("new", "demo", "--root", str(tmp_path)).exit_code == 0
    assert run("new", "demo", "--root", str(tmp_path)).exit_code == 1
    assert run("new", "../escape", "--root", str(tmp_path)).exit_code == 1
    assert not (tmp_path.parent / "escape").exists()


def test_list_shows_the_fields_of_ops_06(tmp_path):
    run("new", "alpha", "--root", str(tmp_path))
    run("new", "beta", "--root", str(tmp_path))
    with open_project(tmp_path, "alpha") as project:
        project.store.add_units([make_unit(1, lines=10), make_unit(2, lines=30)])
        project.store.mark_unit_reviewed("U-000001")
        project.requests.create(
            type=RequestType.DECISION, reason="r", todo="t", options=["진행", "중단"]
        )

    result = run("list", "--root", str(tmp_path))
    assert result.exit_code == 0
    alpha, beta = result.output.strip().splitlines()
    assert alpha.startswith("alpha\t") and beta.startswith("beta\t")
    assert "S1 코드 추출" in alpha
    assert "커버리지 25.0% (1/2)" in alpha
    assert "마지막 작업 20" in alpha  # 시각이 찍힌다
    assert "대기 요청 1건" in alpha
    assert "대기 요청 0건" in beta


def test_list_with_no_projects(tmp_path):
    assert "프로젝트가 없다" in run("list", "--root", str(tmp_path)).output


def test_status_explains_why_a_gate_is_closed(tmp_path):
    run("new", "demo", "--root", str(tmp_path))
    result = run("status", "demo", "--root", str(tmp_path))
    assert result.exit_code == 0
    assert "G1: 미충족" in result.output
    assert "사용자가 검토 시작을 확인하지 않았다" in result.output


def test_status_of_a_missing_project_fails(tmp_path):
    result = run("status", "nope", "--root", str(tmp_path))
    assert result.exit_code == 1


def test_moved_project_gives_the_same_status(tmp_path):
    """OPS-12: 프로젝트 디렉터리를 옮겨도 그대로 열린다."""
    old_root, new_root = tmp_path / "old", tmp_path / "new"
    run("new", "demo", "--root", str(old_root))
    with open_project(old_root, "demo") as project:
        excluded = make_unit(2, scope="제외", exclusion_reason="식별된 오픈소스")
        project.store.add_units([make_unit(1), excluded])
    before = run("status", "demo", "--root", str(old_root)).output

    new_root.mkdir()
    shutil.move(str(old_root / "demo"), str(new_root / "demo"))

    after = run("status", "demo", "--root", str(new_root)).output
    assert after == before
    assert "식별된 오픈소스: 1" in after


def test_no_absolute_path_is_stored_in_the_project(tmp_path):
    """OPS-12, EVD-07."""
    run("new", "demo", "--root", str(tmp_path))
    with open_project(tmp_path, "demo") as project:
        dump = "\n".join(project.store.conn.iterdump())
    assert str(tmp_path) not in dump
    assert str(tmp_path) not in (tmp_path / "demo" / "sat.toml").read_text(encoding="utf-8")


def test_requests_can_be_listed_and_answered_from_the_command_line(tmp_path):
    run("new", "demo", "--root", str(tmp_path))
    with open_project(tmp_path, "demo") as project:
        project.requests.create(
            type=RequestType.TOOL,
            reason="네이티브 추출에 ida-mcp가 필요하다.",
            todo="IDA를 연결한다.",
            options=[OPTION_RETRY, OPTION_EXEMPT],
            error_text="ECONNREFUSED",
        )

    listed = run("requests", "demo", "--root", str(tmp_path)).output
    assert "[R-000001] 도구 연결 (차단)" in listed
    assert "오류 내용: ECONNREFUSED" in listed
    assert f"{OPTION_RETRY} / {OPTION_EXEMPT}" in listed

    bad = run("respond", "demo", "R-000001", "--choice", "모르겠음", "--root", str(tmp_path))
    assert bad.exit_code == 1

    good = run("respond", "demo", "R-000001", "--choice", OPTION_RETRY, "--root", str(tmp_path))
    assert good.exit_code == 0
    assert "요청이 없다" in run("requests", "demo", "--root", str(tmp_path)).output
    everything = run("requests", "demo", "--all", "--root", str(tmp_path)).output
    assert "응답: 연결 후 재시도" in everything


def test_broken_config_is_reported_not_ignored(tmp_path):
    run("new", "demo", "--root", str(tmp_path))
    (tmp_path / "demo" / "sat.toml").write_text("[worker]\nconcurrency = 0\n", encoding="utf-8")
    result = run("status", "demo", "--root", str(tmp_path))
    assert result.exit_code == 1


def test_escalate_takes_chain_ids_but_not_together_with_triage_only(tmp_path):
    """ESC-23: `--chain`은 선별만 하는 실행과 함께 쓸 수 없다. 아무것도 실행하지 않고 알린다."""
    assert run("new", "demo", "--root", str(tmp_path)).exit_code == 0
    result = run(
        "escalate", "demo", "--chain", "C-000001", "--triage-only", "--root", str(tmp_path)
    )
    assert result.exit_code != 0 and "함께 쓸 수 없다" in result.output
    assert "--chain" in run("escalate", "--help").output


def test_list_goes_on_when_one_project_cannot_be_read(tmp_path):
    """읽지 못하는 프로젝트 하나 때문에 목록 전체가 막히지 않는다. 사유를 함께 보인다."""
    run("new", "alpha", "--root", str(tmp_path))
    run("new", "old", "--root", str(tmp_path))
    (tmp_path / "old" / "sat.toml").write_text('[tools]\njadx_max_heap = "4g"\n', encoding="utf-8")

    result = run("list", "--root", str(tmp_path))
    assert result.exit_code == 0
    alpha, old = result.output.strip().splitlines()
    assert alpha.startswith("alpha\t") and "S1 코드 추출" in alpha
    assert old.startswith("old\t(읽지 못함: sat.toml의 값이 잘못되었다")
