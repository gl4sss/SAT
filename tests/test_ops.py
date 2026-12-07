"""6단계 운영과 평가 (T6-01 ~ T6-04)."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

import test_escalate as esc
import test_report as rep
from sat.cli import app
from sat.config import CONFIG_FILENAME
from sat.escalate.run import run_escalate
from sat.evaluate.run import EvaluationError, compare, evaluate, list_evaluations
from sat.models import SCHEMAS
from sat.ops.checks import check_artifacts, check_targets, pre_resume_check
from sat.ops.driver import resume
from sat.ops.guard import (
    META_PAUSE,
    REASON_FINISHED,
    REASON_PAUSED,
    request_pause,
    run_guard,
)
from sat.ops.keepawake import keep_awake
from sat.ops.netmon import (
    HOSTS_JSON,
    ConnectionMonitor,
    extract_hosts,
    hosts_in_text,
    names_in_dns_log,
    netcheck,
    parse_lsof,
)
from sat.orchestrator import stages
from sat.orchestrator.stages import Stage
from sat.project import create_project, open_project
from sat.report.export import export_evidence
from sat.review.run import start_run
from sat.userreq.requests import OPTION_PROCEED, OPTION_STOP

SRC = Path(__file__).resolve().parent.parent / "src" / "sat"


class Both:
    """취약점 키우기와 보고서 작성에 모두 답하는 가짜 워커."""

    def __init__(self, project, on_call=None) -> None:
        self.chains = esc.FakeWorker(rep.confirmed(project))
        self.reports = rep.ReportWorker()
        self.on_call = on_call
        self.count = 0

    def call(self, prompt, schema, **options):
        if "점검용 호출" not in prompt:
            self.count += 1
            if self.on_call:
                self.on_call(self.count)
        report = "보고서를 쓴다" in prompt or "README.md`를 먼저 읽고" in prompt
        return (self.reports if report else self.chains).call(prompt, schema, **options)


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        p.ids = esc.setup_project(p)
        yield p


def quiet_monitor() -> ConnectionMonitor:
    return ConnectionMonitor(lister=lambda group: "", interval=60)


def events(project, kind: str) -> list[dict]:
    rows = project.store.query("SELECT data FROM events WHERE kind = ? ORDER BY id", [kind])
    return [json.loads(row["data"]) for row in rows]


# ---------------------------------------------------------------- 절전 방지 (T6-02)


class FakeProcess:
    def __init__(self, command, **_options) -> None:
        self.command = command
        self.terminated = False

    def terminate(self) -> None:
        self.terminated = True

    def wait(self, timeout=None) -> int:
        return 0


def test_sleep_is_prevented_while_running_and_released_after():
    """OPS-13, AC-23."""
    started = []

    def popen(command, **options):
        started.append(FakeProcess(command))
        return started[-1]

    with keep_awake(popen=popen, which=lambda name: "/usr/bin/caffeinate", platform="darwin") as on:
        assert on and not started[0].terminated
        assert started[0].command[0] == "caffeinate" and "-w" in started[0].command
    assert started[0].terminated  # 끝나면 푼다
    with pytest.raises(RuntimeError):
        with keep_awake(popen=popen, which=lambda name: "x", platform="darwin"):
            raise RuntimeError("도중에 실패")
    assert started[1].terminated  # 오류로 끝나도 푼다
    with keep_awake(popen=popen, which=lambda name: None, platform="darwin") as on:
        assert not on
    with keep_awake(popen=popen, which=lambda name: "x", platform="linux") as on:
        assert not on
    assert len(started) == 2


# ---------------------------------------------------------------- 실행 보호와 일시 정지 (T6-01)


def test_guard_records_the_start_and_the_reason_it_stopped(project):
    """OPS-10: 마지막 중단 시각과 사유."""
    project.store.set_meta(META_PAUSE, True)  # 지난번에 남은 정지 요청
    with run_guard(project, "review", awake=False, monitor=quiet_monitor()) as guard:
        assert not guard.should_stop()  # 새로 실행하면 지난 요청은 지운다
    assert events(project, "run_started") == [{"command": "review"}]
    assert events(project, "run_stopped")[-1]["reason"] == REASON_FINISHED
    with pytest.raises(ValueError):
        with run_guard(project, "review", awake=False, monitor=quiet_monitor()):
            raise ValueError("고장")
    assert "오류로 멈추었다: ValueError: 고장" in events(project, "run_stopped")[-1]["reason"]


def test_pause_stops_new_work_and_resume_continues(project):
    """OPS-07, OPS-11, AC-08, AC-14."""

    def pause_after_first(count: int) -> None:
        if count == 1:
            # 다른 터미널에서 `sat pause`를 실행한 것과 같다.
            with open_project(project.directory.parent, "demo") as other:
                request_pause(other)

    worker = Both(project, pause_after_first)
    with run_guard(project, "resume", awake=False, monitor=quiet_monitor()) as guard:
        first = resume(project, worker, should_stop=guard.should_stop)
    assert first.stage == Stage.S3 and first.steps[-1][1] == "일시 정지"
    assert events(project, "run_stopped")[-1]["reason"] == REASON_PAUSED
    done_before = worker.count
    assert 1 <= done_before < 3

    with run_guard(project, "resume", awake=False, monitor=quiet_monitor()) as guard:
        second = resume(project, worker, should_stop=guard.should_stop)
    # 남은 단계를 끝까지 이어서 한다. 끝난 작업 단위는 다시 하지 않는다.
    assert second.stage == Stage.DONE
    assert [step[0] for step in second.steps] == ["S3", "S4"]
    assert worker.count == 5  # 묶음 둘, 확대 하나, 보고서 둘
    assert len(project.store.list_chains()) == 1


def test_resume_can_stop_after_one_stage(project):
    worker = Both(project)
    outcome = resume(project, worker, single_stage=True)
    assert outcome.stage == Stage.S4 and len(outcome.steps) == 1


def test_resume_waits_in_the_first_stage_until_the_user_confirms(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        p.ids = {}
        outcome = resume(p, Both(p))
        assert outcome.stage == Stage.S1 and outcome.steps[0][1] == "대기"
        assert "사용자가 검토 시작을 확인하지 않았다" in outcome.steps[0][2]


# ---------------------------------------------------------------- 재개 전의 점검 (T6-01)


def test_changed_target_or_artifact_blocks_the_resume(project):
    """OPS-08."""
    target = project.directory / "input" / "libdemo.so"
    target.parent.mkdir(exist_ok=True)
    target.write_bytes(b"original")
    import hashlib

    project.store.set_meta(
        "targets",
        [{"name": "libdemo.so", "sha256": hashlib.sha256(b"original").hexdigest(), "size": 8}],
    )
    artifact = project.directory / "evidence" / esc.path_of("recv")
    project.store.record_artifact(
        esc.path_of("recv"), hashlib.sha256(artifact.read_bytes()).hexdigest(), "ida", "1"
    )
    assert check_targets(project) == [] and check_artifacts(project) == []
    assert pre_resume_check(project, Stage.S3).ok

    target.write_bytes(b"tampered")
    artifact.write_text("changed", encoding="utf-8")
    check = pre_resume_check(project, Stage.S3)
    assert not check.ok and len(check.blockers) == 2
    assert "대상 파일이 등록할 때와 다르다: libdemo.so" in check.blockers[0]
    assert "내용이 바뀐 추출 산출물이 1개" in check.blockers[1]
    worker = Both(project)
    outcome = resume(project, worker)
    assert outcome.steps == [("S3", "점검에서 멈춤", "재개 전의 점검을 통과하지 못했다")]
    assert worker.count == 0
    target.unlink()
    assert "대상 파일이 없다" in check_targets(project)[0]


def test_changed_settings_ask_the_user_before_going_on(tmp_path):
    """OPS-08: 설정·모델·프롬프트 판본의 변경은 보여 준 뒤 판단을 받는다."""
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        esc.setup_project(p)
        start_run(p, "codex-cli 1.0", "aaaa", "escalate-old")
        (p.directory / CONFIG_FILENAME).write_text('[worker]\nmodel = "other"\n', encoding="utf-8")
    with open_project(root, "demo") as p:
        versions = dict(prompt_version="escalate-new", codex_cli_version="codex-cli 1.1")
        check = pre_resume_check(p, Stage.S3, **versions)
        assert not check.ok and check.request is not None and check.request.blocking
        assert "설정 `worker.model`: 'gpt-6-sol' → 'other'" in check.changes
        assert "프롬프트 판본: escalate-old → escalate-new" in check.changes
        assert "Codex CLI 버전: codex-cli 1.0 → codex-cli 1.1" in check.changes
        assert "worker.model" in check.request.reason
        # 다른 단계의 실행 기록과는 견주지 않는다.
        assert pre_resume_check(p, Stage.S4, prompt_version="report-x").changes == []
        again = pre_resume_check(p, Stage.S3, **versions)
        assert again.request.id == check.request.id  # 같은 요청이 쌓이지 않는다
        p.requests.respond(check.request.id, OPTION_PROCEED)
        assert pre_resume_check(p, Stage.S3, **versions).ok
        # 또 달라지면 다시 묻는다.
        later = pre_resume_check(p, Stage.S3, prompt_version="escalate-newer")
        assert later.request is not None and later.request.id != check.request.id
        p.requests.respond(later.request.id, OPTION_STOP)
        assert pre_resume_check(p, Stage.S3, prompt_version="escalate-newer").stopped_by_user


# ---------------------------------------------------------------- 통신 제한 점검 (T6-03)

LSOF = """\
COMMAND   PID USER   FD   TYPE DEVICE SIZE NODE NAME
codex   10001 user   20u  IPv4 0x1 0t0 TCP 192.168.0.5:51000->104.18.32.47:443 (ESTABLISHED)
codex   10001 user   21u  IPv6 0x2 0t0 TCP [2001:db8::5]:51001->[2606:4700::6812:202f]:443
python  10000 user    9u  IPv4 0x3 0t0 TCP 127.0.0.1:51002->127.0.0.1:13337 (ESTABLISHED)
python  10000 user   10u  IPv4 0x4 0t0 TCP *:8765 (LISTEN)
"""


def test_only_the_osv_client_opens_network_connections():
    """NFR-02, NFR-07: 통신하는 코드는 OSV 조회 하나뿐이다. LLM 통신은 Codex CLI가 한다."""
    clients = (
        "socket",
        "http.client",
        "urllib.request",
        "requests",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "telnetlib",
        "websocket",
        "websockets",
    )
    users = set()
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            if any(
                name == client or name.startswith(client + ".")
                for name in names
                for client in clients
            ):
                users.add(path.relative_to(SRC).as_posix())
    # tools.py는 사용자가 연결한 로컬 도구(IDA MCP)의 주소가 열려 있는지만 본다.
    assert users == {"extract/osv.py", "userreq/tools.py"}


def test_connections_of_the_process_group_are_recorded(project):
    assert parse_lsof(LSOF) == {
        ("codex", "104.18.32.47", 443),
        ("codex", "2606:4700::6812:202f", 443),
    }  # 이 기기 안의 통신과 듣고 있는 포트는 뺀다
    monitor = ConnectionMonitor(lister=lambda group: LSOF, interval=60)
    with run_guard(project, "review", awake=False, monitor=monitor):
        monitor.sample()
    log = project.store.get_meta("network_log")
    assert sorted(log["peers"]) == [
        "codex 104.18.32.47:443",
        "codex 2606:4700::6812:202f:443",
    ]
    assert log["samples"] >= 1


def test_hosts_are_read_from_the_target_without_contacting_them(project):
    assert hosts_in_text('load("https://api.vendor.example/v1"); x = "ftp://10.0.0.7/a";') == [
        "api.vendor.example",
        "10.0.0.7",
    ]
    assert hosts_in_text('"content://settings" "file:///sdcard" "a://b"') == []
    result = extract_hosts(project)
    assert [entry["host"] for entry in result["hosts"]] == ["a.example"]
    assert result["hosts"][0]["example"].endswith("packet.c:13")
    assert (project.directory / "evidence" / HOSTS_JSON).is_file()


def test_contact_with_a_host_of_the_target_is_reported(project, tmp_path):
    """AC-10: 대상에서 뽑은 서버 주소 목록과 실제 통신 대상을 대조한다."""
    path = project.directory / "evidence" / esc.path_of("jni")
    path.write_text(esc.FILES["jni"] + '// "http://203.0.113.9/api"\n', encoding="utf-8")
    clean = netcheck(project)
    assert clean["app_hosts"] == 2 and clean["violations"] == []

    project.store.set_meta(
        "network_log",
        {"samples": 3, "peers": {"codex 104.18.32.47:443": 3, "curl 203.0.113.9:80": 1}},
    )
    assert netcheck(project)["violations"] == [
        "대상에 적힌 주소로 연결이 있었다: curl 203.0.113.9:80"
    ]

    log = tmp_path / "dns.txt"
    log.write_text(
        "12:00:01 IP 192.168.0.5.5353 > 1.1.1.1.53: 1+ A? chatgpt.com. (29)\n"
        "12:00:02 IP 192.168.0.5.5353 > 1.1.1.1.53: 2+ AAAA? cdn.a.example. (31)\n"
        "12:00:03 IP 192.168.0.5.5353 > 1.1.1.1.53: 3+ A? updates.other.example. (40)\n",
        encoding="utf-8",
    )
    assert names_in_dns_log(log.read_text()) == {
        "chatgpt.com",
        "cdn.a.example",
        "updates.other.example",
    }
    project.store.set_meta("network_log", {"samples": 3, "peers": {}})
    result = netcheck(project, log)
    assert result["violations"] == ["대상의 서버 이름을 조회한 기록이 있다: cdn.a.example"]
    assert result["other_names"] == ["updates.other.example"]
    assert events(project, "network_checked")[-1] == {"violations": 1}


# ---------------------------------------------------------------- 평가 (T6-04)

ANSWERS = {
    "app": "학습용 라이브러리",
    "answers": [
        {
            "id": "A1",
            "title": "더한 크기가 16비트로 잘린 채 할당된다",
            "locations": [{"path": "pseudo/packet.c", "line_start": 10, "line_end": 12}],
        },
        {
            "id": "A2",
            "title": "쓰이지 않는 함수가 받은 경로에 쓴다",
            "locations": [{"symbol": "debug_dump"}],
        },
        {
            "id": "A3",
            "title": "저장한 값을 검사하지 않는다",
            "locations": [{"path": "pseudo/storage.c"}],
        },
    ],
}


def write_answers(tmp_path, data=ANSWERS) -> Path:
    path = tmp_path / "answers.json"
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return path


def test_answers_are_sorted_into_chained_recorded_and_missed(project, tmp_path):
    """EVL-03, AC-18."""
    run_escalate(project, esc.FakeWorker(esc.spec_chain(project)))
    result = evaluate(project, write_answers(tmp_path), label="첫 판본")
    assert [(item.answer_id, item.outcome.value) for item in result.results] == [
        ("A1", "체인으로 성립"),
        ("A2", "부실 코드로만 기록"),
        ("A3", "놓침"),
    ]
    assert result.results[0].matched_ids == [project.ids["alloc"]]
    # 정답 어느 항목에도 맞지 않는 부실 코드: 머리, 복사, 공용 코드.
    assert result.extra_findings == 3
    # EVL-04: 모델, 프롬프트 판본, 설정을 함께 남긴다.
    assert result.model == "gpt-6-sol" and result.prompt_versions["S3"].startswith("escalate-")
    assert result.config["worker"]["model"] == "gpt-6-sol" and len(result.answers_sha256) == 64
    assert [e.label for e in list_evaluations(project)] == ["첫 판본"]
    export_evidence(project)
    line = (project.directory / "evidence/records/evaluations.jsonl").read_text(encoding="utf-8")
    assert SCHEMAS["evaluation"].model_validate_json(line.strip()).label == "첫 판본"


def test_two_evaluations_are_put_side_by_side(project, tmp_path):
    """EVL-04, T6-04의 완료 기준."""
    answers = write_answers(tmp_path)
    before = evaluate(project, answers, label="체인 없음")
    run_escalate(project, esc.FakeWorker(esc.spec_chain(project)))
    after = evaluate(project, answers, label="체인 있음")
    table = compare([before, after])
    assert table["labels"] == ["체인 없음", "체인 있음"]
    assert table["rows"][0]["outcomes"] == ["부실 코드로만 기록", "체인으로 성립"]
    assert table["rows"][2]["outcomes"] == ["놓침", "놓침"]
    assert table["counts"][1] == {"체인으로 성립": 1, "부실 코드로만 기록": 1, "놓침": 1}
    assert table["extra"] == [3, 3]


def test_bad_answer_files_are_refused(project, tmp_path):
    with pytest.raises(EvaluationError, match="읽을 수 없다"):
        evaluate(project, tmp_path / "none.json")
    no_place = {"app": "x", "answers": [{"id": "A1", "title": "t", "locations": [{}]}]}
    with pytest.raises(EvaluationError, match="path나 symbol"):
        evaluate(project, write_answers(tmp_path, no_place))
    twice = {"app": "x", "answers": [ANSWERS["answers"][0], ANSWERS["answers"][0]]}
    with pytest.raises(EvaluationError, match="id가 겹친다"):
        evaluate(project, write_answers(tmp_path, twice))


# ---------------------------------------------------------------- 명령줄


def test_commands_for_pause_evaluation_and_network_check(tmp_path):
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        esc.setup_project(p)
    runner = CliRunner()
    paused = runner.invoke(app, ["pause", "demo", "--root", str(root)])
    assert paused.exit_code == 0 and "sat resume demo" in paused.output
    with open_project(root, "demo") as p:
        assert p.store.get_meta(META_PAUSE) is True
    answers = write_answers(tmp_path)
    scored = runner.invoke(app, ["evaluate", "demo", str(answers), "--root", str(root)])
    assert scored.exit_code == 0 and "[A3] 놓침" in scored.output
    assert "정답에 없는 부실 코드: 3건" in scored.output
    listed = runner.invoke(app, ["evaluations", "demo", "--root", str(root)])
    assert "[A1] 더한 크기가 16비트로 잘린 채 할당된다: (1) 부실 코드로만 기록" in listed.output
    checked = runner.invoke(app, ["netcheck", "demo", "--root", str(root)])
    assert checked.exit_code == 0 and "대상에서 뽑은 서버 주소: 1개" in checked.output
    assert "발견되지 않았다" in checked.output


def test_resume_command_shows_the_summary_first(tmp_path, monkeypatch):
    """AC-14."""
    root = tmp_path / "projects"
    create_project(root, "demo").close()
    monkeypatch.setattr("sat.ops.guard.keep_awake", lambda enabled=True: keep_awake(False))
    monkeypatch.setattr("sat.ops.guard.ConnectionMonitor", quiet_monitor)
    result = CliRunner().invoke(app, ["resume", "demo", "--root", str(root)])
    assert result.exit_code == 0, result.output
    assert result.output.index("프로젝트: demo") < result.output.index("다음에 할 일")
    assert "S1 코드 추출: 대기" in result.output and "sat add demo" in result.output
    with open_project(root, "demo") as p:
        assert stages.read_snapshot(p.store).stage == "S1"
        assert events(p, "run_stopped")[-1]["command"] == "resume"


# ---------------------------------------------------------------- 중단과 워커 프로세스


def test_worker_runs_apart_from_the_terminal_and_can_still_be_killed(tmp_path):
    """OPS-11: 터미널의 Ctrl+C가 워커에 닿지 않아야 진행 중인 작업을 끝내고 멈출 수 있다."""
    import os
    import subprocess
    import sys
    import time

    from sat.ops import children
    from sat.ops.netmon import descendants
    from sat.worker.codex import _run

    script = "import os, sys; sys.stdout.write(str(os.getpgrp() == os.getpid()))"
    done = _run([sys.executable, "-c", script], "", tmp_path, 30)
    assert done.returncode == 0 and done.stdout == "True"  # 자기만의 프로세스 묶음에서 돈다
    assert os.getpgrp() != 0

    slow = _run([sys.executable, "-c", "import time; time.sleep(30)"], "", tmp_path, 1)
    assert slow.timed_out  # 시간 제한을 넘기면 끝낸다

    process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"], process_group=0
    )
    children.register(process)
    assert process.pid in descendants(os.getpid())  # 묶음이 달라도 계보로 찾는다
    assert children.kill_all() == 1
    assert process.wait(timeout=10) != 0
    children.unregister(process)
    assert children.kill_all() == 0
    time.sleep(0)


def test_two_commands_cannot_run_on_one_project_at_once(project):
    """두 명령이 같은 작업 큐를 함께 돌리지 못하게 한다."""
    import subprocess
    import sys

    from sat.ops.guard import LOCK_FILENAME, AlreadyRunning

    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    lock = project.directory / LOCK_FILENAME
    lock.write_text(json.dumps({"pid": other.pid, "command": "review"}), encoding="utf-8")
    try:
        with pytest.raises(AlreadyRunning, match="sat review"):
            with run_guard(project, "resume", awake=False, monitor=quiet_monitor()):
                pass
    finally:
        other.kill()
        other.wait()
    # 끝난 프로세스가 남긴 표지는 무시하고, 실행이 끝나면 표지를 지운다.
    with run_guard(project, "resume", awake=False, monitor=quiet_monitor()):
        assert json.loads(lock.read_text(encoding="utf-8"))["command"] == "resume"
    assert not lock.exists()


def test_a_usage_limit_stops_the_run_and_the_next_run_continues(project, capsys):
    """OPS-05: 한도에 닿으면 실패로 세지 않고 멈추고, 다시 실행하면 이어서 한다."""
    from sat.ops.guard import REASON_UNAVAILABLE
    from sat.worker.codex import WorkerResult

    message = "You've hit your usage limit. Try again in 3 days."

    class Limited(Both):
        blocked = True

        def call(self, prompt, schema, **options):
            if self.blocked and "점검용 호출" not in prompt and self.count >= 1:
                self.count += 1
                return WorkerResult(ok=False, error=message, transient=True, limited=True)
            return super().call(prompt, schema, **options)

    worker = Limited(project)
    with run_guard(project, "resume", awake=False, monitor=quiet_monitor()) as guard:
        first = resume(project, worker, should_stop=guard.should_stop)
    assert first.stage == Stage.S3 and first.steps[-1][1] == "일시 정지"
    assert events(project, "run_stopped")[-1]["reason"] == f"{REASON_UNAVAILABLE}: {message}"
    assert events(project, "worker_unavailable") == [{"error": message}]
    assert "한도가 풀린 뒤 같은 명령을 다시 실행하면" in capsys.readouterr().err
    left = [wu for wu in project.queue.list("S3") if wu.state != "done"]
    assert left and {(wu.state, wu.attempts) for wu in left} == {("pending", 0)}
    assert project.requests.pending() == []  # 실패로 세지 않았으니 사용자에게 묻지도 않는다

    worker.blocked = False
    with run_guard(project, "resume", awake=False, monitor=quiet_monitor()) as guard:
        second = resume(project, worker, should_stop=guard.should_stop)
    assert second.stage == Stage.DONE
    assert len(project.store.list_chains()) == 1


def test_digging_a_chain_of_a_finished_project_rewrites_its_report(project):
    """ESC-23: 끝난 프로젝트의 체인을 지정해 바꾸면, 보고서 단계로 돌아가 보고서를 다시 쓴다."""
    from sat.escalate.run import run_focus

    ids = project.ids
    likely = esc.spec_chain(project)  # 발생 가능성이 유력인 체인. 취약점 보고서의 대상이 아니다

    def respond(info, default):
        if info["kind"] != esc.KIND_FOCUS:
            return likely(info, default)
        default["chains"] = [
            esc.chain_draft(
                [ids["header"], ids["alloc"], ids["copy"]],
                replaces=info["chain_id"],
                likelihood="확정(정적)",
                repro_draft=rep.REPRO,
            )
        ]
        return default

    worker = Both(project)
    worker.chains = esc.FakeWorker(respond)
    assert resume(project, worker).stage == Stage.DONE
    reports = project.directory / "evidence" / "reports"
    (chain,) = project.store.list_chains()
    assert not (reports / f"vuln-{chain.id}.md").exists()

    summary = run_focus(project, worker, [chain.id])
    assert summary.focus[0]["changed"] and summary.stage == Stage.S4
    assert resume(project, worker).stage == Stage.DONE
    assert (reports / f"vuln-{chain.id}.md").is_file()
