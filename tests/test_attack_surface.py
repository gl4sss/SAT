"""우선 조사할 공격 표면의 선택 (SRF-10, SRF-11).

선택은 조사의 우선순위이다. 검토 범위를 줄이지 않고, 선별 평가에서 등급을 낮추는 근거가 되지
않으며, 체인에 적힌 진입 경로로 다시 추적할 순서를 정한다. 경로의 이름은 진입점 후보의
경로(SRF-01)와 같다.
"""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

import test_escalate as esc
from sat.attack_surface import (
    ATTACK_SURFACES,
    STATIC_RULE,
    VENDOR_RULE,
    EntrySurface,
    entry_guide,
    expand,
    focus_text,
    triage_focus_text,
)
from sat.cli import _select_attack_surfaces, app
from sat.config import (
    CONFIG_FILENAME,
    Config,
    ConfigError,
    ScopeConfig,
    default_config_toml,
    load_config,
    set_attack_surfaces,
)
from sat.escalate.prompt import KIND_BUNDLE, build_escalate_prompt
from sat.escalate.prompt import prompt_version as escalate_prompt_version
from sat.escalate.run import _focus_rank, on_selected_surface, plan_base, run_escalate
from sat.escalate.triage import build_triage_prompt
from sat.models.records import AttackerStanding, Chain
from sat.orchestrator.queue import WorkUnit
from sat.project import create_project, open_project
from sat.report.facts import surfaces_line, surfaces_used
from sat.review.run import start_run

REMOTE = esc.REMOTE
APP_LAYER = esc.APP_LAYER


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        p.ids = esc.setup_project(p)
        yield p


def select(project, *surfaces: str) -> None:
    project.config = set_attack_surfaces(project.directory, surfaces)


def chain(
    chain_id: str, models: list[str], surfaces: list[str] | None, impact="높음", **extra
) -> Chain:
    return esc.make_chain(
        chain_id,
        ["F-000001"],
        impact=impact,
        attacker_model=models,
        entry_surfaces=surfaces,
        **extra,
    )


# ---------------------------------------------------------------- 설정


def test_selection_is_validated():
    assert Config().scope.attack_surfaces == ("all",)
    assert ScopeConfig(attack_surfaces=("jni", "network")).attack_surfaces == ("jni", "network")
    # 앱을 대상으로 하던 때의 경로 이름은 받지 않는다.
    for bad in ((), ("bogus",), ("all", "jni"), ("jni", "jni"), ("deep-link",), ("external",)):
        with pytest.raises(ValueError):
            ScopeConfig(attack_surfaces=bad)
    assert expand(("all",)) == frozenset(EntrySurface)
    assert expand(("jni", "network")) == {EntrySurface.JNI, EntrySurface.NETWORK}
    assert set(ATTACK_SURFACES) == {"all", *[s.value for s in EntrySurface]}
    assert {s.value for s in EntrySurface} == {
        "exported-api",
        "jni",
        "file-parse",
        "network",
        "ipc",
        "device",
        "cli-env",
    }


def test_selection_is_saved_without_touching_the_rest_of_the_file(tmp_path):
    path = tmp_path / CONFIG_FILENAME
    path.write_text(
        '# 머리말\n[worker]\nconcurrency = 3  # 주석\nattack_surfaces = "남의 절"\n\n'
        '[scope]  # 범위\n# attack_surfaces = ["all"]\nexclude_patterns = [\n  "a",\n]\n'
        'attack_surfaces = [\n  "jni",\n  "ipc",\n]\nonly_binaries = ["libdemo.so"]\n\n'
        "[report]\ngroup_chains = false\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):  # 다른 절의 같은 이름은 원래부터 잘못된 값이다
        load_config(tmp_path)
    text = path.read_text(encoding="utf-8").replace('attack_surfaces = "남의 절"\n', "")
    path.write_text(text, encoding="utf-8")
    assert load_config(tmp_path).scope.attack_surfaces == ("jni", "ipc")

    config = set_attack_surfaces(tmp_path, ("network",))
    assert config.scope.attack_surfaces == ("network",)
    assert config.worker.concurrency == 3 and config.scope.only_binaries == ("libdemo.so",)
    assert config.report.group_chains is False and config.scope.exclude_patterns == ("a",)
    after = path.read_text(encoding="utf-8")
    assert after == text.replace(
        'attack_surfaces = [\n  "jni",\n  "ipc",\n]\n', 'attack_surfaces = ["network"]\n'
    )  # 여러 줄에 걸친 값을 통째로 바꾸고, 주석과 다른 줄은 그대로 둔다
    assert not (tmp_path / (CONFIG_FILENAME + ".tmp")).exists()


def test_selection_can_be_saved_into_a_bare_or_missing_file(tmp_path):
    path = tmp_path / CONFIG_FILENAME
    assert set_attack_surfaces(tmp_path, ("jni",)).scope.attack_surfaces == ("jni",)
    assert path.read_text(encoding="utf-8") == default_config_toml().replace(
        'attack_surfaces = ["all"]', 'attack_surfaces = ["jni"]'
    )  # 파일이 없으면 기본 설정에서 시작한다
    path.write_text("[worker]\nconcurrency = 1", encoding="utf-8")  # 끝에 줄바꿈도 없다
    config = set_attack_surfaces(tmp_path, ("file-parse", "jni"))
    assert config.scope.attack_surfaces == ("file-parse", "jni") and config.worker.concurrency == 1
    assert path.read_text(encoding="utf-8") == (
        '[worker]\nconcurrency = 1\n\n[scope]\nattack_surfaces = ["file-parse", "jni"]\n'
    )


def test_a_wrong_selection_changes_nothing_and_says_why(tmp_path):
    path = tmp_path / CONFIG_FILENAME
    path.write_text(default_config_toml(), encoding="utf-8")
    for bad, reason in ((("bogus",), "모르는 공격 표면이다: bogus"), (("all", "jni"), "all은")):
        with pytest.raises(ConfigError) as error:
            set_attack_surfaces(tmp_path, bad)
        message = str(error.value)
        assert reason in message
        assert "validation error" not in message and "input_value" not in message
    assert path.read_text(encoding="utf-8") == default_config_toml()


# ---------------------------------------------------------------- 워커에게 주는 지침


def test_focus_is_a_priority_not_a_scope_cut():
    text = focus_text(("jni", "file-parse"))
    assert "`jni`: JNI 함수의 인자" in text and "`file-parse`: 대상이 읽어 해석하는" in text
    assert "범위 제외 규칙이 아니다" in text and "모두 처리하고" in text
    # 선택한 경로와 무관한 부실 코드를 뒤로 미루지 않는다.
    assert "평소와 같은 기준으로 기록한다" in text
    # SRF-06: 신뢰 주체만이 정하는 값은 외부 입력이 아니다. 낮은 권한의 프로세스는 그렇지 않다.
    assert VENDOR_RULE in text and "뿐이면 외부 입력으로 보지 않는다" in VENDOR_RULE
    assert "낮은 권한의 프로세스가 넘기는 값은 신뢰 주체의 값이 아니다" in VENDOR_RULE
    # 대상을 실행하지 않았으므로 호출자가 넘기는 값은 확정하지 않는다.
    assert STATIC_RULE in text and "확인하지 못한 것으로 적는다" in STATIC_RULE
    assert "검증 가설로 남긴다" not in text  # 검토 출력에 없는 칸을 가리키지 않는다
    everything = focus_text(("all",))
    assert "특정 경로를 우선하지 않는다" in everything and STATIC_RULE in everything


def test_selection_never_lowers_a_triage_grade(project):
    """선별 평가는 발견을 걸러낸다. 선택이 등급을 낮추는 근거가 되면 범위 제외가 된다."""
    payload = {"finding_ids": list(project.ids.values())}
    assert "## 선택한 공격 표면" not in build_triage_prompt(project, payload)
    assert triage_focus_text(("all",)) == ""
    select(project, "jni")
    prompt = build_triage_prompt(project, payload)
    assert "## 선택한 공격 표면" in prompt and "`jni`" in prompt
    assert "등급은 이 선택과 무관하게" in prompt
    assert "등급을 낮추거나 `chainable`을 false로 적지 않는다" in prompt
    assert "조사 시간을 먼저 쓴다" not in prompt  # 검토·체인용 지침을 그대로 쓰지 않는다
    assert "\n\n\n\n" not in prompt


def test_chain_prompt_asks_for_the_entry_surface(project):
    select(project, "network")
    (unit, *_) = plan_base(project)
    prompt = build_escalate_prompt(project, project.queue.get(unit).payload)
    assert entry_guide() in prompt and focus_text(("network",)) in prompt
    for surface in EntrySurface:
        assert f"| `{surface.value}` | {ATTACK_SURFACES[surface]} |" in prompt
    assert "신뢰 주체만이 값을 정하는 체인은 이 칸을 빈 목록으로 둔다" in prompt
    before = escalate_prompt_version()
    select(project, "all")
    assert escalate_prompt_version() == before  # 판본은 문구의 것이고, 선택은 실행 기록에 남는다


# ---------------------------------------------------------------- 체인의 진입 경로와 순서


def test_entry_surface_is_recorded_on_the_chain(project):
    worker = esc.FakeWorker(esc.spec_chain(project, entry_surfaces=["jni", "network", "jni"]))
    run_escalate(project, worker)
    (recorded,) = project.store.list_chains()
    assert recorded.entry_surfaces == [EntrySurface.JNI, EntrySurface.NETWORK]


def test_an_unknown_entry_surface_is_rejected(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        ids = esc.setup_project(p)

        def respond(info, default):
            if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
                default["chains"] = [
                    esc.chain_draft([ids["header"], ids["alloc"]], entry_surfaces=["deep-link"])
                ]
            return default

        run_escalate(p, esc.FakeWorker(respond))
        rows = p.store.query("SELECT data FROM events WHERE kind = 'escalate_rejected'")
        assert rows and all("entry_surfaces" in json.loads(row["data"])["error"] for row in rows)
        assert p.store.list_chains() == []


def test_selected_surface_is_read_from_the_chain_not_guessed_from_the_attacker():
    net = chain("C-000001", [REMOTE], ["network"])
    trusted = chain("C-000002", [REMOTE], [])  # 신뢰 주체만이 값을 정한다
    old = chain("C-000003", [APP_LAYER], None)  # 진입 경로가 적히지 않은 체인
    both = chain("C-000004", [APP_LAYER], ["jni", "file-parse"])
    assert on_selected_surface(("network",), net) and on_selected_surface(("all",), net)
    assert not on_selected_surface(("jni",), net)  # 같은 전제여도 경로가 다르면 우선하지 않는다
    assert on_selected_surface(("ipc", "file-parse"), both)  # 하나라도 겹치면 된다
    assert not on_selected_surface(("all",), trusted)
    # 적힌 것이 없으면 공격자 전제로 어림하지 않는다.
    assert not on_selected_surface(("jni",), old) and not on_selected_surface(("all",), old)


def test_chains_on_the_selected_surface_are_traced_first(project):
    low_jni = chain("C-000001", [APP_LAYER], ["jni"], impact="낮음")
    high_trusted = chain("C-000002", [REMOTE], [], impact="치명")
    ranked = sorted([low_jni, high_trusted], key=lambda c: _focus_rank(project, c))
    assert [c.id for c in ranked] == ["C-000002", "C-000001"]  # 고르지 않으면 등급 순서이다
    select(project, "jni")
    ranked = sorted([low_jni, high_trusted], key=lambda c: _focus_rank(project, c))
    assert [c.id for c in ranked] == ["C-000001", "C-000002"]


def test_the_attacker_standing_comes_before_the_selected_surface(project):
    """SRF-17: 선택한 경로의 체인이어도 `그 밖의 공격자`이면 보고할 만한 공격자의 체인 뒤이다."""
    select(project, "jni")
    other = chain("C-000001", [APP_LAYER], ["jni"], attacker_standing=AttackerStanding.OTHER)
    reportable = chain(
        "C-000002", [REMOTE], ["network"], attacker_standing=AttackerStanding.REPORTABLE
    )
    ranked = sorted([other, reportable], key=lambda c: _focus_rank(project, c))
    assert [c.id for c in ranked] == ["C-000002", "C-000001"]


# ---------------------------------------------------------------- 기록과 보고서


def test_report_states_the_selection_each_stage_actually_ran_with(project):
    """지금의 설정값이 아니라, 실행 기록에 남은 선택을 적는다."""
    assert surfaces_line(project).startswith("- 우선 조사한 공격 표면: 모든 공격 표면.")
    start_run(project, None, None)  # 코드 검토, all
    start_run(project, None, None, escalate_prompt_version(), "S3")
    assert surfaces_used(project) == {"코드 검토": [("all",)], "취약점 키우기": [("all",)]}
    assert "실행마다 달랐다" not in surfaces_line(project)

    select(project, "jni", "network")
    assert "모든 공격 표면" in surfaces_line(project)  # 설정만 바꾸고 실행하지 않았다
    start_run(project, None, None, escalate_prompt_version(), "S3")
    line = surfaces_line(project)
    assert "실행마다 달랐다" in line and "코드 검토: 모든 공격 표면" in line
    assert "취약점 키우기: 모든 공격 표면 → " in line and ATTACK_SURFACES["network"] in line
    assert "다시 하지 않았다" in line and "범위 제한이 아니라" in line


def test_changing_the_selection_mid_stage_is_announced(project, capsys):
    _select_attack_surfaces(project, ["jni"], "S2")
    out = capsys.readouterr()
    assert "우선 공격 표면을 jni(으)로 저장했다" in out.out and out.err == ""
    assert load_config(project.directory).scope.attack_surfaces == ("jni",)

    project.queue.plan([WorkUnit(id="S2-000001", stage="S2", kind="chunk", payload={})])
    project.queue.complete(project.queue.claim("S2").id, lambda: None)
    _select_attack_surfaces(project, ["jni"], "S2")
    assert capsys.readouterr().err == ""  # 같은 값이면 알릴 것이 없다
    _select_attack_surfaces(project, ["network"], "S2")
    assert "이미 끝난 작업 1개는 앞선 선택(jni)으로 처리했다" in capsys.readouterr().err


def test_cli_refuses_a_wrong_selection_before_running(tmp_path):
    root = tmp_path / "projects"
    runner = CliRunner()
    assert runner.invoke(app, ["new", "demo", "--root", str(root)]).exit_code == 0
    toml = root / "demo" / CONFIG_FILENAME
    before = toml.read_text(encoding="utf-8")
    for command in ("review", "escalate"):
        result = runner.invoke(
            app, [command, "demo", "--attack-surface", "bogus", "--root", str(root)]
        )
        assert result.exit_code != 0 and "모르는 공격 표면이다: bogus" in result.output
        assert "validation error" not in result.output
    clash = runner.invoke(
        app, ["review", "demo", "--attack-surface", "jni", "--restart", "--root", str(root)]
    )
    assert clash.exit_code != 0 and "함께 쓸 수 없다" in clash.output
    assert toml.read_text(encoding="utf-8") == before
    with open_project(root, "demo") as p:
        select(p, "jni")
    status = runner.invoke(app, ["status", "demo", "--root", str(root)])
    assert "우선 공격 표면: jni" in status.output
