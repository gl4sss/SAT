"""우선 조사할 공격 표면의 선택 (SCP-15).

선택은 조사의 우선순위이다. 검토 범위를 줄이지 않고, 선별 평가에서 등급을 낮추는 근거가 되지
않으며, 체인에 적힌 진입 경로로 다시 추적할 순서를 정한다.
"""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

import test_escalate as esc
from sat.attack_surface import (
    ATTACK_SURFACES,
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
from sat.models.records import Chain, ChainStatus
from sat.orchestrator.queue import WorkUnit
from sat.project import create_project, open_project
from sat.report.facts import surfaces_line, surfaces_used
from sat.review.run import start_run

REMOTE = "원격 서버·콘텐츠 제공자"
LINK = "악성 링크·파일을 여는 사용자"


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        p.ids = esc.setup_project(p)
        yield p


def select(project, *surfaces: str) -> None:
    project.config = set_attack_surfaces(project.directory, surfaces)


def chain(chain_id: str, models: list[str], surfaces: list[str] | None, impact="높음") -> Chain:
    fields = esc.chain_draft(["F-000001"], impact=impact)
    fields.pop("replaces")
    fields.update(attacker_model=models, entry_surfaces=surfaces)
    return Chain(id=chain_id, status=ChainStatus.ESTABLISHED, **fields)


# ---------------------------------------------------------------- 설정


def test_selection_is_validated():
    assert Config().scope.attack_surfaces == ("all",)
    assert ScopeConfig(attack_surfaces=("deep-link", "push")).attack_surfaces == (
        "deep-link",
        "push",
    )
    for bad in ((), ("bogus",), ("all", "push"), ("push", "push")):
        with pytest.raises(ValueError):
            ScopeConfig(attack_surfaces=bad)
    assert expand(("all",)) == expand(("external",)) == frozenset(EntrySurface)
    assert expand(("push", "deep-link")) == {EntrySurface.PUSH, EntrySurface.DEEP_LINK}
    assert set(ATTACK_SURFACES) == {"all", "external", *[s.value for s in EntrySurface]}


def test_selection_is_saved_without_touching_the_rest_of_the_file(tmp_path):
    path = tmp_path / CONFIG_FILENAME
    path.write_text(
        '# 머리말\n[worker]\nconcurrency = 3  # 주석\nattack_surfaces = "남의 절"\n\n'
        '[scope]  # 범위\n# attack_surfaces = ["all"]\nexclude_patterns = [\n  "a",\n]\n'
        'attack_surfaces = [\n  "deep-link",\n  "push",\n]\nreview_code_kinds = ["java"]\n\n'
        "[report]\ngroup_chains = false\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):  # 다른 절의 같은 이름은 원래부터 잘못된 값이다
        load_config(tmp_path)
    text = path.read_text(encoding="utf-8").replace('attack_surfaces = "남의 절"\n', "")
    path.write_text(text, encoding="utf-8")
    assert load_config(tmp_path).scope.attack_surfaces == ("deep-link", "push")

    config = set_attack_surfaces(tmp_path, ("network",))
    assert config.scope.attack_surfaces == ("network",)
    assert config.worker.concurrency == 3 and config.scope.review_code_kinds == ("java",)
    assert config.report.group_chains is False and config.scope.exclude_patterns == ("a",)
    after = path.read_text(encoding="utf-8")
    assert after == text.replace(
        'attack_surfaces = [\n  "deep-link",\n  "push",\n]\n', 'attack_surfaces = ["network"]\n'
    )  # 여러 줄에 걸친 값을 통째로 바꾸고, 주석과 다른 줄은 그대로 둔다
    assert not (tmp_path / (CONFIG_FILENAME + ".tmp")).exists()


def test_selection_can_be_saved_into_a_bare_or_missing_file(tmp_path):
    path = tmp_path / CONFIG_FILENAME
    assert set_attack_surfaces(tmp_path, ("push",)).scope.attack_surfaces == ("push",)
    assert path.read_text(encoding="utf-8") == default_config_toml().replace(
        'attack_surfaces = ["all"]', 'attack_surfaces = ["push"]'
    )  # 파일이 없으면 기본 설정에서 시작한다
    path.write_text("[worker]\nconcurrency = 1", encoding="utf-8")  # 끝에 줄바꿈도 없다
    config = set_attack_surfaces(tmp_path, ("web-content", "push"))
    assert (
        config.scope.attack_surfaces == ("web-content", "push") and config.worker.concurrency == 1
    )
    assert path.read_text(encoding="utf-8") == (
        '[worker]\nconcurrency = 1\n\n[scope]\nattack_surfaces = ["web-content", "push"]\n'
    )


def test_a_wrong_selection_changes_nothing_and_says_why(tmp_path):
    path = tmp_path / CONFIG_FILENAME
    path.write_text(default_config_toml(), encoding="utf-8")
    for bad, reason in ((("bogus",), "모르는 공격 표면이다: bogus"), (("all", "push"), "all은")):
        with pytest.raises(ConfigError) as error:
            set_attack_surfaces(tmp_path, bad)
        message = str(error.value)
        assert reason in message
        assert "validation error" not in message and "input_value" not in message
    assert path.read_text(encoding="utf-8") == default_config_toml()


# ---------------------------------------------------------------- 워커에게 주는 지침


def test_focus_is_a_priority_not_a_scope_cut():
    text = focus_text(("deep-link", "web-content"))
    assert "`deep-link`" in text and "`web-content`" in text
    assert "범위 제외 규칙이 아니다" in text and "모두 처리하고" in text
    # 앱에 든 값을 읽는 공격자의 재료(비밀값, 인증 요청)를 뒤로 미루지 않는다.
    assert "앱을 뜯어" not in text and "평소와 같은 기준으로 기록한다" in text
    # 제작사의 서버만이 정하는 값은 외부 입력이 아니다.
    assert "제작사 자신뿐인 서버 응답이나 웹 페이지는 외부 입력으로 보지 않는다" in text
    assert "검증 가설로 남긴다" not in text  # 검토 출력에 없는 칸을 가리키지 않는다
    assert "특정 경로를 우선하지 않는다" in focus_text(("all",))


def test_selection_never_lowers_a_triage_grade(project):
    """선별 평가는 발견을 걸러낸다. 선택이 등급을 낮추는 근거가 되면 범위 제외가 된다."""
    payload = {"finding_ids": list(project.ids.values())}
    assert "선택한 공격 표면" not in build_triage_prompt(project, payload)
    assert triage_focus_text(("all",)) == ""
    select(project, "push")
    prompt = build_triage_prompt(project, payload)
    assert "## 선택한 공격 표면" in prompt and "`push`" in prompt
    assert "등급은 이 선택과 무관하게" in prompt
    assert "등급을 낮추거나 `chainable`을 false로 적지 않는다" in prompt
    assert "조사 시간을 먼저 쓴다" not in prompt  # 검토·체인용 지침을 그대로 쓰지 않는다
    assert "\n\n\n\n" not in prompt


def test_chain_prompt_asks_for_the_entry_surface(project):
    select(project, "deep-link")
    (unit, *_) = plan_base(project)
    prompt = build_escalate_prompt(project, project.queue.get(unit).payload)
    assert entry_guide() in prompt and focus_text(("deep-link",)) in prompt
    for surface in EntrySurface:
        assert f"| `{surface.value}` |" in prompt
    assert "제작사의 서버만이 값을 정하는 체인도 빈 목록으로 둔다" in prompt
    before = escalate_prompt_version()
    select(project, "all")
    assert escalate_prompt_version() == before  # 판본은 문구의 것이고, 선택은 실행 기록에 남는다


# ---------------------------------------------------------------- 체인의 진입 경로와 순서


def test_entry_surface_is_recorded_on_the_chain(project):
    worker = esc.FakeWorker(esc.spec_chain(project, entry_surfaces=["deep-link", "deep-link"]))
    run_escalate(project, worker)
    (recorded,) = project.store.list_chains()
    assert recorded.entry_surfaces == [EntrySurface.DEEP_LINK]


def test_an_unknown_entry_surface_is_rejected(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        ids = esc.setup_project(p)

        def respond(info, default):
            if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
                default["chains"] = [
                    esc.chain_draft([ids["link"], ids["host"]], entry_surfaces=["sms"])
                ]
            return default

        run_escalate(p, esc.FakeWorker(respond))
        rows = p.store.query("SELECT data FROM events WHERE kind = 'escalate_rejected'")
        assert rows and all("entry_surfaces" in json.loads(row["data"])["error"] for row in rows)
        assert p.store.list_chains() == []


def test_selected_surface_is_read_from_the_chain_not_guessed_from_the_attacker():
    web = chain("C-000001", [REMOTE], ["web-content"])
    vendor = chain("C-000002", [REMOTE], [])  # 제작사의 서버만이 값을 정한다
    old = chain("C-000003", [REMOTE], None)  # 진입 경로를 적기 전에 만든 체인
    link = chain("C-000004", [LINK], ["deep-link"])
    assert on_selected_surface(("web-content",), web)
    assert not on_selected_surface(("push",), web)  # 같은 전제여도 경로가 다르면 우선하지 않는다
    assert not on_selected_surface(("external",), vendor)
    assert on_selected_surface(("external",), web) and on_selected_surface(("external",), link)
    # 적힌 것이 없으면 공격자 전제로 어림한다.
    assert on_selected_surface(("push",), old) and not on_selected_surface(("deep-link",), old)


def test_chains_on_the_selected_surface_are_traced_first(project):
    low_link = chain("C-000001", [LINK], ["deep-link"], impact="낮음")
    high_vendor = chain("C-000002", [REMOTE], [], impact="치명")
    ranked = sorted([low_link, high_vendor], key=lambda c: _focus_rank(project, c))
    assert [c.id for c in ranked] == ["C-000002", "C-000001"]  # 고르지 않으면 등급 순서이다
    select(project, "deep-link")
    ranked = sorted([low_link, high_vendor], key=lambda c: _focus_rank(project, c))
    assert [c.id for c in ranked] == ["C-000001", "C-000002"]


# ---------------------------------------------------------------- 기록과 보고서


def test_report_states_the_selection_each_stage_actually_ran_with(project):
    """지금의 설정값이 아니라, 실행 기록에 남은 선택을 적는다."""
    assert surfaces_line(project).startswith("- 우선 조사한 공격 표면: 모든 공격 표면.")
    start_run(project, None, None)  # 코드 검토, all
    start_run(project, None, None, escalate_prompt_version(), "S3")
    assert surfaces_used(project) == {"코드 검토": [("all",)], "취약점 키우기": [("all",)]}
    assert "실행마다 달랐다" not in surfaces_line(project)

    select(project, "deep-link", "push")
    assert "모든 공격 표면" in surfaces_line(project)  # 설정만 바꾸고 실행하지 않았다
    start_run(project, None, None, escalate_prompt_version(), "S3")
    line = surfaces_line(project)
    assert "실행마다 달랐다" in line and "코드 검토: 모든 공격 표면" in line
    assert "취약점 키우기: 모든 공격 표면 → " in line and ATTACK_SURFACES["push"] in line
    assert "다시 하지 않았다" in line and "범위 제한이 아니라" in line


def test_changing_the_selection_mid_stage_is_announced(project, capsys):
    _select_attack_surfaces(project, ["deep-link"], "S2")
    out = capsys.readouterr()
    assert "우선 공격 표면을 deep-link(으)로 저장했다" in out.out and out.err == ""
    assert load_config(project.directory).scope.attack_surfaces == ("deep-link",)

    project.queue.plan([WorkUnit(id="S2-000001", stage="S2", kind="chunk", payload={})])
    project.queue.complete(project.queue.claim("S2").id, lambda: None)
    _select_attack_surfaces(project, ["deep-link"], "S2")
    assert capsys.readouterr().err == ""  # 같은 값이면 알릴 것이 없다
    _select_attack_surfaces(project, ["push"], "S2")
    assert "이미 끝난 작업 1개는 앞선 선택(deep-link)으로 처리했다" in capsys.readouterr().err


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
        app, ["review", "demo", "--attack-surface", "push", "--restart", "--root", str(root)]
    )
    assert clash.exit_code != 0 and "함께 쓸 수 없다" in clash.output
    assert toml.read_text(encoding="utf-8") == before
    with open_project(root, "demo") as p:
        select(p, "push")
    status = runner.invoke(app, ["status", "demo", "--root", str(root)])
    assert "우선 공격 표면: push" in status.output
