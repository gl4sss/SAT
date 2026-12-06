"""같은 취약점을 다루는 체인의 묶기 (RPT-11)."""

from __future__ import annotations

import json

import pytest

import test_escalate as esc
import test_report as rep
from sat.config import CONFIG_FILENAME
from sat.escalate.prompt import KIND_BUNDLE
from sat.escalate.run import run_escalate
from sat.project import create_project, open_project
from sat.report.facts import CHAINS_MD, META_GROUPS, report_chains, vuln_facts
from sat.report.group import build_group_prompt, validate_groups
from sat.report.prompt import KIND_SUMMARY, KIND_VULN
from sat.report.run import run_report

FIRST, SECOND, APART = "C-000001", "C-000002", "C-000003"


def make_project(root, config: str = ""):
    """체인 셋이 `확정(정적)`으로 성립한 프로젝트.

    앞의 둘은 고리 둘을 함께 쓰지만 서로를 포함하지 않고, 셋째는 고리를 함께 쓰지 않는다.
    """
    with create_project(root, "demo") as p:
        text = "[worker]\nconcurrency = 1\n" + config
        (p.directory / CONFIG_FILENAME).write_text(text, encoding="utf-8")
    project = open_project(root, "demo")
    p = project.__enter__()
    ids = p.ids = esc.setup_project(p)
    confirmed = {"likelihood": "확정(정적)", "repro_draft": rep.REPRO}

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [
                esc.chain_draft([ids["link"], ids["host"], ids["bridge"]], **confirmed),
                esc.chain_draft([ids["link"], ids["host"], ids["shared"]], **confirmed),
            ]
        if info["kind"] == KIND_BUNDLE and ids["orphan"] in info["assess"]:
            default["chains"] = [esc.chain_draft([ids["orphan"]], **confirmed)]
        return default

    run_escalate(p, esc.FakeWorker(respond))
    assert [c.id for c in report_chains(p)] == [FIRST, SECOND, APART]
    return project, p


@pytest.fixture
def project(tmp_path):
    handle, p = make_project(tmp_path / "projects")
    yield p
    handle.__exit__(None, None, None)


def grouping(*groups):
    def respond(info, output):
        if info["kind"] == "group":
            return {
                "groups": [{"chain_ids": list(ids), "reason": "같은 원인이다."} for ids in groups]
            }
        return output

    return respond


def test_groups_must_cover_every_chain_once(project):
    chains = report_chains(project)

    def check(*groups):
        return validate_groups(chains, grouping(*groups)({"kind": "group"}, None))

    good = check([SECOND, FIRST], [APART])
    assert good.ok and good.groups == [[FIRST, SECOND], [APART]]
    assert "어느 묶음에도 넣지 않은 체인" in check([FIRST, SECOND]).error
    assert "두 번 적었다" in check([FIRST, SECOND], [SECOND, APART]).error
    assert "자료에 없는 체인" in check([FIRST, SECOND], [APART, "C-000099"]).error
    # 고리를 함께 쓰지 않는 체인은 묶을 수 없다.
    assert "고리를 함께 쓰지 않는" in check([FIRST, APART], [SECOND]).error
    assert "형식에 맞지 않는다" in validate_groups(chains, {"groups": []}).error


def test_group_prompt_carries_the_chains_and_the_rule(project):
    prompt = build_group_prompt(project, report_chains(project), feedback="체인을 두 번 적었다")
    assert "취약점 단위로 묶는다" in prompt and "체인 3건이다" in prompt
    for chain_id in (FIRST, SECOND, APART):
        assert f"### {chain_id} |" in prompt
    assert project.ids["bridge"] in prompt and "Bridge.java" in prompt
    assert "고리를 하나도 함께 쓰지 않는 체인은 같은 묶음에 넣지 않는다" in prompt
    assert "앞서 낸 결과가 불합격한 사유" in prompt and "체인을 두 번 적었다" in prompt


def test_chains_of_one_vulnerability_share_one_report(project):
    worker = rep.ReportWorker(grouping([FIRST, SECOND], [APART]))
    summary = run_report(project, worker)
    assert summary.status == "완료" and summary.stage == "DONE"
    assert worker.kinds() == ["group", KIND_SUMMARY, KIND_VULN, KIND_VULN]
    assert worker.calls[0]["kind"] == "group"  # 묶은 뒤에 보고서를 쓴다
    files = rep.reports(project)
    assert f"vuln-{FIRST}.md" in files and f"vuln-{APART}.md" in files
    assert f"vuln-{SECOND}.md" not in files
    # 묶인 체인은 대표의 자료에 실리고, 보고서에 그 ID가 나와야 한다.
    facts = vuln_facts(project, project.store.get_chain(FIRST), "2026-11-23")
    assert "[같은 취약점으로 묶인 체인]" in facts.text() and SECOND in facts.required_ids
    assert SECOND in files[f"vuln-{FIRST}.md"]
    assert files[CHAINS_MD].count(f"`vuln-{FIRST}.md`") == 2
    stored = project.store.get_meta(META_GROUPS)
    assert stored["groups"] == [[FIRST, SECOND], [APART]] and stored["reasons"][0]
    row = project.store.conn.execute(
        "SELECT data FROM events WHERE kind = 'chains_grouped'"
    ).fetchone()
    assert json.loads(row["data"])["merged"] == [[FIRST, SECOND]]


def test_failed_grouping_falls_back_to_one_report_per_chain(project):
    """묶기가 거듭 불합격하면 묶지 않고 체인마다 쓴다. 단계를 막지 않는다."""
    worker = rep.ReportWorker(grouping([FIRST, APART], [SECOND]))
    summary = run_report(project, worker)
    assert summary.status == "완료" and summary.stage == "DONE"
    assert worker.kinds().count("group") == 3 and worker.kinds().count(KIND_VULN) == 3
    assert "고리를 함께 쓰지 않는" in worker.calls[1]["prompt"]  # 사유를 알려 다시 묶게 한다
    assert project.requests.pending() == []
    row = project.store.conn.execute(
        "SELECT COUNT(*) AS n FROM events WHERE kind = 'chain_grouping_skipped'"
    ).fetchone()
    assert row["n"] == 1


def test_grouping_can_be_turned_off(tmp_path):
    handle, p = make_project(tmp_path / "projects", "[report]\ngroup_chains = false\n")
    try:
        worker = rep.ReportWorker()
        assert run_report(p, worker).stage == "DONE"
        assert "group" not in worker.kinds() and worker.kinds().count(KIND_VULN) == 3
    finally:
        handle.__exit__(None, None, None)


def test_interrupted_run_does_not_group_again(project):
    """OPS-01: 묶은 결과는 남고, 다시 실행하면 보고서부터 이어서 쓴다."""
    worker = rep.ReportWorker(grouping([FIRST, SECOND], [APART]))
    first = run_report(project, worker, should_stop=lambda: len(worker.calls) >= 1)
    assert first.status == "일시 정지" and worker.kinds() == ["group"]
    second = run_report(project, worker)
    assert second.stage == "DONE" and worker.kinds().count("group") == 1
