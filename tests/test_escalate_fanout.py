"""3단계의 작업이 불어나지 않게 하는 규칙 (ESC-07 ~ ESC-09, RPT-02).

실제 앱으로 돌려 보니 확대한 체인을 다시 확대하고, 겹치는 체인마다 같은 곳을 다시 찾아
작업과 체인이 라운드마다 불어났다. 여기서는 그것을 막는 규칙을 확인한다.
"""

from __future__ import annotations

import json

import pytest

import test_escalate as esc
import test_report as rep
from sat.config import CONFIG_FILENAME
from sat.escalate import overlap
from sat.escalate.prompt import CRITERIA, KIND_BUNDLE, KIND_ESCALATE, KIND_MISSING, TASKS
from sat.escalate.run import REASON_ROUND_CAP, run_escalate
from sat.models.records import Chain, ChainStatus
from sat.project import create_project, open_project
from sat.report.facts import CHAINS_MD, report_chains, summary_facts, vuln_facts
from sat.report.run import run_report
from sat.review.run import META_USAGE
from sat.worker.codex import Usage, WorkerResult

ATTEMPT = {"direction": "원격에서", "result": "실패", "failure_reason": "링크를 열어야 한다"}


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        p.ids = esc.setup_project(p)
        yield p


@pytest.fixture
def serial(tmp_path):
    """작업을 하나씩 차례로 처리하는 프로젝트. 체인이 등록되는 순서가 정해진다."""
    root = tmp_path / "serial"
    with create_project(root, "demo") as p:
        (p.directory / CONFIG_FILENAME).write_text("[worker]\nconcurrency = 1\n", encoding="utf-8")
    with open_project(root, "demo") as p:
        p.ids = esc.setup_project(p)
        yield p


def chain(chain_id: str, links: list[str], likelihood="유력", impact="높음") -> Chain:
    fields = esc.chain_draft(links, likelihood=likelihood, impact=impact)
    fields.pop("replaces")
    return Chain(id=chain_id, status=ChainStatus.ESTABLISHED, **fields)


def missing_link(index: int | None, name: str = "Sync") -> dict:
    return {
        "chain_index": index,
        "precondition": "p",
        "capability": "c",
        "searched": "s",
        "next_locations": [{"bundle_path": esc.path_of(name), "line_start": 3, "line_end": 5}],
    }


# ---------------------------------------------------------------- 겹침 판정


def test_a_chain_inside_another_is_covered():
    whole = chain("C-000001", ["F-000001", "F-000002", "F-000003"])
    part = chain("C-000002", ["F-000002", "F-000001"])
    stronger = chain("C-000003", ["F-000001"], impact="치명")
    apart = chain("C-000004", ["F-000009"])
    assert overlap.dominates(whole, part) and not overlap.dominates(part, whole)
    # 고리가 모두 들어 있어도 등급이 더 높으면 덮이지 않는다.
    assert not overlap.dominates(whole, stronger)
    kept, covered = overlap.split_covered([apart, part, stronger, whole])
    assert [c.id for c in kept] == ["C-000001", "C-000003", "C-000004"]
    assert [c.id for c in covered["C-000001"]] == ["C-000002"]


def test_identical_chains_keep_the_first_one():
    first = chain("C-000001", ["F-000001", "F-000002"])
    second = chain("C-000002", ["F-000002", "F-000001"])
    kept, covered = overlap.split_covered([second, first])
    assert [c.id for c in kept] == ["C-000001"] and covered["C-000001"][0].id == "C-000002"


def test_related_means_half_of_the_smaller_chain():
    assert overlap.related(frozenset("ab"), frozenset("bcd"))
    assert not overlap.related(frozenset("abc"), frozenset("cdef"))
    assert not overlap.related(frozenset(), frozenset("a"))


# ---------------------------------------------------------------- 반영


def test_a_part_of_an_established_chain_is_not_registered_again(project):
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [
                esc.chain_draft([ids["link"], ids["host"], ids["bridge"]]),
                esc.chain_draft([ids["host"], ids["link"]], impact="중간"),  # 앞 체인의 일부
                esc.chain_draft([ids["host"]], impact="치명"),  # 등급이 더 높아 따로 둔다
            ]
        return default

    run_escalate(project, esc.FakeWorker(respond))
    chains = project.store.list_chains()
    assert [len(c.links) for c in chains] == [3, 1]
    record = json.loads(
        project.store.scalar("SELECT data FROM escalations WHERE work_unit_id = 'S3-000001'")
    )
    assert record["merged_chain_ids"] == ["C-000001"]


def test_escalation_does_not_break_an_established_chain(project):
    """영향 확대가 고리가 모자란 확대안을 내도 대상 체인은 성립한 채로 남는다."""
    ids = project.ids
    spec = [ids["link"], ids["host"], ids["bridge"]]

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [esc.chain_draft(spec)]
        if info["kind"] == KIND_ESCALATE:
            default["chains"] = [
                esc.chain_draft(
                    [*spec, ids["shared"]],
                    replaces=info["chain_id"],
                    impact="치명",
                    escalation_attempts=[ATTEMPT],
                )
            ]
            default["missing_links"] = [missing_link(0)]
        return default

    worker = esc.FakeWorker(respond)
    run_escalate(project, worker)
    target, proposal = project.store.list_chains()
    assert target.status is ChainStatus.ESTABLISHED and len(target.links) == 3
    assert target.escalation_attempts[0].failure_reason == ATTEMPT["failure_reason"]
    assert proposal.status is ChainStatus.NOT_ESTABLISHED and len(proposal.links) == 4
    # 확대 작업이 낸 빠진 고리와 체인은 다음 탐색의 출발점이 아니다.
    assert worker.kinds() == [KIND_BUNDLE] * 3 + [KIND_ESCALATE]


def test_a_chain_graded_low_is_not_established(project):
    """빠진 고리가 없어도 방어 코드를 확인했거나 도달 경로를 확인하지 못한 체인은 성립이 아니다."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [
                esc.chain_draft([ids["link"], ids["host"]], likelihood="낮음"),
                esc.chain_draft([ids["bridge"]], likelihood="가능"),
            ]
        return default

    worker = esc.FakeWorker(respond)
    run_escalate(project, worker)
    chains = project.store.list_chains()
    assert [c.status for c in chains] == [ChainStatus.NOT_ESTABLISHED] * 2
    assert "`낮음`" in chains[0].status_reason and not chains[0].missing_links
    assert KIND_ESCALATE not in worker.kinds()


# ---------------------------------------------------------------- 다음 라운드의 계획


def test_chains_made_by_escalation_are_not_escalated_again(project):
    ids = project.ids
    spec = [ids["link"], ids["host"], ids["bridge"]]

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [esc.chain_draft(spec)]
        if info["kind"] == KIND_ESCALATE:
            default["chains"] = [
                esc.chain_draft(spec, replaces=info["chain_id"], escalation_attempts=[ATTEMPT]),
                esc.chain_draft([*spec, ids["shared"]], impact="치명"),  # 결합해 새로 만든 체인
            ]
        return default

    worker = esc.FakeWorker(respond)
    summary = run_escalate(project, worker)
    assert len(project.store.list_chains()) == 2
    assert worker.kinds().count(KIND_ESCALATE) == 1
    assert summary.stage == "S4"


def test_covered_chains_are_not_escalated(serial):
    """다른 성립 체인에 덮이는 체인은 따로 확대하지 않는다."""
    project = serial
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [esc.chain_draft([ids["link"], ids["host"]], impact="중간")]
        if info["kind"] == KIND_BUNDLE and ids["orphan"] in info["assess"]:
            default["chains"] = [
                esc.chain_draft([ids["link"], ids["host"], ids["orphan"]], impact="높음")
            ]
        return default

    worker = esc.FakeWorker(respond)
    run_escalate(project, worker)
    targets = [call["chain_id"] for call in worker.calls if call["kind"] == KIND_ESCALATE]
    assert len(project.store.list_chains()) == 2 and targets == ["C-000002"]


def test_escalations_are_capped_per_round(tmp_path):
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        text = "[worker]\nconcurrency = 1\n[escalate]\nescalate_max_per_round = 1\n"
        (p.directory / CONFIG_FILENAME).write_text(text, encoding="utf-8")
    with open_project(root, "demo") as p:
        ids = esc.setup_project(p)

        def respond(info, default):
            if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
                default["chains"] = [esc.chain_draft([ids["link"], ids["host"]], impact="중간")]
            if info["kind"] == KIND_BUNDLE and ids["orphan"] in info["assess"]:
                default["chains"] = [esc.chain_draft([ids["orphan"]], impact="높음")]
            return default

        worker = esc.FakeWorker(respond)
        run_escalate(p, worker)
        targets = [call["chain_id"] for call in worker.calls if call["kind"] == KIND_ESCALATE]
        assert targets == ["C-000002"]  # 등급이 높은 체인을 고른다
        row = p.store.conn.execute(
            "SELECT data FROM events WHERE kind = 'escalate_skipped' ORDER BY id DESC"
        ).fetchone()
        skipped = json.loads(row["data"])
        assert skipped["reason"] == REASON_ROUND_CAP and skipped["chains"] == ["C-000001"]


def test_missing_links_of_overlapping_chains_are_searched_once(project):
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [
                esc.chain_draft([ids["link"], ids["host"]], likelihood="가능"),
                esc.chain_draft([ids["link"], ids["host"], ids["shared"]], likelihood="가능"),
                esc.chain_draft([ids["bridge"]], likelihood="낮음"),
            ]
            default["missing_links"] = [missing_link(0), missing_link(1), missing_link(2)]
        return default

    worker = esc.FakeWorker(respond)
    run_escalate(project, worker)
    searches = [call for call in worker.calls if call["kind"] == KIND_MISSING]
    # 겹치는 두 체인은 같은 곳을 한 번만 찾고, 발생 가능성이 낮은 체인은 찾지 않는다.
    assert len(searches) == 1 and searches[0]["chain_id"] == "C-000002"
    assert len(project.store.list_chains()) == 3


def test_missing_searches_are_capped_per_round(tmp_path):
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        text = "[worker]\nconcurrency = 1\n[escalate]\nmissing_max_per_round = 1\n"
        (p.directory / CONFIG_FILENAME).write_text(text, encoding="utf-8")
    with open_project(root, "demo") as p:
        ids = esc.setup_project(p)

        def respond(info, default):
            if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
                default["chains"] = [
                    esc.chain_draft([ids["link"]], likelihood="가능", impact="낮음"),
                    esc.chain_draft([ids["bridge"]], likelihood="가능", impact="높음"),
                ]
                default["missing_links"] = [missing_link(0), missing_link(1, "Orphan")]
            return default

        worker = esc.FakeWorker(respond)
        run_escalate(p, worker)
        searches = [call["chain_id"] for call in worker.calls if call["kind"] == KIND_MISSING]
        assert searches == ["C-000002"]


# ---------------------------------------------------------------- 프롬프트와 사용량


def test_prompt_states_what_each_attacker_can_do():
    """공격자 전제가 가진 능력을 빠진 고리로 적어 체인이 성립하지 못하는 일을 막는다."""
    assert "### 공격자 전제가 기본으로 가진 능력" in CRITERIA
    assert "패키지 이름, 메타데이터, 컴포넌트, 코드를 마음대로 정한 앱을" in CRITERIA
    assert "`missing_links`는 앱의 코드 안에서 찾아야 하는 프리미티브에만 쓴다" in CRITERIA
    assert "다른 체인의 일부인 것" in CRITERIA
    assert "`missing_links`는 비운다" in TASKS[KIND_ESCALATE]


def test_stage_runs_with_and_records_its_reasoning_effort(project):
    """WRK-09, OPS-04: 이 단계의 강도로 호출하고, 실행 기록에 그 강도를 남긴다."""

    class Staged(esc.FakeWorker):
        bound: list[str] = []

        def for_stage(self, stage):
            self.bound.append(stage)
            return self

    worker = Staged()
    run_escalate(project, worker)
    assert worker.bound == ["S3-triage", "S3"]  # 선별 평가용과 이 단계용
    row = project.store.conn.execute("SELECT data FROM runs ORDER BY created_at DESC").fetchone()
    assert json.loads(row["data"])["reasoning_effort"] == "xhigh"


def test_cached_input_tokens_are_counted(project):
    class Cached(esc.FakeWorker):
        def call(self, prompt, schema, *, web_search="disabled", cwd=None):
            result = super().call(prompt, schema, web_search=web_search, cwd=cwd)
            usage = Usage(input_tokens=1000, cached_input_tokens=800, output_tokens=100)
            return WorkerResult(
                ok=result.ok,
                output=result.output,
                session_id=result.session_id,
                usage=usage,
                seconds=result.seconds,
            )

    worker = Cached()
    run_escalate(project, worker)
    totals = project.store.get_meta(META_USAGE)
    assert totals["cached_input_tokens"] == totals["input_tokens"] * 0.8 > 0


# ---------------------------------------------------------------- 보고서


def test_covered_chains_share_one_report(serial):
    """RPT-02: 다른 체인에 덮이는 체인은 따로 보고서를 쓰지 않는다."""
    project = serial
    ids = project.ids
    spec = [ids["link"], ids["host"], ids["bridge"]]

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [
                esc.chain_draft([ids["link"], ids["host"]], likelihood="확정(정적)", **REPRO)
            ]
        if info["kind"] == KIND_BUNDLE and ids["orphan"] in info["assess"]:
            default["chains"] = [esc.chain_draft(spec, likelihood="확정(정적)", **REPRO)]
        return default

    run_escalate(project, esc.FakeWorker(respond))
    assert len(project.store.list_chains()) == 2
    assert [c.id for c in report_chains(project)] == ["C-000002"]
    facts = vuln_facts(project, project.store.get_chain("C-000002"), "2026-11-23")
    assert "[이 보고서가 함께 다루는 체인]" in facts.text() and "- C-000001 |" in facts.text()
    summary = summary_facts(project, "2026-11-23")
    assert summary.numbers["따로 취약점 보고서를 쓴 체인 수"] == 1
    assert summary.numbers["아래에 내용을 실은 성립한 체인 수"] == 1
    assert "C-000001" not in summary.required_ids and "C-000002" in summary.required_ids

    result = run_report(project, rep.ReportWorker())
    assert result.stage == "DONE"
    files = rep.reports(project)
    assert "vuln-C-000002.md" in files and "vuln-C-000001.md" not in files
    listing = files[CHAINS_MD]
    assert "| C-000001 | 성립 | 확정(정적) |" in listing
    assert listing.count("`vuln-C-000002.md`") == 2  # 두 체인 모두 같은 보고서를 가리킨다


REPRO = {"repro_draft": rep.REPRO}


# ---------------------------------------------------------------- 큰 앱의 묶음


def test_reach_stops_at_the_depth_limit():
    """생성자 규칙이 꼬리를 물면 어디서 출발해도 앱 전체에 닿는다. 걸음 수에 상한을 둔다."""
    from sat.escalate.bundles import reachable

    edges = {"a": {"b"}, "b": {"c"}, "c": {"d"}, "d": {"e"}}
    made = {"b": ["x"], "x": ["y"]}  # 생성자에 닿으면 그 클래스의 메서드로 넘어간다
    assert reachable(["a"], edges, made) == {"a", "b", "c", "d", "e", "x", "y"}
    assert reachable(["a"], edges, made, depth=1) == {"a", "b"}
    assert reachable(["a"], edges, made, depth=2) == {"a", "b", "c", "x"}
    assert reachable(["a"], edges, made, depth=3) == {"a", "b", "c", "d", "x", "y"}


def test_small_entry_bundles_are_packed_into_one_job():
    from sat.escalate.bundles import Bundle, pack_small

    bundles = [
        Bundle("entry:F-000001", "진입점 F-000001", ("F-000001", "F-000002")),
        Bundle("entry:F-000003", "진입점 F-000003", ("F-000003",)),
        Bundle("entry:F-000004", "진입점 F-000004", ("F-000004", "F-000002")),
        Bundle("entry:F-000005", "진입점 F-000005", ("F-000005", "F-000006", "F-000007")),
        Bundle("entry:F-000008", "진입점 F-000008", ("F-000008",)),
    ]
    packed = pack_small(bundles, 4)
    assert [b.key for b in packed] == ["entry:F-000001+2", "entry:F-000005+1"]
    assert packed[0].finding_ids == ("F-000001", "F-000002", "F-000003", "F-000004")
    assert "외 진입점 2개" in packed[0].label
    everything = {fid for b in bundles for fid in b.finding_ids}
    assert {fid for b in packed for fid in b.finding_ids} == everything  # 빠지는 발견이 없다
    assert pack_small(bundles[:1], 4) == bundles[:1]


def test_entry_bundles_do_not_repeat_each_others_findings(project):
    """진입점이 많은 앱에서 같은 발견이 진입점 묶음마다 실리지 않게 한다."""
    from sat.models.records import FindingKind

    first = esc.add_finding(project, 8, 3, kind=FindingKind.ENTRY, pre=None)
    second = esc.add_finding(project, 8, 3, kind=FindingKind.ENTRY, pre=None)
    bundles = [b for b in esc.build_bundles(project) if b.key.startswith("entry:")]
    members = [fid for b in bundles for fid in b.finding_ids]
    assert sorted(members) == sorted({first, second, project.ids["orphan"]})  # 한 번씩만
    assert len(bundles) == 1  # 둘째 진입점의 묶음은 첫 묶음에 모두 들어 있어 따로 두지 않는다


def test_pending_bundles_of_an_older_scheme_are_planned_again(serial):
    """묶는 방식이 바뀌면, 앞선 방식으로 계획해 두고 아직 하지 않은 작업을 닫고 다시 계획한다."""
    from sat.escalate.bundles import BUNDLE_SCHEME
    from sat.escalate.run import plan_base
    from sat.orchestrator.queue import WorkUnit

    project = serial
    stale = {
        "kind": KIND_BUNDLE,
        "bundle": "component:a.Main#old/7",
        "label": "예전 방식의 묶음",
        "finding_ids": [project.ids["link"], project.ids["host"]],
        "bridge_ids": [],
        "assess_ids": [project.ids["link"]],
        "candidates": [],
        "context_unit_ids": [],
    }
    project.queue.plan([WorkUnit(id="S3-000001", stage="S3", kind=KIND_BUNDLE, payload=stale)])
    planned = plan_base(project)
    assert project.queue.get("S3-000001").state == "retired"
    payloads = [project.queue.get(wu).payload for wu in planned]
    assert {p["scheme"] for p in payloads} == {BUNDLE_SCHEME}
    assert project.ids["link"] in {fid for p in payloads for fid in p["assess_ids"]}
    assert plan_base(project) == []  # 다시 불러도 같은 일을 또 계획하지 않는다


def test_a_new_finding_from_this_stage_does_not_replan_the_bundles(tmp_path):
    """이 단계에서 찾은 발견이 묶음의 경계를 밀어도, 이미 계획한 묶음을 다시 계획하지 않는다."""
    from sat.escalate.run import plan_base

    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        text = "[escalate]\nbundle_max_findings = 2\n"
        (p.directory / CONFIG_FILENAME).write_text(text, encoding="utf-8")
    with open_project(root, "demo") as p:
        esc.setup_project(p)
        first = plan_base(p)
        assert first
        # 워커가 경로를 따라가다 찾은 발견. 부실 코드라면 그 작업이 단독 평가도 함께 낸다.
        esc.add_finding(p, 3, 6, stage="S3", kind=esc.FindingKind.IMPACT, cap=None)
        assert plan_base(p) == []
        states = {p.queue.get(wu).state for wu in first}
        assert states == {"pending"}


# ---------------------------------------------------------------- 선별 평가 (ESC-22)


def triage_project(root, extra: str = ""):
    """선별 평가를 켠 프로젝트. 작업을 하나씩 차례로 처리한다."""
    with create_project(root, "demo") as p:
        text = f'[worker]\nconcurrency = 1\n[escalate]\ntriage = "on"\n{extra}'
        (p.directory / CONFIG_FILENAME).write_text(text, encoding="utf-8")
    handle = open_project(root, "demo")
    p = handle.__enter__()
    p.ids = esc.setup_project(p)
    return handle, p


def triage_answer(default: dict, grades: dict[str, tuple[str, str, bool]]) -> dict:
    for item in default["assessments"]:
        if item["finding_id"] in grades:
            likelihood, impact, chainable = grades[item["finding_id"]]
            item.update(esc.grade(likelihood, impact), chainable=chainable)
    return default


def test_selection_keeps_what_can_feed_a_chain():
    """영향 등급만으로 거르지 않는다. 이어 붙일 재료는 영향이 낮아도 남긴다."""
    from sat.escalate.overlap import IMPACT_ORDER
    from sat.escalate.triage import keeps
    from sat.models.records import Assessment, Impact

    def judge(likelihood: str, impact: str, chainable: bool) -> bool:
        assessment = Assessment(
            finding_id="F-000001",
            origin={"stage": "S3", "run_id": "run-1"},
            triage=True,
            chainable=chainable,
            **esc.grade(likelihood, impact),
        )
        return keeps(assessment, IMPACT_ORDER[Impact.MEDIUM])[0]

    assert judge("가능", "중간", False) and judge("유력", "높음", False)
    assert judge("가능", "낮음", True)  # 영향은 낮지만 다른 발견과 이어진다
    assert not judge("가능", "낮음", False)
    assert not judge("낮음", "높음", True)  # 기록에 방어 코드가 있다


def test_triage_answer_must_cover_every_record_once():
    from sat.escalate.triage import validate_triage

    payload = {"finding_ids": ["F-000001", "F-000002"]}

    def item(fid: str, likelihood: str = "가능") -> dict:
        return {
            "finding_id": fid,
            **esc.grade(likelihood, "낮음"),
            "chainable": False,
            "reason": "r",
        }

    assert validate_triage(payload, {"assessments": [item("F-000001"), item("F-000002")]}).ok
    assert "빠진 기록" in validate_triage(payload, {"assessments": [item("F-000001")]}).error
    twice = {"assessments": [item("F-000001"), item("F-000001"), item("F-000002")]}
    assert "두 번" in validate_triage(payload, twice).error
    other = {"assessments": [item("F-000001"), item("F-000002"), item("F-000009")]}
    assert "주지 않은 기록" in validate_triage(payload, other).error
    sure = {"assessments": [item("F-000001", "확정(정적)"), item("F-000002")]}
    assert "확정(정적)" in validate_triage(payload, sure).error
    assert not validate_triage(payload, None).ok


def test_triage_runs_first_and_only_the_kept_findings_are_chained(tmp_path):
    """선별 평가가 먼저 돌고, 걸러진 부실 코드는 묶음에 들지 않는다.

    남은 것은 묶음 작업이 원문으로 다시 평가한다.
    """
    from sat.escalate.triage import META_TRIAGE

    handle, project = triage_project(tmp_path / "projects")
    try:
        ids = project.ids
        grades = {
            ids["link"]: ("가능", "낮음", True),  # 이어 붙일 재료
            ids["host"]: ("가능", "중간", False),
            ids["bridge"]: ("가능", "높음", False),
            ids["shared"]: ("가능", "낮음", False),  # 걸러진다
            ids["orphan"]: ("낮음", "높음", True),  # 방어 코드가 있어 걸러진다
        }

        def respond(info, default):
            return triage_answer(default, grades) if info["kind"] == "triage" else default

        worker = esc.FakeWorker(respond)
        summary = run_escalate(project, worker)
        assert summary.stage == "S4"
        assert worker.kinds()[0] == "triage" and worker.kinds().count("triage") == 1
        first = worker.calls[0]
        assert first["cwd"] is None and first["web_search"] == "disabled"  # 원문을 열지 않는다
        assert set(first["findings"]) == set(ids.values())

        bundled = {fid for call in worker.calls[1:] for fid in call["findings"]}
        assert bundled == {ids["link"], ids["host"], ids["bridge"]}
        assessments = {a.finding_id: a for a in project.store.list_assessments()}
        assert set(assessments) == set(ids.values())  # ESC-02: 모든 부실 코드에 단독 평가가 있다
        assert {fid for fid, a in assessments.items() if a.triage} == {ids["shared"], ids["orphan"]}
        assert assessments[ids["shared"]].triage_reason
        state = project.store.get_meta(META_TRIAGE)
        assert (state["kept"], state["dropped"]) == (3, 2)
        facts = summary_facts(project, "2026-11-27")
        assert facts.numbers["선별 평가만 받은 부실 코드 수"] == 2
    finally:
        handle.__exit__(None, None, None)


def test_triage_is_only_for_apps_with_many_findings(project):
    from sat.escalate.triage import triage_enabled

    assert project.config.escalate.triage == "auto"
    assert not triage_enabled(project)  # 부실 코드가 몇 건뿐이다
    assert triage_enabled(project, sloppy_count=1000)
    assert project.config.reasoning_effort_for("S3-triage") == "medium"
    worker = esc.FakeWorker()
    run_escalate(project, worker)
    assert "triage" not in worker.kinds()


def test_interrupted_triage_resumes_and_failed_batches_are_split(tmp_path):
    handle, project = triage_project(tmp_path / "projects", "triage_batch = 4\n")
    try:
        # 멈추는 도중의 실패는 시도로 세지 않으므로, 첫 실행의 한 번에 더해 세 번을 실패시킨다.
        broken = {"left": 4}

        def respond(info, default):
            if info["kind"] == "triage" and len(info["findings"]) == 4 and broken["left"]:
                broken["left"] -= 1
                default["assessments"] = default["assessments"][:1]  # 평가를 빠뜨린다
            return default

        worker = esc.FakeWorker(respond)
        first = run_escalate(project, worker, should_stop=lambda: len(worker.calls) >= 1)
        assert first.status == "일시 정지" and "선별 평가" in first.message
        assert project.store.list_chains() == [] and "bundle" not in worker.kinds()
        second = run_escalate(project, worker)
        assert second.stage == "S4"
        # 네 건짜리가 세 번 실패해 둘로 나뉘고, 나머지 한 건짜리는 그대로 통과한다.
        sizes = sorted(len(c["findings"]) for c in worker.calls if c["kind"] == "triage")
        assert sizes == [1, 2, 2, 4, 4, 4, 4]
        assert len(project.store.list_assessments()) == 5
    finally:
        handle.__exit__(None, None, None)


def test_triage_only_stops_before_chaining_and_reports_the_thresholds(tmp_path):
    """선별만 돌리고 멈춰, 기준마다 남는 수와 묶음 수를 보고 정할 수 있게 한다."""
    from sat.escalate.run import triage_report

    handle, project = triage_project(tmp_path / "projects")
    try:
        ids = project.ids
        grades = {
            ids["link"]: ("가능", "낮음", True),
            ids["host"]: ("가능", "중간", False),
            ids["bridge"]: ("가능", "높음", False),
            ids["shared"]: ("가능", "낮음", False),
            ids["orphan"]: ("낮음", "높음", True),
        }

        def respond(info, default):
            return triage_answer(default, grades) if info["kind"] == "triage" else default

        worker = esc.FakeWorker(respond)
        summary = run_escalate(project, worker, triage_only=True)
        assert summary.status == "선별 완료" and summary.stage == "S3"
        assert worker.kinds() == ["triage"] and project.store.list_chains() == []
        report = triage_report(project)
        assert report["triaged"] == 5 and report["chainable"] == 2
        assert report["by_impact"] == {"치명": 0, "높음": 2, "중간": 1, "낮음": 2}
        kept = {grade: row["kept"] for grade, row in report["by_threshold"].items()}
        assert kept == {
            "높음": 2,
            "중간": 3,
            "낮음": 4,
        }  # 방어 코드가 있는 것은 어느 기준에서도 빠진다
        # 이어서 실행하면 선별을 다시 하지 않고 체인 구성으로 넘어간다.
        done = run_escalate(project, worker)
        assert done.stage == "S4" and worker.kinds().count("triage") == 1
    finally:
        handle.__exit__(None, None, None)


# ---------------------------------------------------------------- 실제 실행에서 드러난 낭비


def test_a_wrong_next_location_is_dropped_and_the_result_is_kept(serial):
    """다음에 찾아볼 곳은 길잡이일 뿐이다. 없는 곳을 적었다고 체인과 평가를 버리지 않는다."""
    project = serial
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["link"] in info["assess"]:
            default["chains"] = [esc.chain_draft([ids["link"], ids["host"]], likelihood="가능")]
            link = missing_link(0)
            link["next_locations"] += [
                {"bundle_path": "extracted/java/없는/파일.java", "line_start": 1, "line_end": 2},
                {"bundle_path": esc.path_of("Sync"), "line_start": 9000, "line_end": 9001},
            ]
            default["missing_links"] = [link]
        return default

    worker = esc.FakeWorker(respond)
    run_escalate(project, worker)
    rows = project.store.query("SELECT kind, data FROM events ORDER BY id")
    kinds = [row["kind"] for row in rows]
    assert "escalate_rejected" not in kinds
    (dropped,) = [json.loads(row["data"]) for row in rows if row["kind"] == "escalate_hint_dropped"]
    assert dropped["count"] == 2 and "증적 묶음에 없다" in dropped["examples"][0]
    # 맞게 적은 곳은 살아서, 다음 라운드가 그곳을 찾아본다.
    assert [call["chain_id"] for call in worker.calls if call["kind"] == KIND_MISSING]


def rediscover(project, finding_id: str) -> None:
    """묶음 작업이 원문을 따라가다, 선별에서 걸러진 부실 코드를 다시 찾아 평가한 것."""
    from sat.models.records import Assessment, Origin

    project.store.save_assessment(
        Assessment(finding_id=finding_id, origin=Origin(stage="S3", run_id="run-1"), **esc.grade())
    )


def triaged(root):
    """선별까지 끝나 `shared`와 `orphan`이 걸러진 프로젝트."""
    handle, project = triage_project(root)
    ids = project.ids
    grades = {
        ids["link"]: ("가능", "낮음", True),
        ids["host"]: ("가능", "중간", False),
        ids["bridge"]: ("가능", "높음", False),
        ids["shared"]: ("가능", "낮음", False),
        ids["orphan"]: ("낮음", "높음", True),
    }

    def respond(info, default):
        return triage_answer(default, grades) if info["kind"] == "triage" else default

    run_escalate(project, esc.FakeWorker(respond), triage_only=True)
    return handle, project


def test_a_rediscovered_finding_does_not_replan_the_bundles(tmp_path):
    """ESC-22: 걸러진 발견을 묶음 작업이 다시 찾아 평가해도, 끝난 묶음을 다시 계획하지 않는다.

    실제 앱에서는 재시작할 때마다 이런 발견이 새 재료로 잡혀, 이미 끝난 묶음이 다시 계획되었다.
    """
    from sat.escalate.run import plan_base

    handle, project = triaged(tmp_path / "projects")
    try:
        first = plan_base(project)
        assert first
        rediscover(project, project.ids["shared"])
        assert plan_base(project) == []
        assert {project.queue.get(wu).state for wu in first} == {"pending"}
    finally:
        handle.__exit__(None, None, None)


def test_a_bundle_replanned_for_a_handled_finding_is_closed(tmp_path):
    """앞선 판본이 그렇게 다시 계획해 둔 작업은, 할 일이 없으므로 닫는다."""
    from sat.escalate.bundles import BUNDLE_SCHEME
    from sat.escalate.run import plan_base
    from sat.orchestrator.queue import WorkUnit

    handle, project = triaged(tmp_path / "projects")
    try:
        queue = project.queue
        first = plan_base(project)
        done = queue.claim("S3")
        queue.complete(done.id, lambda: None)
        for finding_id in [*done.payload["assess_ids"], project.ids["shared"]]:
            rediscover(project, finding_id)  # 끝난 묶음은 맡은 것과 다시 찾은 것을 평가했다

        def copy(number: int, extra: list[str]) -> str:
            payload = dict(done.payload, assess_ids=[], scheme=BUNDLE_SCHEME)
            payload["finding_ids"] = [*done.payload["finding_ids"], *extra]
            payload["bundle"] = f"{done.payload['bundle']}/다시{number}"
            wu = WorkUnit(id=f"S3-9{number:05d}", stage="S3", kind=KIND_BUNDLE, payload=payload)
            queue.plan([wu])
            return wu.id

        again = copy(1, [project.ids["shared"]])  # 다시 찾은 발견만 더해졌다
        same = copy(2, [])  # 더해진 것이 없다. 처음 계획에서 겹친 묶음일 수 있으니 둔다
        assert plan_base(project) == []
        assert queue.get(again).state == "retired"
        assert queue.get(same).state == "pending"
        assert {queue.get(wu).state for wu in first if wu != done.id} <= {"pending"}
    finally:
        handle.__exit__(None, None, None)
