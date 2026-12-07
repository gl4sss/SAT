"""3단계의 작업이 불어나지 않게 하는 규칙 (ESC-07 ~ ESC-09, ESC-18, ESC-22, RPT-02).

AAA를 실제 대상에 돌려 보니 확대한 체인을 다시 확대하고, 겹치는 체인마다 같은 곳을 다시 찾고,
진입점마다 공용 코드의 발견을 거듭 실어 작업과 체인이 불어났다. 여기서는 그것을 막는 규칙을
확인한다.
"""

from __future__ import annotations

import json

import pytest

import test_escalate as esc
import test_report as rep
from helpers import finding_fields, make_location, make_native, make_unit
from sat.config import CONFIG_FILENAME
from sat.escalate import overlap
from sat.escalate.bundles import (
    BUNDLE_SCHEME,
    Bundle,
    build_bundles,
    pack_small,
    plan_stats,
    reachable,
)
from sat.escalate.overlap import IMPACT_ORDER
from sat.escalate.prompt import (
    ATTACKER_TABLE,
    CRITERIA,
    KIND_BUNDLE,
    KIND_ESCALATE,
    KIND_MISSING,
    TASKS,
    build_escalate_prompt,
)
from sat.escalate.run import (
    REASON_ROUND_CAP,
    bundle_plan_blocked,
    plan_base,
    run_escalate,
    triage_report,
)
from sat.escalate.triage import META_TRIAGE, keeps, triage_enabled, validate_triage
from sat.extract.entrypoints import GROUP_CALLER, GROUP_DIRECT, KIND_EXPORT
from sat.models.records import (
    Assessment,
    AttackerModel,
    AttackerStanding,
    ChainStatus,
    EntryCandidate,
    Finding,
    FindingKind,
    Impact,
    Origin,
    Tier,
)
from sat.orchestrator import stages
from sat.orchestrator.queue import WorkUnit
from sat.project import create_project, open_project
from sat.report.facts import CHAINS_MD, report_chains, summary_facts, vuln_facts
from sat.report.run import run_report
from sat.review.run import META_USAGE
from sat.worker.codex import Usage, WorkerResult

ATTEMPT = {"direction": "원격에서", "result": "실패", "failure_reason": "주소를 알아낼 수 없다"}
REPRO = {"repro_draft": rep.REPRO}


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        p.ids = esc.setup_project(p)
        yield p


@pytest.fixture
def serial(tmp_path):
    """작업을 하나씩 차례로 처리하는 프로젝트. 체인이 등록되는 순서가 정해진다."""
    with esc.configured(tmp_path, "[worker]\nconcurrency = 1\n") as p:
        yield p


def targets(worker, kind: str) -> list[str]:
    return [call["chain_id"] for call in worker.calls if call["kind"] == kind]


# ---------------------------------------------------------------- 겹침 판정


def test_a_chain_inside_another_is_covered():
    whole = esc.make_chain("C-000001", ["F-000001", "F-000002", "F-000003"])
    part = esc.make_chain("C-000002", ["F-000002", "F-000001"])
    stronger = esc.make_chain("C-000003", ["F-000001"], impact="치명")
    apart = esc.make_chain("C-000004", ["F-000009"])
    assert overlap.dominates(whole, part) and not overlap.dominates(part, whole)
    # 고리가 모두 들어 있어도 등급이 더 높으면 덮이지 않는다.
    assert not overlap.dominates(whole, stronger)
    kept, covered = overlap.split_covered([apart, part, stronger, whole])
    assert [c.id for c in kept] == ["C-000001", "C-000003", "C-000004"]
    assert [c.id for c in covered["C-000001"]] == ["C-000002"]


def test_identical_chains_keep_the_first_one():
    first = esc.make_chain("C-000001", ["F-000001", "F-000002"])
    second = esc.make_chain("C-000002", ["F-000002", "F-000001"])
    kept, covered = overlap.split_covered([second, first])
    assert [c.id for c in kept] == ["C-000001"] and covered["C-000001"][0].id == "C-000002"


def test_related_means_half_of_the_smaller_chain():
    assert overlap.related(frozenset("ab"), frozenset("bcd"))
    assert not overlap.related(frozenset("abc"), frozenset("cdef"))
    assert not overlap.related(frozenset(), frozenset("a"))


# ---------------------------------------------------------------- 반영


def test_a_part_of_an_established_chain_is_not_registered_again(project):
    """ESC-20: 성립한 체인에 고리가 모두 들어 있고 등급도 높지 않은 체인은 그 체인의 일부이다."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [
                esc.chain_draft(esc.spec_links(project)),
                esc.chain_draft([ids["alloc"], ids["header"]], impact="중간"),  # 앞 체인의 일부
                esc.chain_draft([ids["alloc"]], impact="치명"),  # 등급이 더 높아 따로 둔다
                # 성립하지 못한 체인은 일부여도 버리지 않는다. 빠진 고리가 남아 있기 때문이다.
                esc.chain_draft([ids["copy"]], likelihood="가능", impact="낮음"),
            ]
        return default

    run_escalate(project, esc.FakeWorker(respond))
    chains = project.store.list_chains()
    assert [len(c.links) for c in chains] == [3, 1, 1]
    assert chains[2].status is ChainStatus.NOT_ESTABLISHED
    record = esc.record_of(project, "S3-000001")
    assert record.merged_chain_ids == ["C-000001"]
    assert record.chain_ids == ["C-000001", "C-000002", "C-000003"]


def test_escalation_does_not_break_an_established_chain(project):
    """영향 확대가 고리가 모자란 확대안을 내도 대상 체인은 성립한 채로 남는다."""
    ids = project.ids
    spec = esc.spec_links(project)

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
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
            default["missing_links"] = [esc.missing_link(0)]
        return default

    worker = esc.FakeWorker(respond)
    run_escalate(project, worker)
    target, proposal = project.store.list_chains()
    assert target.status is ChainStatus.ESTABLISHED and len(target.links) == 3
    assert target.escalation_attempts[0].failure_reason == ATTEMPT["failure_reason"]
    assert proposal.status is ChainStatus.NOT_ESTABLISHED and len(proposal.links) == 4
    # 확대 작업이 낸 빠진 고리와 체인은 다음 탐색의 출발점이 아니다.
    assert worker.kinds() == [KIND_BUNDLE] * 2 + [KIND_ESCALATE]


@pytest.mark.parametrize(
    "weaker",
    [
        esc.grade("가능", "높음"),
        {"caller_assumptions": [esc.assumption()]},
        {"controller": esc.UNKNOWN, "caller_assumptions": [esc.assumption()]},
        {"controller": esc.TRUSTED},
    ],
    ids=["낮은 등급", "호출자 가정", "값을 정하는 쪽 미상", "신뢰 주체"],
)
def test_escalation_never_demotes_an_established_chain(project, weaker):
    """ESC-08: 확대 작업이 대상을 성립하지 않는 꼴로 다시 적어도, 대상은 성립한 채로 둔다."""
    ids = project.ids
    spec = esc.spec_links(project)

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [esc.chain_draft(spec)]
        if info["kind"] == KIND_ESCALATE:
            draft = esc.chain_draft(spec, replaces=info["chain_id"], escalation_attempts=[ATTEMPT])
            default["chains"] = [draft | weaker]
        return default

    run_escalate(project, esc.FakeWorker(respond))
    (chain,) = project.store.list_chains()  # 같은 고리의 체인을 따로 만들지도 않는다
    assert chain.status is ChainStatus.ESTABLISHED and chain.controller.who == "외부인"
    assert chain.likelihood.grade == "유력" and chain.caller_assumptions == []
    assert chain.attacker_standing is AttackerStanding.REPORTABLE
    assert len(chain.escalation_attempts) == 1  # 시도한 내역은 남는다


def test_a_chain_graded_low_is_not_established(project):
    """빠진 고리가 없어도 방어 코드를 확인했거나 도달 경로를 확인하지 못한 체인은 성립이 아니다."""
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [
                esc.chain_draft([ids["header"], ids["alloc"]], likelihood="낮음"),
                esc.chain_draft([ids["copy"]], likelihood="가능"),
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
    spec = esc.spec_links(project)

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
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
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [esc.chain_draft([ids["header"], ids["alloc"]], impact="중간")]
        if info["kind"] == KIND_BUNDLE and ids["orphan"] in info["assess"]:
            default["chains"] = [
                esc.chain_draft([ids["header"], ids["alloc"], ids["orphan"]], impact="높음")
            ]
        return default

    worker = esc.FakeWorker(respond)
    run_escalate(project, worker)
    assert len(project.store.list_chains()) == 2
    assert targets(worker, KIND_ESCALATE) == ["C-000002"]


def capped(tmp_path, name: str):
    text = f"[worker]\nconcurrency = 1\n[escalate]\n{name} = 1\n"
    return esc.configured(tmp_path, text)


def test_escalations_are_capped_per_round(tmp_path):
    with capped(tmp_path, "escalate_max_per_round") as p:
        ids = p.ids

        def respond(info, default):
            if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
                default["chains"] = [esc.chain_draft([ids["header"], ids["alloc"]], impact="중간")]
            if info["kind"] == KIND_BUNDLE and ids["orphan"] in info["assess"]:
                default["chains"] = [esc.chain_draft([ids["orphan"]], impact="높음")]
            return default

        worker = esc.FakeWorker(respond)
        run_escalate(p, worker)
        assert targets(worker, KIND_ESCALATE) == ["C-000002"]  # 등급이 높은 체인을 고른다
        skipped = esc.events(p, "escalate_skipped")[-1]
        assert skipped["reason"] == REASON_ROUND_CAP and skipped["chains"] == ["C-000001"]


def test_the_cap_takes_reportable_attackers_before_higher_grades(tmp_path):
    """ESC-09, SRF-17: 상한 안에서는 보고할 만한 공격자의 체인을 먼저 고른다."""
    with capped(tmp_path, "escalate_max_per_round") as p:
        ids = p.ids

        def respond(info, default):
            if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
                default["chains"] = [esc.chain_draft([ids["header"], ids["alloc"]], impact="중간")]
            if info["kind"] == KIND_BUNDLE and ids["orphan"] in info["assess"]:
                default["chains"] = [
                    esc.chain_draft([ids["orphan"]], impact="치명", attacker_model=[esc.PHYSICAL])
                ]
            return default

        worker = esc.FakeWorker(respond)
        run_escalate(p, worker)
        first, second = p.store.list_chains()
        assert second.status is ChainStatus.ESTABLISHED
        assert second.attacker_standing is AttackerStanding.OTHER
        assert targets(worker, KIND_ESCALATE) == [first.id]
        assert esc.events(p, "escalate_skipped")[-1]["chains"] == [second.id]  # 버리지는 않는다


def test_missing_links_of_overlapping_chains_are_searched_once(project):
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [
                esc.chain_draft([ids["header"], ids["alloc"]], likelihood="가능"),
                esc.chain_draft([ids["header"], ids["alloc"], ids["shared"]], likelihood="가능"),
                esc.chain_draft([ids["copy"]], likelihood="낮음"),
            ]
            default["missing_links"] = [esc.missing_link(n) for n in range(3)]
        return default

    worker = esc.FakeWorker(respond)
    run_escalate(project, worker)
    # 겹치는 두 체인은 같은 곳을 한 번만 찾고, 발생 가능성이 낮은 체인은 찾지 않는다.
    assert targets(worker, KIND_MISSING) == ["C-000002"]
    assert len(project.store.list_chains()) == 3


def test_missing_searches_are_capped_per_round(tmp_path):
    with capped(tmp_path, "missing_max_per_round") as p:
        ids = p.ids

        def respond(info, default):
            if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
                default["chains"] = [
                    esc.chain_draft([ids["header"]], likelihood="가능", impact="낮음"),
                    esc.chain_draft([ids["copy"]], likelihood="가능", impact="높음"),
                ]
                default["missing_links"] = [esc.missing_link(0), esc.missing_link(1, "debug")]
            return default

        worker = esc.FakeWorker(respond)
        run_escalate(p, worker)
        assert targets(worker, KIND_MISSING) == ["C-000002"]


def test_a_wrong_next_location_is_dropped_and_the_result_is_kept(serial):
    """다음에 찾아볼 곳은 길잡이일 뿐이다. 없는 곳을 적었다고 체인과 평가를 버리지 않는다."""
    project = serial
    ids = project.ids

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [esc.chain_draft([ids["header"], ids["alloc"]], likelihood="가능")]
            link = esc.missing_link(0)
            link["next_locations"] += [
                {"bundle_path": f"{esc.ROOT}/pseudo/none.c", "line_start": 1, "line_end": 2},
                {"bundle_path": esc.path_of("jni"), "line_start": 9000, "line_end": 9001},
            ]
            default["missing_links"] = [link]
        return default

    worker = esc.FakeWorker(respond)
    run_escalate(project, worker)
    assert esc.events(project, "escalate_rejected") == []
    (dropped,) = esc.events(project, "escalate_hint_dropped")
    assert dropped["count"] == 2 and "증적 묶음에 없다" in dropped["examples"][0]
    # 버린 길잡이도 작업 기록에 남는다 (WRK-13).
    assert len(esc.record_of(project, "S3-000001").dropped_fields) == 2
    # 맞게 적은 곳은 살아서, 다음 라운드가 그곳을 찾아본다.
    assert targets(worker, KIND_MISSING) == ["C-000001"]


# ---------------------------------------------------------------- 프롬프트와 사용량


def test_prompt_states_what_each_attacker_can_do():
    """공격자 전제가 가진 능력을 빠진 고리로 적어 체인이 성립하지 못하는 일을 막는다."""
    assert "### 공격자 전제가 기본으로 가진 능력" in CRITERIA and ATTACKER_TABLE in CRITERIA
    assert all(f"| {model.value} |" in ATTACKER_TABLE for model in AttackerModel)
    assert "대상이 해석하는 파일, 메시지, 스트림의 모든 바이트와 길이를 정한다" in CRITERIA
    assert "`missing_links`는 대상의 코드 안에서 찾아야 하는 프리미티브에만 쓴다" in CRITERIA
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

    def respond(info, default):
        if info["kind"] == KIND_BUNDLE and ids["header"] in info["assess"]:
            default["chains"] = [
                esc.chain_draft([ids["header"], ids["alloc"]], likelihood="확정(정적)", **REPRO)
            ]
        if info["kind"] == KIND_BUNDLE and ids["orphan"] in info["assess"]:
            default["chains"] = [
                esc.chain_draft(esc.spec_links(project), likelihood="확정(정적)", **REPRO)
            ]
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
    assert "| C-000001 | 성립 |" in listing
    assert listing.count("`vuln-C-000002.md`") == 2  # 두 체인 모두 같은 보고서를 가리킨다


# ---------------------------------------------------------------- 큰 대상의 묶음 (ESC-18)


def test_reach_stops_at_the_depth_limit():
    """상한 없이 따라가면 어디서 출발해도 거의 모든 코드에 닿는다. 걸음 수에 상한을 둔다."""
    edges = {"a": {"b"}, "b": {"c", "x"}, "c": {"d"}, "d": {"e", "a"}, "x": {"y"}}
    assert reachable(["a"], edges) == {"a", "b", "c", "d", "e", "x", "y"}
    assert reachable(["a"], edges, depth=1) == {"a", "b"}
    assert reachable(["a"], edges, depth=2) == {"a", "b", "c", "x"}
    assert reachable(["a"], edges, depth=3) == {"a", "b", "c", "d", "x", "y"}
    assert reachable(["c", "x"], edges, depth=1) == {"c", "d", "x", "y"}  # 뿌리가 여럿일 때
    assert reachable(["e"], edges, depth=4) == {"e"}


def small(n: int, count: int, group: str = GROUP_CALLER) -> Bundle:
    root = {"unit_id": f"U-{n:06d}", "symbol": f"f{n}", "group": group, "kinds": [KIND_EXPORT]}
    members = tuple(f"F-{n:03d}{i:03d}" for i in range(count))
    return Bundle(f"entry:U-{n:06d}", f"진입점 후보 f{n}", members, root=root, group=group)


def test_small_bundles_are_packed_into_one_job():
    """발견이 몇 건뿐인 묶음은 같은 무리 안에서 상한까지 모아 한 작업으로 한다."""
    bundles = [small(1, 2), small(2, 1), small(3, 1), small(4, 3), small(5, 1)]
    packed = pack_small(bundles, 4)
    assert [b.key for b in packed] == ["entry:U-000001+2", "entry:U-000004+1"]
    assert packed[0].finding_ids == sum((b.finding_ids for b in bundles[:3]), ())
    assert packed[0].label == "진입점 후보 f1 외 진입점 후보 2개"
    # 모은 묶음은 든 뿌리를 모두 적는다.
    assert packed[0].root == {"merged": [b.root for b in bundles[:3]]}
    assert packed[0].group == GROUP_CALLER
    everything = {fid for b in bundles for fid in b.finding_ids}
    assert {fid for b in packed for fid in b.finding_ids} == everything  # 빠지는 발견이 없다
    assert pack_small(bundles[:1], 4) == bundles[:1]
    # 무리가 다른 묶음은 모으지 않는다. 할당하는 순서가 무리를 따르기 때문이다 (ESC-29).
    mixed = [small(1, 1, GROUP_DIRECT), small(2, 1), small(3, 1)]
    assert [b.key for b in pack_small(mixed, 4)] == ["entry:U-000001", "entry:U-000002+1"]


def finding_at(project, unit: int, **overrides) -> str:
    """검토 단위 하나에 부실 코드 하나를 등록한다. 원문 파일은 두지 않는다."""
    fields = finding_fields(
        id=project.store.next_id("F"),
        location=[
            make_location(
                bundle_path=f"extracted/native/demo/pseudo/part-{unit:04d}.c",
                symbol=f"sub_{0x1000 * unit:X}",
                native=make_native(unit),
            )
        ],
        tier=Tier.ASSIST,
        **overrides,
    )
    project.store.add_finding(Finding(**fields))
    return fields["id"]


def test_many_entry_candidates_do_not_multiply_the_bundles(tmp_path):
    """ESC-18: 진입점 후보가 많아도 공용 코드의 발견을 후보마다 거듭 싣지 않는다.

    AAA에서는 내보낸 진입점 이백 개가 같은 공용 코드에 닿으면 그 발견 사십 건이 묶음 이백 개에
    모두 실렸다. 여기서는 발견마다 한 번만 실리고, 작은 묶음은 모아 작업의 수도 줄인다.
    """
    hub, shared, roots = 1, range(2, 42), range(101, 301)
    with create_project(tmp_path / "projects", "demo") as p:
        store = p.store
        store.add_units([make_unit(n) for n in (hub, *shared, *roots)])
        with store.transaction():
            for callee in shared:
                store.execute(
                    "INSERT INTO call_edges VALUES (?, ?)", [esc.unit_id(hub), esc.unit_id(callee)]
                )
            for caller in roots:
                store.execute(
                    "INSERT INTO call_edges VALUES (?, ?)", [esc.unit_id(caller), esc.unit_id(hub)]
                )
        store.replace_entry_candidates(
            EntryCandidate(
                binary_id=esc.BINARY_ID,
                unit_id=esc.unit_id(n),
                symbol=f"export_{n}",
                kinds=[KIND_EXPORT],
                group=GROUP_CALLER,
                routes=["exported-api"],
                evidence=["내보낸 함수의 표"],
            )
            for n in roots
        )
        common = [finding_at(p, n) for n in shared]
        own = [finding_at(p, n) for n in roots]
        store.set_meta(stages.META_STAGE, "S3")

        bundles = build_bundles(p)
        carried = [fid for b in bundles for fid in (*b.finding_ids, *b.bridge_ids)]
        assert sorted(carried) == sorted([*common, *own])  # 모든 발견이 꼭 한 번씩 실린다
        assert max(len(b.finding_ids) for b in bundles) == 30
        # 첫 후보가 공용 코드의 발견을 모두 싣고 둘로 나뉜다. 나머지 후보의 한 건짜리 묶음은
        # 서른 건씩 모인다.
        assert [len(b.finding_ids) for b in bundles] == [30] * 8
        assert bundles[0].root["symbol"] == "export_101" and len(bundles[2].root["merged"]) == 30
        stats = plan_stats(bundles)
        assert (stats["bundles"], stats["findings"], stats["slots"]) == (8, 240, 240)
        assert stats["average_repeat"] == 1.0 and stats["by_group"][GROUP_CALLER] == 8

        created = plan_base(p)
        assert len(created) == 8 and bundle_plan_blocked(p) is None
        payloads = [p.queue.get(wu).payload for wu in created]
        assert sum(len(payload["assess_ids"]) for payload in payloads) == 240
        # 모은 묶음의 프롬프트에는 든 진입점 후보가 모두 실린다.
        prompt = build_escalate_prompt(p, payloads[-1])
        section = prompt.split("[이 묶음의 진입점 후보]\n", 1)[1].split("\n\n", 1)[0]
        assert (
            len(section.split("\n")) == 30
            and "- export_300 (U-000300): 무리 호출자 의존" in section
        )
        assert plan_base(p) == []  # 다시 불러도 같은 묶음을 또 계획하지 않는다


def test_pending_bundles_of_an_older_scheme_are_planned_again(serial):
    """묶는 방식이 바뀌면, 앞선 방식으로 계획해 두고 아직 하지 않은 작업을 닫고 다시 계획한다."""
    project = serial
    stale = {
        "kind": KIND_BUNDLE,
        "bundle": "entry:F-000001#old/7",
        "label": "예전 방식의 묶음",
        "finding_ids": [project.ids["header"], project.ids["alloc"]],
        "bridge_ids": [],
        "assess_ids": [project.ids["header"]],
        "candidates": [],
        "context_unit_ids": [],
    }
    project.queue.plan([WorkUnit(id="S3-000001", stage="S3", kind=KIND_BUNDLE, payload=stale)])
    planned = plan_base(project)
    assert project.queue.get("S3-000001").state == "retired"
    payloads = [project.queue.get(wu).payload for wu in planned]
    assert {p["scheme"] for p in payloads} == {BUNDLE_SCHEME}
    assert project.ids["header"] in {fid for p in payloads for fid in p["assess_ids"]}
    assert plan_base(project) == []  # 다시 불러도 같은 일을 또 계획하지 않는다


def test_a_new_finding_from_this_stage_does_not_replan_the_bundles(tmp_path):
    """이 단계에서 찾은 발견이 묶음의 경계를 밀어도, 이미 계획한 묶음을 다시 계획하지 않는다."""
    with esc.configured(tmp_path, "[escalate]\nbundle_max_findings = 2\n") as p:
        first = plan_base(p)
        assert first
        # 워커가 경로를 따라가다 찾은 발견. 부실 코드라면 그 작업이 단독 평가도 함께 낸다.
        esc.add_finding(p, 3, 12, stage="S3", kind=FindingKind.IMPACT, cap=None)
        assert plan_base(p) == []
        assert {p.queue.get(wu).state for wu in first} == {"pending"}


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


def triage_grades(ids: dict) -> dict[str, tuple[str, str, bool]]:
    return {
        ids["header"]: ("가능", "낮음", True),  # 이어 붙일 재료
        ids["alloc"]: ("가능", "중간", False),
        ids["copy"]: ("가능", "높음", False),
        ids["shared"]: ("가능", "낮음", False),  # 걸러진다
        ids["orphan"]: ("낮음", "높음", True),  # 방어 코드가 있어 걸러진다
    }


def triage_respond(ids: dict):
    grades = triage_grades(ids)

    def respond(info, default):
        if info["kind"] != "triage":
            return default
        for item in default["assessments"]:
            likelihood, impact, chainable = grades[item["finding_id"]]
            item.update(esc.grade(likelihood, impact), chainable=chainable)
        return default

    return respond


def test_selection_keeps_what_can_feed_a_chain():
    """영향 등급만으로 거르지 않는다. 이어 붙일 재료는 영향이 낮아도 남긴다."""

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
    handle, project = triage_project(tmp_path / "projects")
    try:
        ids = project.ids
        worker = esc.FakeWorker(triage_respond(ids))
        summary = run_escalate(project, worker)
        assert summary.stage == "S4"
        assert worker.kinds()[0] == "triage" and worker.kinds().count("triage") == 1
        first = worker.calls[0]
        assert first["cwd"] is None and first["web_search"] == "disabled"  # 원문을 열지 않는다
        assert set(first["findings"]) == set(ids.values())

        bundled = {fid for call in worker.calls[1:] for fid in call["findings"]}
        assert bundled == {ids["header"], ids["alloc"], ids["copy"]}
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


def test_triage_is_only_for_targets_with_many_findings(project):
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
    handle, project = triage_project(tmp_path / "projects")
    try:
        worker = esc.FakeWorker(triage_respond(project.ids))
        summary = run_escalate(project, worker, triage_only=True)
        assert summary.status == "선별 완료" and summary.stage == "S3"
        assert worker.kinds() == ["triage"] and project.store.list_chains() == []
        report = triage_report(project)
        assert report["triaged"] == 5 and report["chainable"] == 2
        assert report["by_impact"] == {"치명": 0, "높음": 2, "중간": 1, "낮음": 2}
        kept = {grade: row["kept"] for grade, row in report["by_threshold"].items()}
        # 방어 코드가 있는 것은 어느 기준에서도 빠진다.
        assert kept == {"높음": 2, "중간": 3, "낮음": 4}
        # 걸러진 것이 빠지면 묶음도 줄어든다. `낮음`까지 남기면 `add_size`의 발견이 돌아온다.
        assert report["by_threshold"]["중간"]["bundles"] == 1
        # 이어서 실행하면 선별을 다시 하지 않고 체인 구성으로 넘어간다.
        done = run_escalate(project, worker)
        assert done.stage == "S4" and worker.kinds().count("triage") == 1
    finally:
        handle.__exit__(None, None, None)


def rediscover(project, finding_id: str) -> None:
    """묶음 작업이 원문을 따라가다, 선별에서 걸러진 부실 코드를 다시 찾아 평가한 것."""
    project.store.save_assessment(
        Assessment(finding_id=finding_id, origin=Origin(stage="S3", run_id="run-1"), **esc.grade())
    )


def triaged(root):
    """선별까지 끝나 `shared`와 `orphan`이 걸러진 프로젝트."""
    handle, project = triage_project(root)
    run_escalate(project, esc.FakeWorker(triage_respond(project.ids)), triage_only=True)
    return handle, project


def test_a_rediscovered_finding_does_not_replan_the_bundles(tmp_path):
    """ESC-22: 걸러진 발견을 묶음 작업이 다시 찾아 평가해도, 끝난 묶음을 다시 계획하지 않는다.

    AAA에서는 재시작할 때마다 이런 발견이 새 재료로 잡혀, 이미 끝난 묶음이 다시 계획되었다.
    """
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
