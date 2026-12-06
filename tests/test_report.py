"""4단계 보고서와 증적 (T4-01 ~ T4-04)."""

from __future__ import annotations

import json
import re
import threading
from pathlib import Path

import pytest
from typer.testing import CliRunner

import test_escalate as esc
from helpers import make_location
from sat.cli import app
from sat.config import CONFIG_FILENAME
from sat.escalate.run import reject_finding, run_escalate
from sat.models import SCHEMAS
from sat.models.records import ChainStatus, Finding, Origin, PrimitiveSide
from sat.orchestrator import stages
from sat.project import create_project, open_project
from sat.report.export import (
    CHAINS_DIR,
    FINDINGS_DIR,
    GUIDE,
    JSONL_TABLES,
    OUTSIDE,
    RECORDS_DIR,
    export_evidence,
)
from sat.report.facts import (
    CHAINS_MD,
    FINDINGS_MD,
    THIRD_PARTY_MD,
    mask,
    secret_literals,
    summary_facts,
)
from sat.report.prompt import (
    ACCESS,
    DATA_OPEN,
    INSTRUCTIONS,
    KIND_SUMMARY,
    KIND_VULN,
    SECTIONS,
    build_report_prompt,
)
from sat.report.query_check import (
    METHOD_COPY,
    METHOD_IN_PLACE,
    pick_findings,
    run_query_check,
)
from sat.report.run import SUMMARY_MD, run_report
from sat.report.validate import validate_report
from sat.review.chunker import SourceCache
from sat.review.run import start_run
from sat.userreq.requests import OPTION_EXEMPT
from sat.worker.codex import Usage, WorkerResult

REPRO = "실행하지 않은 초안이다. 링크를 열어 페이지가 로드되는지 본다."
# 알려진 키의 꼴을 시험하는 지어낸 값. 저장소의 비밀값 검사에 걸리지 않게 나누어 적는다.
FAKE_CLOUD_KEY = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
LIMITS = (
    "정적 검토만 수행했다. 앱이 통신하는 서버와는 통신하지 않았다. "
    "미확보 코드는 없다. 면제된 검토 불가 항목은 없다."
)


def confirmed(project):
    """부록 B.5의 체인을 `확정(정적)`으로 내는 취약점 키우기 응답."""
    return esc.spec_chain(project, likelihood="확정(정적)", repro_draft=REPRO)


def to_report_stage(project) -> None:
    run_escalate(project, esc.FakeWorker(confirmed(project)))
    assert stages.read_snapshot(project.store).stage == "S4"


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        p.ids = esc.setup_project(p)
        to_report_stage(p)
        yield p


def markdown_for(kind: str, ids: list[str], **bodies) -> str:
    """구성을 지킨 최소한의 보고서."""
    lines = ["# 보고서"]
    for index, name in enumerate(SECTIONS[kind]):
        lines.append(f"## {name}")
        if name in bodies:
            lines.append(bodies[name])
        elif name == "한계":
            lines.append(LIMITS)
        elif index == 0:
            lines.append(f"관련 항목은 {', '.join(ids)}이다.")
        else:
            lines.append("자료에서 확인한 내용을 적는다.")
    return "\n\n".join(lines) + "\n"


def report_output(markdown: str, **extra) -> dict:
    fields = dict(markdown=markdown, cited_ids=[], cited_numbers=[], cited_snippets=[])
    fields.update(extra)
    return fields


class ReportWorker:
    """보고서와 질의에 답하는 가짜 워커."""

    def __init__(self, respond=None) -> None:
        self.respond = respond
        self.calls: list[dict] = []
        self._lock = threading.Lock()

    def call(self, prompt: str, schema: dict, *, web_search="disabled", cwd=None):
        usage = Usage(input_tokens=1000, output_tokens=100)
        if "점검용 호출" in prompt:
            return WorkerResult(ok=True, output={"ok": True}, usage=usage, seconds=1.0)
        if "README.md`를 먼저 읽고" in prompt:
            finding_id = re.search(r"F-\d{6}", prompt).group(0)
            record = json.loads(
                (Path(cwd) / FINDINGS_DIR / f"{finding_id}.json").read_text(encoding="utf-8")
            )
            location = record["location"][0]
            output = {
                "bundle_path": location["bundle_path"],
                "line_start": location["line_start"],
                "line_end": location["line_end"],
                "snippet": (Path(cwd) / location["bundle_path"])
                .read_text(encoding="utf-8")
                .split("\n")[location["line_start"] - 1],
                "explanation": record["rationale"],
            }
            info = {"kind": "query", "finding_id": finding_id, "cwd": cwd, "prompt": prompt}
        elif "취약점 단위로 묶는다" in prompt:
            data = prompt.split(DATA_OPEN, 1)[1]
            ids = sorted(set(re.findall(r"### (C-\d{6}) \|", data)))
            info = {"kind": "group", "ids": ids, "cwd": cwd, "prompt": prompt}
            # 기본 응답은 아무것도 묶지 않는다.
            output = {"groups": [{"chain_ids": [cid], "reason": "따로 둔다."} for cid in ids]}
        else:
            kind = KIND_VULN if "취약점 보고서를 쓴다" in prompt else KIND_SUMMARY
            data = prompt.split(DATA_OPEN, 1)[1]
            ids = sorted(set(re.findall(r"### ([FC]-\d{6}) \|", data)))
            info = {
                "kind": kind,
                "ids": ids,
                "cwd": cwd,
                "web_search": web_search,
                "prompt": prompt,
            }
            output = report_output(markdown_for(kind, ids), cited_ids=ids)
        with self._lock:
            self.calls.append(info)
            info["number"] = len(self.calls)
        if self.respond:
            output = self.respond(info, output)
        if isinstance(output, WorkerResult):
            return output
        return WorkerResult(
            ok=True,
            output=output,
            session_id=f"session-{info['number']}",
            usage=usage,
            seconds=2.0,
        )

    def kinds(self) -> list[str]:
        return sorted(call["kind"] for call in self.calls)


def reports(project) -> dict[str, str]:
    folder = project.directory / "evidence" / "reports"
    return {p.name: p.read_text(encoding="utf-8") for p in sorted(folder.glob("*.md"))}


# ---------------------------------------------------------------- 증적 묶음 (T4-01)


def test_export_writes_records_schemas_and_the_guide(project):
    """EVD-01, EVD-06, EVD-09."""
    evidence = project.directory / "evidence"
    summary = export_evidence(project)
    assert summary.written > 0 and summary.counts["findings"] == 5
    # 모든 레코드가 스키마(모델)의 검증을 통과한다.
    for filename, (_, _, schema) in JSONL_TABLES.items():
        text = (evidence / RECORDS_DIR / filename).read_text(encoding="utf-8")
        for line in text.splitlines():
            SCHEMAS[schema].model_validate_json(line)
    for path in sorted((evidence / FINDINGS_DIR).glob("*.json")):
        assert SCHEMAS["finding"].model_validate_json(path.read_text(encoding="utf-8")).id
    (chain,) = sorted((evidence / CHAINS_DIR).glob("*.json"))
    assert SCHEMAS["chain"].model_validate_json(chain.read_text(encoding="utf-8")).id == "C-000001"
    assert (evidence / "schemas" / "finding.schema.json").is_file()
    index = (evidence / RECORDS_DIR / "chains-index.jsonl").read_text(encoding="utf-8")
    assert json.loads(index)["finding_ids"][0] == project.ids["link"]
    guide = (evidence / GUIDE).read_text(encoding="utf-8")
    for part in ("디렉터리 구조", "ID 체계", "레코드 형식", "찾아가는 방법", "발견 5건"):
        assert part in guide
    # 같은 상태에서는 같은 파일이 나온다.
    again = export_evidence(project)
    assert again.written == 0 and again.unchanged == summary.written + summary.unchanged


def test_exported_bundle_has_no_path_of_this_machine(tmp_path):
    """EVD-07, T4-01의 완료 기준."""
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        (p.directory / CONFIG_FILENAME).write_text(
            '[tools]\nida_dir = "/Applications/IDA"\n', encoding="utf-8"
        )
    with open_project(root, "demo") as p:
        p.ids = esc.setup_project(p)
        start_run(p, "codex-cli 1", None)
        p.requests.create(
            type="판단",
            reason=f"{p.directory}/input 아래의 파일을 확인해야 한다.",
            todo="확인",
            options=["진행"],
        )
        export_evidence(p)
        evidence = p.directory / "evidence"
        exported = [evidence / GUIDE, *sorted((evidence / RECORDS_DIR).rglob("*.json*"))]
        for path in exported:
            text = path.read_text(encoding="utf-8")
            assert str(tmp_path) not in text and str(Path.home()) not in text, path.name
        (run,) = (evidence / RECORDS_DIR / "runs.jsonl").read_text(encoding="utf-8").splitlines()
        assert json.loads(run)["config"]["tools"]["ida_dir"] == OUTSIDE


def test_removed_records_leave_the_bundle(project):
    export_evidence(project)
    stray = project.directory / "evidence" / FINDINGS_DIR / "F-999999.json"
    stray.write_text("{}", encoding="utf-8")
    assert export_evidence(project).removed == 1 and not stray.exists()


# ---------------------------------------------------------------- 자료와 프롬프트 (T4-02)


def add_secret_finding(project) -> str:
    """비밀값이 든 줄을 지어내 원문에 더하고, 그 줄의 발견을 등록한다."""
    path = project.directory / "evidence" / esc.path_of("Orphan")
    path.write_text(
        "package a;\nclass Orphan {\n    void x(String s) { }\n"
        '    static final String KEY = "demo-secret-0123456789abcdef";\n}\n',
        encoding="utf-8",
    )
    line = '    static final String KEY = "demo-secret-0123456789abcdef";'
    store = project.store
    finding = Finding(
        id=store.next_id("F"),
        kind="부실 코드",
        category="하드코딩 비밀값",
        location=[
            make_location(
                line,
                bundle_path=esc.path_of("Orphan"),
                line_start=4,
                line_end=4,
                symbol=esc.UNITS[8][3],
            )
        ],
        rationale="키가 코드에 들어 있다.",
        precondition=PrimitiveSide(tag="기타", text="앱 파일을 얻는다"),
        capability=PrimitiveSide(tag="기타", text="키를 얻는다"),
        verified=["원문에서 확인함"],
        unverified=[],
        origin=Origin(stage="S2", run_id="run-1"),
    )
    store.add_finding(finding)
    return finding.id


def test_facts_come_from_the_state_store(project):
    facts = summary_facts(project, "2026-11-17")
    assert facts.numbers["부실 코드 수"] == 5
    assert facts.numbers["체인 수"] == facts.numbers["체인 수: 성립"] == 1
    assert facts.numbers["성립한 체인 수: 발생 가능성 확정(정적)"] == 1
    assert facts.numbers["따로 취약점 보고서를 쓴 체인 수"] == 1
    assert facts.required_ids == ["C-000001"]
    assert "- 부실 코드 수: 5" in facts.text() and "vuln-C-000001.md" in facts.text()
    # 날짜가 달라도 자료가 같으면 판본이 같다.
    assert summary_facts(project, "").version() == summary_facts(project, "").version()


def test_secrets_are_masked_in_the_material(project):
    """RPT-06."""
    add_secret_finding(project)
    secrets = secret_literals(project)
    assert secrets == ["demo-secret-0123456789abcdef"]
    assert mask('KEY = "demo-secret-0123456789abcdef";', secrets) == 'KEY = "demo****";'


def test_prompt_follows_the_order_of_the_spec(project):
    """부록 C.5."""
    facts = summary_facts(project, "2026-11-17")
    prompt = build_report_prompt(KIND_SUMMARY, facts, feedback="수치가 자료와 다르다")
    order = [
        "종합 보고서를 쓴다",
        "## 구성",
        "## 자료",
        ACCESS[:10],
        INSTRUCTIONS[:6],
        "불합격한 사유",
    ]
    positions = [prompt.index(part) for part in order]
    assert positions == sorted(positions)
    for name in SECTIONS[KIND_SUMMARY]:
        assert f"`## {name}`" in prompt
    assert "불합격한 사유" not in build_report_prompt(KIND_SUMMARY, facts)


# ---------------------------------------------------------------- 대조 (T4-03)


def check(project, markdown: str, kind: str = KIND_SUMMARY, **extra):
    facts = summary_facts(project, "2026-11-17")
    source = SourceCache(project.directory / "evidence")
    return validate_report(project, kind, facts, report_output(markdown, **extra), source)


def good(project, **bodies) -> str:
    return markdown_for(KIND_SUMMARY, ["C-000001"], **bodies)


def test_report_that_matches_the_records_passes(project):
    body = "부실 코드는 5건이고 커버리지는 0%이다. 작성일은 2026-11-17이다."
    result = check(
        project,
        good(project, **{"부실 코드": body}),
        cited_numbers=[{"name": "부실 코드 수", "value": 5}],
    )
    assert result.ok, result.error


def test_wrong_numbers_and_unknown_ids_fail(project):
    """AC-22, T4-03의 완료 기준."""
    wrong = check(project, good(project), cited_numbers=[{"name": "부실 코드 수", "value": 7}])
    assert not wrong.ok and "수치가 자료와 다르다" in wrong.error
    unnamed = check(project, good(project), cited_numbers=[{"name": "없는 이름", "value": 1}])
    assert "자료에 없는 이름의 수치" in unnamed.error
    invented = check(project, good(project, **{"부실 코드": "부실 코드는 4,321건이다."}))
    assert "자료에 없는 수치를 적었다: 4,321" in invented.error
    ghost = check(project, good(project, **{"부실 코드": "F-000777을 보라."}))
    assert "상태 저장소에 없는 ID" in ghost.error
    cited = check(project, good(project), cited_ids=["C-000999"])
    assert "상태 저장소에 없는 ID" in cited.error
    absent = check(project, markdown_for(KIND_SUMMARY, []))
    assert "본문에 나와야 하는 ID가 없다: C-000001" in absent.error  # RPT-04


def test_line_references_list_numbers_and_ids_are_not_counted_as_figures(project):
    body = "1. `WebHost.java` 987행과 990-995행을 본다.\n2. F-000002를 본다."
    assert check(project, good(project, **{"부실 코드": body})).ok


def test_structure_limits_and_style_are_checked(project):
    """RPT-01, RPT-05, RPT-07."""
    text = good(project)
    assert (
        "빠진 절이 있다: 표본 재검토"
        in check(project, text.replace("## 표본 재검토", "## 재검토")).error
    )
    assert "제목이 아니다" in check(project, text.replace("# 보고서", "보고서", 1)).error
    short = good(project, 한계="정적 검토만 수행했다.")
    assert "`한계` 절에 다음 내용이 없다: 서버, 미확보, 면제" in check(project, short).error
    polite = good(project, **{"부실 코드": "부실 코드를 확인했습니다."})
    assert "평서체가 아닌 문장" in check(project, polite).error


def test_quotes_are_compared_with_the_source(project):
    """RPT-10."""
    line = esc.FILES["Main"].split("\n")[3]
    cited = {"bundle_path": esc.path_of("Main"), "line_start": 4, "line_end": 4, "snippet": line}
    body = f"다음과 같다.\n\n```java\n{line}\n```"
    assert check(project, good(project, **{"부실 코드": body}), cited_snippets=[cited]).ok
    assert "`cited_snippets`에 없다" in check(project, good(project, **{"부실 코드": body})).error
    changed = cited | {"snippet": "new WebHost().open(other);"}
    assert (
        "원문과 다르다"
        in check(project, good(project, **{"부실 코드": body}), cited_snippets=[changed]).error
    )
    missing = cited | {"bundle_path": "extracted/java/app.apk/a/Nope.java"}
    assert "증적 묶음에 없다" in check(project, good(project), cited_snippets=[missing]).error


def test_quote_with_wrong_line_numbers_is_accepted(project):
    """인용이 원문 그대로이면 줄 번호가 어긋나도 받는다. 고친 인용은 받지 않는다."""
    line = esc.FILES["Main"].split("\n")[3]
    cited = {"bundle_path": esc.path_of("Main"), "line_start": 2, "line_end": 2, "snippet": line}
    body = f"다음과 같다.\n\n```java\n{line}\n```"
    assert check(project, good(project, **{"부실 코드": body}), cited_snippets=[cited]).ok
    two = cited | {"snippet": line + "\n" + line}  # 원문에 이어져 있지 않은 두 줄
    body = f"다음과 같다.\n\n```java\n{line}\n{line}\n```"
    result = check(project, good(project, **{"부실 코드": body}), cited_snippets=[two])
    assert "원문과 다르다" in result.error


def test_indented_code_block_is_a_code_block(project):
    """목록 안에 들여 쓴 코드 블록도 인용으로 대조하고, 그 안의 숫자는 수치로 세지 않는다."""
    line = "        return Files.text(path, 0);"
    body = f"1. 다음과 같다.\n\n   ```java\n   {line.strip()}\n   ```"
    result = check(project, good(project, **{"부실 코드": body}))
    assert "`cited_snippets`에 없다" in result.error
    line = esc.FILES["Main"].split("\n")[3]
    cited = {"bundle_path": esc.path_of("Main"), "line_start": 4, "line_end": 4, "snippet": line}
    body = f"1. 다음과 같다.\n\n   ```java\n   {line.strip()}\n   ```"
    assert check(project, good(project, **{"부실 코드": body}), cited_snippets=[cited]).ok


def test_unread_code_kinds_must_be_stated_in_the_limits(project):
    """RPT-05: 검토하지 않기로 한 코드 종류가 있으면 한계에서 밝혀야 한다."""
    from sat.models.records import ExclusionReason, Scope

    project.store.set_unit_scope("U-000008", Scope.EXCLUDED, ExclusionReason.NOT_SELECTED, "설정")
    facts = summary_facts(project, "2026-11-27")
    assert facts.numbers["검토하지 않은 Java 수준 소스 단위 수"] == 1
    assert "검토하지 않기로 한 코드 종류: Java 수준 소스 (단위 1개" in facts.text()
    assert "검토하지 않기로" in check(project, good(project)).error
    stated = good(project, **{"한계": LIMITS + " 검토하지 않기로 한 코드 종류가 있어 읽지 않았다."})
    assert check(project, stated).ok


def test_code_in_the_repro_section_is_not_a_quote(project):
    facts_chain = project.store.get_chain("C-000001")
    ids = ["C-000001", *[link.finding_id for link in facts_chain.links]]
    body = "실행하지 않은 초안이다.\n\n```\nadb shell am start -d demo://open\n```"
    markdown = markdown_for(KIND_VULN, ids, **{"재현 절차 초안": body})
    from sat.report.facts import vuln_facts

    facts = vuln_facts(project, facts_chain, "2026-11-17")
    source = SourceCache(project.directory / "evidence")
    result = validate_report(project, KIND_VULN, facts, report_output(markdown), source)
    assert result.ok, result.error
    moved = markdown_for(KIND_VULN, ids, 요약=f"관련 항목은 {', '.join(ids)}이다.\n\n{body}")
    result = validate_report(project, KIND_VULN, facts, report_output(moved), source)
    assert "`요약` 절의 코드 블록" in result.error


def test_secrets_must_be_masked(project):
    """RPT-06."""
    add_secret_finding(project)
    raw = '    static final String KEY = "demo-secret-0123456789abcdef";'
    where = {"bundle_path": esc.path_of("Orphan"), "line_start": 4, "line_end": 4}
    leaked = good(project, **{"부실 코드": "키는 demo-secret-0123456789abcdef이다."})
    assert "비밀값이 가려지지 않았다" in check(project, leaked).error
    quoted = good(project, **{"부실 코드": f"```\n{raw}\n```"})
    result = check(project, quoted, cited_snippets=[where | {"snippet": raw}])
    assert "인용에 비밀값이 가려지지 않았다" in result.error
    masked = raw.replace("demo-secret-0123456789abcdef", "demo****")
    quoted = good(project, **{"부실 코드": f"```\n{masked}\n```"})
    assert check(project, quoted, cited_snippets=[where | {"snippet": masked}]).ok
    shaped = good(project, **{"부실 코드": f"키는 {FAKE_CLOUD_KEY}이다."})
    assert "비밀값으로 보이는 문자열" in check(project, shaped).error


# ---------------------------------------------------------------- 실행 (T4-02)


def test_reports_are_written_and_the_project_completes(project):
    """4단계 종료 조건: 종합 보고서와 취약점 보고서가 대조를 통과한다."""
    worker = ReportWorker()
    summary = run_report(project, worker)
    assert summary.status == "완료" and summary.stage == "DONE"
    assert [call["kind"] for call in worker.calls] == [KIND_VULN, KIND_SUMMARY]  # 종합이 뒤
    files = reports(project)
    # RPT-02: `확정(정적)` 체인마다 취약점 보고서가 하나씩 있다.
    names = [CHAINS_MD, FINDINGS_MD, SUMMARY_MD, THIRD_PARTY_MD, "vuln-C-000001.md"]
    assert sorted(files) == names
    assert "## 한계" in files[SUMMARY_MD] and "## 한계" in files["vuln-C-000001.md"]
    assert "오케스트레이터가 수치, ID, 인용을" in files[SUMMARY_MD]
    assert f"| {project.ids['link']} | 부실 코드 | 등록 |" in files[FINDINGS_MD]
    vuln_call = next(call for call in worker.calls if call["kind"] == KIND_VULN)
    assert "재현 절차 초안 (실행하지 않음)" in vuln_call["prompt"]
    # WRK-06: 증적 묶음의 루트에서 실행하고 웹 검색은 끈다.
    assert {str(c["cwd"]) for c in worker.calls} == {str(project.directory / "evidence")}
    assert {c["web_search"] for c in worker.calls} == {"disabled"}
    guide = (project.directory / "evidence" / GUIDE).read_text(encoding="utf-8")
    assert "`reports/summary.md`" in guide and "`reports/vuln-C-000001.md`" in guide  # EVD-01
    assert stages.read_snapshot(project.store).reports_done
    again = run_report(project, worker)
    assert again.status == "해당 없음" and len(worker.calls) == 2


def test_rejected_report_is_rewritten_with_the_reason(project):
    """RPT-10: 어긋난 보고서는 사유를 알려 다시 쓰게 한다."""

    def respond(info, output):
        if info["kind"] == KIND_SUMMARY and "불합격한 사유" not in info["prompt"]:
            output["cited_numbers"] = [{"name": "부실 코드 수", "value": 99}]
        return output

    worker = ReportWorker(respond)
    summary = run_report(project, worker)
    assert summary.failed_attempts == 1 and summary.stage == "DONE"
    second = [c for c in worker.calls if c["kind"] == KIND_SUMMARY][1]
    assert "수치가 자료와 다르다: 부실 코드 수" in second["prompt"]
    events = project.store.query("SELECT data FROM events WHERE kind = 'report_rejected'")
    assert len(events) == 1


def test_report_that_never_passes_is_left_out_until_the_user_decides(project):
    def respond(info, output):
        if info["kind"] == KIND_VULN:
            output["markdown"] = output["markdown"].replace("## 한계", "## 제약")
        return output

    summary = run_report(project, ReportWorker(respond))
    assert summary.status == "사용자 확인 대기" and summary.stage == "S4"
    assert "vuln-C-000001.md" not in reports(project)  # 대조를 통과하지 못한 것은 넣지 않는다
    (request,) = project.requests.pending()
    assert request.blocking and "vuln-C-000001.md" in request.reason
    project.requests.respond(request.id, OPTION_EXEMPT)
    worker = ReportWorker()
    final = run_report(project, worker)
    assert final.stage == "DONE" and worker.calls == []
    assert "vuln-C-000001.md" not in reports(project)


def test_interrupted_run_resumes(project):
    """OPS-01."""
    worker = ReportWorker()
    first = run_report(project, worker, should_stop=lambda: len(worker.calls) >= 1)
    assert first.status == "일시 정지" and first.stage == "S4"
    second = run_report(project, worker)
    assert second.stage == "DONE" and worker.kinds() == [KIND_SUMMARY, KIND_VULN]


def test_likely_chains_get_reports_when_configured(tmp_path):
    """RPT-02."""
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        (p.directory / CONFIG_FILENAME).write_text(
            "[report]\ninclude_likely = true\n", encoding="utf-8"
        )
    with open_project(root, "demo") as p:
        p.ids = esc.setup_project(p)
        run_escalate(p, esc.FakeWorker(esc.spec_chain(p)))  # `유력` 등급
        run_report(p, ReportWorker())
        assert "vuln-C-000001.md" in reports(p)


def test_likely_chains_have_no_report_by_default(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        p.ids = esc.setup_project(p)
        run_escalate(p, esc.FakeWorker(esc.spec_chain(p)))
        worker = ReportWorker()
        assert run_report(p, worker).stage == "DONE"
        assert worker.kinds() == [KIND_SUMMARY] and "vuln-C-000001.md" not in reports(p)


def test_rejection_after_completion_rewrites_the_reports(project):
    """ESC-17: 영향받는 체인을 다시 평가한 뒤 보고서를 다시 작성한다."""
    run_report(project, ReportWorker())
    assert "vuln-C-000001.md" in reports(project)
    reject_finding(project, project.ids["host"], "방어 코드가 있다")
    assert stages.read_snapshot(project.store).stage == "S3"
    run_escalate(project, esc.FakeWorker())  # 다시 평가했으나 성립하지 않는다
    assert project.store.get_chain("C-000001").status is ChainStatus.NOT_ESTABLISHED
    worker = ReportWorker()
    summary = run_report(project, worker)
    assert summary.stage == "DONE" and worker.kinds() == [KIND_SUMMARY]
    files = reports(project)
    assert "vuln-C-000001.md" not in files  # 더는 대상이 아닌 보고서는 지운다
    assert f"| {project.ids['host']} | 부실 코드 | 사용자 기각 |" in files[FINDINGS_MD]


def test_report_stage_must_be_reached_first(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        esc.setup_project(p)
        worker = ReportWorker()
        summary = run_report(p, worker)
        assert summary.status == "시작할 수 없음" and worker.calls == []


# ---------------------------------------------------------------- 새 세션 질의 (T4-04)


def test_fresh_session_can_explain_a_finding_from_the_bundle_alone(project):
    """AC-04."""
    export_evidence(project)
    worker = ReportWorker()
    outcome = run_query_check(project, worker, count=2)
    assert outcome["method"] == METHOD_IN_PLACE
    assert (outcome["asked"], outcome["passed"]) == (2, 2)
    asked = [call["finding_id"] for call in worker.calls]
    assert asked == pick_findings(project, 2) == pick_findings(project, 2)
    # 질의에는 묶음 밖의 정보가 없다.
    prompt = worker.calls[0]["prompt"]
    assert "extracted/" not in prompt and "WebHost" not in prompt
    assert project.store.get_meta("evidence_check")[METHOD_IN_PLACE]["passed"] == 2


def test_bundle_still_answers_after_being_moved(project):
    """AC-09."""
    export_evidence(project)
    worker = ReportWorker()
    outcome = run_query_check(project, worker, count=2, moved=True)
    assert outcome["method"] == METHOD_COPY and outcome["passed"] == 2
    evidence = project.directory / "evidence"
    assert all(Path(call["cwd"]) != evidence for call in worker.calls)
    assert not Path(worker.calls[0]["cwd"]).exists()  # 옮겨 둔 것은 점검 뒤에 지운다


def test_answer_that_differs_from_the_record_fails(project):
    export_evidence(project)

    def respond(info, output):
        return output | {"line_start": output["line_start"] + 1, "snippet": "다른 코드"}

    outcome = run_query_check(project, ReportWorker(respond), count=1)
    assert outcome["passed"] == 0
    assert len(outcome["items"][0]["problems"]) == 2


# ---------------------------------------------------------------- 명령줄


def test_export_command(tmp_path):
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        esc.setup_project(p)
    result = CliRunner().invoke(app, ["export", "demo", "--root", str(root)])
    assert result.exit_code == 0 and "findings: 5건" in result.output
    assert (root / "demo" / "evidence" / GUIDE).is_file()
