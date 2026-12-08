"""5단계 대시보드 (T5-01 ~ T5-06)."""

from __future__ import annotations

import re

import pytest

import test_escalate as esc
import test_report as rep
from helpers import make_unit
from sat.config import DASHBOARD_HOST
from sat.dashboard.app import create_app
from sat.escalate.run import EscalateError, reject_finding, restore_finding, run_escalate
from sat.models.records import ChainStatus, FindingStatus
from sat.orchestrator import stages
from sat.project import create_project, open_project
from sat.report.run import run_report
from sat.resume import resume_summary
from sat.userreq.requests import OPTION_PROCEED

LOCAL = f"http://{DASHBOARD_HOST}:8765"


@pytest.fixture
def root(tmp_path):
    """보고서까지 끝난 프로젝트 하나와, 막 만든 프로젝트 하나."""
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        p.ids = esc.setup_project(p)
        rep.add_secret_finding(p)
        run_escalate(p, esc.FakeWorker(rep.confirmed(p)))
        run_report(p, rep.ReportWorker())
    create_project(root, "fresh").close()
    return root


@pytest.fixture
def client(root):
    app = create_app(root)
    app.testing = True
    client = app.test_client()
    client.token = app.config["SAT_TOKEN"]
    return client


def get(client, path: str):
    return client.get(path, base_url=LOCAL)


def post(client, path: str, **form):
    return client.post(path, base_url=LOCAL, data={"token": client.token, **form})


def text(response) -> str:
    return response.get_data(as_text=True)


# ---------------------------------------------------------------- 뼈대 (T5-01)


def test_only_the_local_address_is_served(client):
    """DSH-14, AC-24."""
    assert DASHBOARD_HOST == "127.0.0.1"
    assert get(client, "/").status_code == 200
    assert client.get("/", base_url="http://localhost:8765").status_code == 200
    for outside in ("http://192.168.0.10:8765", "http://attacker.example", "http://0.0.0.0:8765"):
        assert client.get("/", base_url=outside).status_code == 403


def test_pages_load_nothing_from_outside(client):
    page = get(client, "/p/demo/")
    policy = page.headers["Content-Security-Policy"]
    assert "default-src 'none'" in policy
    assert "script-src 'self'" in policy and "connect-src 'self'" in policy
    body = text(page)
    assert "style=" not in body
    assert not re.search(r"(src|href)=\"https?://", body)
    # 스크립트는 이 앱에 든 파일 하나뿐이고, 화면 안에 적어 넣은 스크립트는 없다.
    assert re.findall(r"<script[^>]*>", body) == ['<script src="/static/live.js" defer>']


def test_pages_refresh_themselves_every_second(client):
    """화면이 1초마다 상태를 다시 읽어, 표시해 둔 구역만 바꿔 끼운다."""
    for path in ("/", "/p/demo/", "/p/demo/findings", "/p/demo/chains/C-000001"):
        body = text(get(client, path))
        assert 'data-refresh-ms="1000"' in body and 'data-live="main"' in body, path
        assert "http-equiv" not in body  # 화면 전체를 다시 그리지 않는다
    body = text(get(client, "/p/demo/"))
    for region in ("stage", "metrics", "tabs", "main"):
        assert f'data-live="{region}"' in body
    script = get(client, "/static/live.js")
    assert script.status_code == 200
    source = text(script)
    assert "window.location.href" in source and "http://" not in source and "https://" not in source


def test_changes_need_the_token_and_a_local_origin(client):
    path = "/p/demo/findings/F-000001/reject"
    assert client.post(path, base_url=LOCAL, data={"reason": "x"}).status_code == 403
    forged = client.post(
        path,
        base_url=LOCAL,
        data={"token": client.token, "reason": "x"},
        headers={"Origin": "http://attacker.example"},
    )
    assert forged.status_code == 403


def test_form_sent_from_the_dashboard_itself_is_accepted(root, client):
    """브라우저가 양식 제출에 붙이는 출처가 이 대시보드이면 받는다."""
    page = get(client, "/p/demo/findings/F-000005")
    # `no-referrer`이면 브라우저가 같은 화면의 제출에도 출처를 `null`로 보낸다.
    assert page.headers["Referrer-Policy"] == "same-origin"
    path = "/p/demo/findings/F-000005/reject"
    form = {"token": client.token, "reason": "쓰이지 않는 코드"}
    for origin in ("null", "http://127.0.0.1.attacker.example"):
        refused = client.post(path, base_url=LOCAL, data=form, headers={"Origin": origin})
        assert refused.status_code == 403, origin
    accepted = client.post(path, base_url=LOCAL, data=form, headers={"Origin": LOCAL})
    assert accepted.status_code == 302
    with open_project(root, "demo") as p:
        assert p.store.get_finding("F-000005").status is FindingStatus.USER_REJECTED


def test_unknown_project_and_records_are_not_found(client):
    for path in (
        "/p/none/",
        "/p/../",
        "/p/demo/findings/F-999999",
        "/p/demo/chains/C-999999",
        "/p/demo/reports?file=../state.sqlite",
    ):
        assert get(client, path).status_code == 404


# ---------------------------------------------------------------- 상단 지표와 단계 (T5-02)


def test_three_metrics_are_on_every_project_page(root, client):
    """DSH-01 ~ DSH-04, AC-07."""
    with open_project(root, "demo") as p:
        for finding_id, group in (("F-000001", "G-a"), ("F-000002", "G-a"), ("F-000003", "G-b")):
            finding = p.store.get_finding(finding_id)
            p.store.save_finding(finding.model_copy(update={"group_id": group}))
    pages = [
        "",
        "requests",
        "findings",
        "findings/F-000001",
        "chains",
        "chains/C-000001",
        "scope",
        "quality",
        "reports",
    ]
    for page in pages:
        body = text(get(client, f"/p/demo/{page}"))
        for label in ("커버리지", "부실 코드", "취약점 발생 가능성"):
            assert label in body, page
    body = text(get(client, "/p/demo/"))
    assert "완료 0 / 전체 8 단위" in body  # DSH-02
    assert "그룹 2개" in body and "체인에 든 것 3건" in body  # DSH-03
    assert "<b>1</b> 확정(정적)" in body  # DSH-04


def test_likelihood_is_not_assessed_before_the_chaining_stage(client):
    body = text(get(client, "/p/fresh/"))
    assert "미평가" in body and "확정(정적)" not in body


def test_overview_shows_gates_and_the_next_step(client):
    """DSH-05, DSH-10, OPS-10."""
    fresh = text(get(client, "/p/fresh/"))
    assert "S1 코드 추출" in fresh and "미충족" in fresh
    assert "사용자가 검토 시작을 확인하지 않았다" in fresh
    assert "sat add fresh" in fresh
    done = text(get(client, "/p/demo/"))
    assert "DONE 완료" in done and "evidence/reports/" in done
    assert "미충족" not in done


def test_rejected_finding_is_not_counted(root, client):
    """DSH-03: 사용자가 오탐으로 표시한 건은 세지 않는다."""
    before = text(get(client, "/p/demo/"))
    assert re.search(r'metric-value">6<span', before)
    with open_project(root, "demo") as p:
        reject_finding(p, "F-000005", "쓰이지 않는 코드")
    assert re.search(r'metric-value">5<span', text(get(client, "/p/demo/")))


# ---------------------------------------------------------------- 제외 현황과 품질 (T5-03)


def test_exclusions_are_counted_and_listed(root, client):
    """DSH-06."""
    with open_project(root, "demo") as p:
        p.store.add_units(
            [
                make_unit(
                    50 + n,
                    scope="제외",
                    exclusion_reason="식별된 오픈소스",
                    scope_evidence="zlib의 함수와 이름이 같다",
                    symbol=f"inflate_table_{n}",
                )
                for n in range(3)
            ]
        )
    body = text(get(client, "/p/demo/scope"))
    assert "식별된 오픈소스" in body and ">3<" in body
    listed = text(get(client, "/p/demo/scope?label=식별된 오픈소스"))
    assert "inflate_table_0" in listed and "zlib의 함수와 이름이 같다" in listed


def test_quality_shows_miss_rates_failures_and_usage(root, client):
    """DSH-11, DSH-12, AC-16."""
    with open_project(root, "demo") as p:
        p.store.set_meta(
            "recheck_result",
            {
                "status": "완료",
                "sample_units": 4,
                "threshold": 0.1,
                "full_recheck_kinds": [],
                "by_kind": {
                    "네이티브 코드": {"sampled": 4, "rechecked": 4, "missed": 1, "miss_rate": 0.25}
                },
            },
        )
    body = text(get(client, "/p/demo/quality"))
    assert "네이티브 코드" in body and "25.0%" in body
    assert "취약점 키우기" in body and "실패율" in body
    assert "입력 토큰" in body and "실패하거나 거부된 호출" in body


# ---------------------------------------------------------------- 막힌 작업


root_ids: dict[str, str] = {}  # 막힌 묶음이 맡았던 발견의 ID


@pytest.fixture
def blocked_root(tmp_path):
    """묶음 하나의 첫 호출이 제공자의 안전 필터에 막혔던 프로젝트."""
    root = tmp_path / "projects"
    root_ids.clear()
    with create_project(root, "demo") as p:
        p.ids = esc.setup_project(p)
        run_escalate(p, esc.FakeWorker(esc.blocked_once(p)))
        root_ids["header"] = p.ids["header"]
    return root


def client_of(root):
    app = create_app(root)
    app.testing = True
    return app.test_client()


def test_blocked_work_has_its_own_tab_with_what_came_before_the_block(blocked_root):
    """막힌 작업을 따로 모아, 맡긴 일과 워커가 막히기 전까지 한 일을 보여 준다."""
    client = client_of(blocked_root)
    with open_project(blocked_root, "demo") as p:
        (event,) = esc.events(p, "worker_call_failed")
    header = root_ids["header"]
    overview = text(get(client, "/p/demo/"))
    assert "막힌 작업" in overview and '<span class="count">1</span>' in overview

    listing = text(get(client, "/p/demo/blocked"))
    key = event["record"].removesuffix(".json")
    assert event["work_unit"] in listing and f"/p/demo/blocked/{key}" in listing
    assert "취약점 키우기" in listing and "다시 시도해 끝남" in listing and "2개 항목" in listing

    detail = text(get(client, f"/p/demo/blocked/{key}"))
    assert esc.FLAGGED in detail
    # 맡긴 것: 발견마다 발견 화면으로 가는 길과 단독 평가 여부.
    assert f"/p/demo/findings/{header}" in detail and "단독 평가 대상" in detail
    # 막히기 전까지 한 일과 보낸 프롬프트.
    assert "sed -n 1,9p recv.c" in detail and "len = *(buf + 2);" in detail
    assert "길이를 검사하지 않는다" in detail and "실행한 명령" in detail
    assert "보낸 프롬프트" in detail and "## 할당된 발견" in detail
    assert f".cache/blocked/{key}.json" in detail


def test_blocks_from_before_the_records_are_listed_from_the_work_unit(blocked_root):
    """기록을 남기기 전에 막힌 것은 작업 단위의 마지막 오류로 찾는다. 맡긴 일만 보인다."""
    with open_project(blocked_root, "demo") as p:
        for path in (p.directory / ".cache" / "blocked").glob("*.json"):
            path.unlink()
        wu = next(
            w for w in p.queue.list("S3") if root_ids["header"] in w.payload.get("assess_ids", [])
        )
        p.queue.retire(wu.id, f"작업 둘로 나눔. 마지막 오류: {esc.FLAGGED}")
    client = client_of(blocked_root)
    listing = text(get(client, "/p/demo/blocked"))
    assert f"/p/demo/blocked/wu-{wu.id}" in listing and "닫음" in listing and "없음" in listing
    detail = text(get(client, f"/p/demo/blocked/wu-{wu.id}"))
    assert "워커가 한 일은 남아 있지 않다" in detail and "단독 평가 대상" in detail
    assert "보낸 프롬프트" not in detail


def test_no_blocked_work_and_unknown_records(client):
    body = text(get(client, "/p/demo/blocked"))
    assert "안전 필터에 막힌 작업이 없다" in body and '<span class="count">' not in body
    for key in ("S3-000001-1-x", "wu-S3-999999", "..%2F..%2Fstate"):
        assert get(client, f"/p/demo/blocked/{key}").status_code == 404


# ---------------------------------------------------------------- 사용자 요청 (T5-04)


def test_requests_closed_by_default_show_when_they_close(root, client):
    """REV-13: 응답이 없으면 기본값으로 닫히는 요청에는 닫히는 시각을 실어 남은 시간을 세게 한다."""
    from datetime import datetime

    from sat.userreq.requests import OPTION_SKIP, OPTION_SUPPLIED, UNOBTAINED_KEY

    with open_project(root, "demo") as p:
        timed = p.requests.create(
            type="자료 공급",
            reason="실행 중에 코드를 내려받는다.",
            todo="넣거나 넘어간다.",
            options=[OPTION_SUPPLIED, OPTION_SKIP],
            dedupe_key=f"{UNOBTAINED_KEY}{esc.path_of('recv')}",
        )
        other = p.requests.create(
            type="판단",
            reason="시험 실행을 마쳤다.",
            todo="진행할지 고른다.",
            options=[OPTION_PROCEED, "중단"],
        )
        due = int(datetime.fromisoformat(timed.created_at).timestamp()) + 60
    body = text(get(client, "/p/demo/requests"))
    assert body.count("data-deadline=") == 1  # 기본값이 있는 요청에만 붙는다
    assert f'data-deadline="{due}" data-choice="{OPTION_SKIP}"' in body
    assert "응답이 없으면 60초 뒤" in body and other.id in body
    script = text(get(client, "/static/live.js"))
    assert "data-deadline" in script and "자동 응답" in script


def test_request_is_answered_from_the_dashboard(root, client):
    """DSH-07, REQ-12: 화면에서 응답하면 막혀 있던 작업이 풀린다."""
    with open_project(root, "demo") as p:
        (wu,) = esc.work_units_for_test(p)
        request = p.requests.create(
            type="판단",
            reason="시험 실행을 마쳤다.",
            todo="진행할지 고른다.",
            options=[OPTION_PROCEED, "중단"],
            affected_work_units=[wu],
        )
        assert p.queue.get(wu).state == "blocked"
    body = text(get(client, "/p/demo/requests"))
    assert request.id in body and "차단" in body and "시험 실행을 마쳤다." in body
    assert 'class="count alert">1<' in text(get(client, "/p/demo/"))
    bad = post(client, f"/p/demo/requests/{request.id}", choice="없는 선택지")
    assert "선택지에 없는 응답" in text(get(client, bad.headers["Location"]))
    done = post(client, f"/p/demo/requests/{request.id}", choice=OPTION_PROCEED, note="확인함")
    assert done.status_code == 302
    with open_project(root, "demo") as p:
        answered = p.requests.get(request.id)
        assert (answered.response, answered.response_note) == (OPTION_PROCEED, "확인함")
        assert p.queue.get(wu).state == "pending"
    assert "응답을 기다리는 요청이 없다" in text(get(client, "/p/demo/requests"))


# ---------------------------------------------------------------- 발견과 체인 (T5-05)


def test_findings_are_listed_filtered_and_opened(client):
    """DSH-08."""
    body = text(get(client, "/p/demo/findings"))
    assert "6건" in body and "F-000001" in body and "C-000001" in body
    assert "F-000002" not in text(get(client, "/p/demo/findings?q=recv.c"))
    assert "0건" in text(get(client, "/p/demo/findings?kind=진입점"))
    detail = text(get(client, "/p/demo/findings/F-000001"))
    assert "len = *(unsigned __int16 *)(buf + 2);" in detail and 'class="line marked"' in detail
    assert "능력의 설명" in detail and "단독 평가" in detail
    assert "snippet" not in detail and "스니펫 해시" in detail


def test_secrets_are_masked_on_screen(client):
    """RPT-06."""
    detail = text(get(client, "/p/demo/findings/F-000006"))
    assert "demo****" in detail and "demo-secret-0123456789abcdef" not in detail


def test_chains_show_impact_links_and_source(client):
    """DSH-08."""
    listing = text(get(client, "/p/demo/chains"))
    assert "C-000001" in listing and "<b>높음</b>" in listing and "빠진 고리" in listing
    detail = text(get(client, "/p/demo/chains/C-000001"))
    assert detail.count("원문으로 확인함") == 3
    assert "memcpy(body, buf + 8, len);" in detail and "vuln-C-000001.md" in detail
    assert rep.REPRO in detail
    report = text(get(client, "/p/demo/reports?file=vuln-C-000001.md"))
    assert "## 한계" in report


def test_chains_can_be_sorted_by_impact(root, client):
    """DSH-08: 체인이 많을 때 영향이 큰 것부터 본다. 기본이 영향 순이고, 바꿀 수 있다."""
    from sat.models.records import Chain

    with open_project(root, "demo") as p:
        base = p.store.get_chain("C-000001")  # 확정(정적), 높음

        def add(chain_id: str, likelihood: str, impact: str) -> None:
            data = base.model_dump()
            data.update(id=chain_id, repro_draft=None)
            data["likelihood"] = {"grade": likelihood, "rationale": "근거"}
            data["impact"] = {"grade": impact, "rationale": "근거"}
            data["links"] = [dict(link, verified=False) for link in data["links"]]
            p.store.save_chain(Chain.model_validate(data))

        add("C-000002", "가능", "치명")
        add("C-000003", "유력", "낮음")
        add("C-000004", "유력", "높음")

    def order(query: str) -> list[str]:
        body = text(get(client, f"/p/demo/chains{query}"))
        table = body.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
        return re.findall(r">(C-\d{6})</a>", table)

    assert order("") == [
        "C-000002",
        "C-000001",
        "C-000004",
        "C-000003",
    ]  # 치명, 높음(확정, 유력), 낮음
    assert order("?sort=impact") == order("")
    assert order("?sort=likelihood") == ["C-000001", "C-000004", "C-000003", "C-000002"]
    assert order("?sort=id") == ["C-000001", "C-000002", "C-000003", "C-000004"]
    assert order("?sort=nonsense") == order("")
    body = text(get(client, "/p/demo/chains?sort=likelihood"))
    assert '<option value="likelihood" selected>발생 가능성이 높은 순</option>' in body


def test_false_positive_mark_and_its_undo(root, client):
    """DSH-13, T5-05의 완료 기준."""
    marked = post(client, "/p/demo/findings/F-000002/reject", reason="크기 검사가 충분하다")
    assert marked.status_code == 302
    with open_project(root, "demo") as p:
        finding = p.store.get_finding("F-000002")
        assert finding.status is FindingStatus.USER_REJECTED and finding.status_at
        assert finding.status_reason == "크기 검사가 충분하다"
        # 다시 평가로 이어진다.
        assert p.store.get_chain("C-000001").status is ChainStatus.NEEDS_REEVALUATION
        assert stages.read_snapshot(p.store).stage == "S3"
    detail = text(get(client, "/p/demo/findings/F-000002"))
    assert "크기 검사가 충분하다" in detail and "표시 되돌리기" in detail
    assert "재평가 필요" in text(get(client, "/p/demo/chains"))
    empty = post(client, "/p/demo/findings/F-000001/reject", reason=" ")
    assert "사유를 적어야 한다" in text(get(client, empty.headers["Location"]))

    undone = post(client, "/p/demo/findings/F-000002/restore", reason="다시 보니 맞다")
    assert undone.status_code == 302
    with open_project(root, "demo") as p:
        assert p.store.get_finding("F-000002").status is FindingStatus.REGISTERED
        events = p.store.query("SELECT data FROM events WHERE kind = 'finding_restored'")
        assert len(events) == 1


def test_restored_finding_returns_to_the_chain_when_reevaluated(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        ids = p.ids = esc.setup_project(p)
        run_escalate(p, esc.FakeWorker(esc.spec_chain(p)))
        reject_finding(p, ids["alloc"], "오탐")
        run_escalate(p, esc.FakeWorker())  # 그 발견 없이는 성립하지 않는다
        assert p.store.get_chain("C-000001").status is ChainStatus.NOT_ESTABLISHED
        with pytest.raises(EscalateError):
            restore_finding(p, ids["header"], "표시된 적이 없다")
        assert restore_finding(p, ids["alloc"], "되돌림") == ["C-000001"]
        assert stages.read_snapshot(p.store).stage == "S3"

        def respond(info, default):
            assert ids["alloc"] in info["findings"]  # 되돌린 발견을 다시 재료로 준다
            default["chains"] = [
                esc.chain_draft(
                    [ids["header"], ids["alloc"], ids["copy"]], replaces=info["chain_id"]
                )
            ]
            return default

        worker = esc.FakeWorker(respond)
        run_escalate(p, worker)
        assert worker.kinds() == [esc.KIND_REEVAL]
        assert p.store.get_chain("C-000001").status is ChainStatus.ESTABLISHED


# ---------------------------------------------------------------- 프로젝트 목록 (T5-06)


def test_project_list_shows_what_the_spec_asks(client):
    """DSH-10, OPS-06."""
    body = text(get(client, "/"))
    for part in ("demo", "fresh", "DONE", "S1", "마지막 작업", "대기 요청", "커버리지"):
        assert part in body


def test_resume_summary_names_the_next_command(root):
    """OPS-10."""
    with open_project(root, "fresh") as p:
        summary = resume_summary(p)
        assert summary.stage == "S1" and "sat add fresh" in summary.next_steps[0]
        assert summary.last_event == "프로젝트를 만듦"
        p.store.add_units([make_unit(1)])
        p.store.set_meta(stages.META_REVIEW_CONFIRMED, True)
        p.store.set_meta(stages.META_STAGE, "S2")
        assert "sat review fresh" in resume_summary(p).next_steps[0]
        p.requests.create(type="판단", reason="r", todo="t", options=[OPTION_PROCEED])
        assert "차단 요청 1건" in resume_summary(p).next_steps[0]


# ---------------------------------------------------------------- tailnet (DSH-14)

TAIL = "100.101.102.103"
TAIL_URL = f"http://{TAIL}:8765"


def tailnet_client(root):
    from sat.dashboard.app import Tailnet

    app = create_app(root, Tailnet((TAIL, "fd7a:115c:a1e0::1"), ("mac.tail1234.ts.net", "mac")))
    app.config["TESTING"] = True
    return app.test_client(), app.config["SAT_TOKEN"]


def test_tailnet_access_is_off_unless_asked(root, client):
    """기본은 이 기기에서만 열린다. tailnet의 주소로 온 요청은 받지 않는다."""
    from_tailnet = {"REMOTE_ADDR": "100.99.1.2"}
    assert client.get("/", base_url=TAIL_URL, environ_base=from_tailnet).status_code == 403
    assert client.get("/", base_url=LOCAL, environ_base=from_tailnet).status_code == 403


def test_tailnet_devices_can_open_it_when_asked(root):
    client, token = tailnet_client(root)
    peer = {"REMOTE_ADDR": "100.99.1.2"}
    assert client.get("/", base_url=TAIL_URL, environ_base=peer).status_code == 200
    by_name = client.get("/", base_url="http://mac.tail1234.ts.net:8765", environ_base=peer)
    assert by_name.status_code == 200
    v6 = {"REMOTE_ADDR": "fd7a:115c:a1e0::9"}
    assert (
        client.get("/", base_url="http://[fd7a:115c:a1e0::1]:8765", environ_base=v6).status_code
        == 200
    )
    assert client.get("/", base_url=LOCAL).status_code == 200  # 이 기기에서는 그대로 열린다

    # 같은 공유기의 기기나 바깥에서 온 요청은 주소를 맞춰 보내도 받지 않는다.
    for outsider in ("192.168.0.7", "8.8.8.8", "100.128.0.1", "not-an-address"):
        refused = client.get("/", base_url=TAIL_URL, environ_base={"REMOTE_ADDR": outsider})
        assert refused.status_code == 403, outsider
    # tailnet의 기기가 다른 이름으로 이 주소를 가리켜도 받지 않는다.
    assert (
        client.get("/", base_url="http://evil.example:8765", environ_base=peer).status_code == 403
    )

    # 응답도 할 수 있다. 토큰과 출처 확인은 그대로이다.
    with open_project(root, "demo") as p:
        request = p.requests.create(
            type="판단", reason="묻는다.", todo="고른다.", options=[OPTION_PROCEED, "중단"]
        )
    path = f"/p/demo/requests/{request.id}"
    form = {"choice": OPTION_PROCEED}
    no_token = client.post(path, base_url=TAIL_URL, environ_base=peer, data=form)
    assert no_token.status_code == 403
    forged = client.post(
        path,
        base_url=TAIL_URL,
        environ_base=peer,
        data=form | {"token": token},
        headers={"Origin": "http://evil.example"},
    )
    assert forged.status_code == 403
    done = client.post(
        path,
        base_url=TAIL_URL,
        environ_base=peer,
        data=form | {"token": token},
        headers={"Origin": TAIL_URL},
    )
    assert done.status_code == 302


def test_tailnet_addresses_are_read_from_the_status():
    from sat.dashboard.app import TailnetError, parse_tailnet

    status = {
        "BackendState": "Running",
        "Self": {
            "TailscaleIPs": ["100.101.102.103", "fd7a:115c:a1e0::1", "192.168.0.5"],
            "DNSName": "Mac.tail1234.ts.net.",
        },
    }
    tailnet = parse_tailnet(status)
    assert tailnet.addresses == ("100.101.102.103", "fd7a:115c:a1e0::1")  # 대역 밖의 주소는 뺀다
    assert tailnet.names == ("mac.tail1234.ts.net", "mac")
    with pytest.raises(TailnetError, match="연결되어 있지 않다"):
        parse_tailnet({"BackendState": "Stopped", "Self": {}})
    with pytest.raises(TailnetError, match="주소를 찾지 못했다"):
        parse_tailnet({"BackendState": "Running", "Self": {"TailscaleIPs": []}})


def test_no_tailnet_address_is_written_into_the_repository():
    """이 기기의 Tailscale 주소와 이름은 실행할 때 읽어 쓰고, 저장소의 파일에는 적지 않는다.

    공개 저장소에 올라가는 파일에 그 대역의 주소나 `ts.net` 이름이 있으면 실패한다. 대역 자체를
    나타내는 값과, 이 시험 파일에 지어 적은 값만 예외이다.
    """
    from pathlib import Path

    repo = Path(__file__).resolve().parents[1]
    address = re.compile(
        r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"
        r"|\bfd7a:115c:a1e0:[0-9a-f:]+|\b[a-z0-9-]+\.[a-z0-9-]+\.ts\.net\b",
        re.IGNORECASE,
    )
    allowed = {"100.64.0.0", "fd7a:115c:a1e0::"}  # 대역의 시작 주소
    found = []
    for folder in ("src", "schemas"):
        for path in sorted((repo / folder).rglob("*")):
            if not path.is_file() or path.suffix in (".pyc",):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            found += [(path.name, m) for m in address.findall(text) if m not in allowed]
    for name in ("README.md", "pyproject.toml", ".gitignore"):
        text = (repo / name).read_text(encoding="utf-8")
        found += [(name, m) for m in address.findall(text) if m not in allowed]
    assert found == []


def test_chains_can_be_filtered_by_attacker_model(root, client):
    """DSH-08: 고른 공격자 전제만으로 되는 체인만 본다.

    전제 하나를 빼면 그것이 필요한 체인이 빠진다.
    """
    from urllib.parse import quote

    from sat.models.records import AttackerModel, Chain

    app, server, user = (
        "같은 기기의 낮은 권한 프로세스",
        "원격 입력 제공자",
        "물리 접근",
    )
    with open_project(root, "demo") as p:
        base = p.store.get_chain("C-000001")

        def add(chain_id: str, models: list[str]) -> None:
            data = base.model_dump()
            data.update(id=chain_id, repro_draft=None, attacker_model=models)
            data["likelihood"] = {"grade": "유력", "rationale": "근거"}
            p.store.save_chain(Chain.model_validate(data))

        add("C-000001", [user])
        add("C-000002", [server])
        add("C-000003", [app, server])
        add("C-000004", [app])

    def listed(*models: str) -> set[str]:
        query = "&".join(f"attacker={quote(model)}" for model in models)
        body = text(get(client, f"/p/demo/chains?{query}"))
        table = body.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
        return set(re.findall(r">(C-\d{6})</a>", table))

    everything = {"C-000001", "C-000002", "C-000003", "C-000004"}
    assert listed() == everything  # 고르지 않으면 모두 보인다
    assert listed(server) == {"C-000002"}  # 서버만으로 되는 체인
    assert listed(app, user) == {"C-000001", "C-000004"}  # 서버가 필요한 체인은 모두 빠진다
    assert listed(app, server) == {"C-000002", "C-000003", "C-000004"}
    assert listed("없는 전제") == everything
    body = text(get(client, f"/p/demo/chains?attacker={quote(app)}"))
    boxes = re.findall(r'name="attacker" value="([^"]+)" (checked)?', body)
    assert len(boxes) == len(AttackerModel) and [value for value, on in boxes if on] == [app]


def test_project_list_opens_even_when_a_project_cannot_be_read(root):
    """옛 형식의 설정 파일이 남은 프로젝트가 있어도 첫 화면이 열린다."""
    (root / "fresh" / "sat.toml").write_text('[tools]\njadx_max_heap = "4g"\n', encoding="utf-8")
    app = create_app(root)
    app.testing = True
    response = get(app.test_client(), "/")
    assert response.status_code == 200
    body = text(response)
    assert "demo" in body and "읽지 못함: sat.toml의 값이 잘못되었다" in body
    assert 'href="/p/fresh/"' not in response.get_data(as_text=True)
