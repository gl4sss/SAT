"""대시보드의 Flask 앱 (DSH-01 ~ DSH-14).

이 기기의 로컬 주소에서만 열고, 화면의 수치는 모두 상태 저장소에서 읽는다. 바깥의 자원
(글꼴, 스크립트)은 하나도 불러오지 않는다. 화면을 실시간으로 갱신하는 스크립트는 이 앱에
든 파일 하나뿐이고, 이 대시보드의 주소로만 요청을 보낸다.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import re
import secrets
import shutil
import subprocess
import threading
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, abort, g, redirect, render_template, request, url_for
from markupsafe import Markup, escape

from sat.config import DASHBOARD_HOST, ConfigError
from sat.dashboard import queries
from sat.escalate.run import EscalateError, reject_finding, restore_finding
from sat.models.records import ChainStatus
from sat.project import STATE_FILENAME, ProjectError, list_projects, open_project
from sat.resume import resume_summary
from sat.userreq.requests import RequestError

_TICKS = re.compile(r"`([^`\n]+)`")
LOCAL_HOSTS = {"127.0.0.1", "localhost"}
# Tailscale이 기기에 주는 주소의 대역. 이 대역의 주소는 같은 tailnet의 기기에서만 닿는다.
TAILNET_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fd7a:115c:a1e0::/48"),
)
TAILSCALE_PATHS = ("tailscale", "/Applications/Tailscale.app/Contents/MacOS/Tailscale")


class TailnetError(RuntimeError):
    pass


@dataclass(frozen=True)
class Tailnet:
    """이 기기의 Tailscale 주소와 이름. 대시보드를 tailnet에도 열 때 쓴다."""

    addresses: tuple[str, ...]
    names: tuple[str, ...] = field(default=())

    @property
    def hosts(self) -> set[str]:
        return {*self.addresses, *self.names}


def in_tailnet(address: str | None) -> bool:
    try:
        ip = ipaddress.ip_address((address or "").split("%", 1)[0])
    except ValueError:
        return False
    return any(ip in network for network in TAILNET_NETWORKS)


def is_loopback(address: str | None) -> bool:
    try:
        return ipaddress.ip_address((address or "").split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def parse_tailnet(status: dict) -> Tailnet:
    """`tailscale status --json`의 결과에서 이 기기의 주소와 이름을 읽는다."""
    if status.get("BackendState") != "Running":
        raise TailnetError(f"Tailscale이 연결되어 있지 않다 (상태: {status.get('BackendState')})")
    me = status.get("Self") or {}
    addresses = tuple(a for a in me.get("TailscaleIPs") or [] if in_tailnet(a))
    if not addresses:
        raise TailnetError("이 기기의 Tailscale 주소를 찾지 못했다")
    names = []
    full = (me.get("DNSName") or "").rstrip(".").lower()
    if full:
        names += [full, full.split(".", 1)[0]]
    return Tailnet(addresses, tuple(dict.fromkeys(names)))


def detect_tailnet() -> Tailnet:
    """Tailscale 명령으로 이 기기의 주소를 알아낸다. 명령이 없거나 꺼져 있으면 예외를 낸다."""
    command = next((p for p in TAILSCALE_PATHS if shutil.which(p)), None)
    if command is None:
        raise TailnetError("tailscale 명령을 찾을 수 없다")
    try:
        proc = subprocess.run(
            [command, "status", "--json"], capture_output=True, text=True, check=False, timeout=10
        )
        status = json.loads(proc.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        raise TailnetError(f"Tailscale의 상태를 읽지 못했다: {exc}") from exc
    return parse_tailnet(status)


# 화면이 상태를 다시 읽는 간격. 바뀐 구역만 바꿔 끼운다.
REFRESH_MS = 1000


def create_app(root: Path, tailnet: Tailnet | None = None) -> Flask:
    app = Flask(__name__)
    app.config["SAT_ROOT"] = Path(root)
    # 받을 수 있는 주소. tailnet에 열었을 때만 그 주소와 이름이 더해진다.
    allowed_hosts = LOCAL_HOSTS | (tailnet.hosts if tailnet else set())
    # 다른 사이트가 이 주소로 요청을 보내 응답이나 오탐 표시를 대신 하지 못하게 한다.
    app.config["SAT_TOKEN"] = secrets.token_urlsafe(32)

    @app.before_request
    def guard():
        # DSH-14: 이 기기에서 온 요청만 받는다. tailnet에 열었으면 그 대역에서 온 요청도 받는다.
        # 보낸 쪽의 주소와 요청이 가리킨 주소를 둘 다 본다. 이름을 바꿔 이 주소를 가리키게 한
        # 요청도 막는다.
        sender = request.remote_addr
        if not (is_loopback(sender) or (tailnet is not None and in_tailnet(sender))):
            abort(403)
        host = (request.host or "").lower()
        host = host[1 : host.index("]")] if host.startswith("[") else host.rsplit(":", 1)[0]
        if host not in allowed_hosts:
            abort(403)
        if request.method == "POST":
            sent = request.form.get("token", "")
            if not hmac.compare_digest(sent, app.config["SAT_TOKEN"]):
                abort(403)
            origin = request.headers.get("Origin")
            if origin and urlsplit(origin).hostname not in allowed_hosts:
                abort(403)

    @app.after_request
    def harden(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; "
            "img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        # `no-referrer`로 두면 브라우저가 이 화면의 양식 제출에도 Origin을 `null`로 보내,
        # 아래의 출처 확인에 걸린다. 같은 출처에는 알리고 다른 출처에는 알리지 않게 둔다.
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.teardown_request
    def close(_exc):
        project = g.pop("project", None)
        if project is not None:
            project.close()

    @app.context_processor
    def common():
        return {"token": app.config["SAT_TOKEN"], "refresh_ms": REFRESH_MS}

    @app.template_filter("num")
    def num(value) -> str:
        if value is None:
            return "-"
        if isinstance(value, float):
            return f"{value:,.1f}"
        return f"{value:,}"

    @app.template_filter("ticks")
    def ticks(value: str) -> Markup:
        """글 안의 `코드` 표기를 화면의 코드 글꼴로 바꾼다. 내용은 먼저 이스케이프한다."""
        return Markup(_TICKS.sub(r"<code>\1</code>", str(escape(value))))

    @app.template_filter("percent")
    def percent(value) -> str:
        return "-" if value is None else f"{value * 100:.1f}%"

    def project_of(name: str):
        """이름으로 프로젝트를 연다. 프로젝트 폴더로 실제 있는 이름만 받는다."""
        root = app.config["SAT_ROOT"]
        if "/" in name or "\\" in name or name in (".", ".."):
            abort(404)
        if not (root / name / STATE_FILENAME).is_file():
            abort(404)
        try:
            g.project = open_project(root, name)
        except (ProjectError, ConfigError):
            abort(404)
        return g.project

    def page_number() -> int:
        try:
            return max(int(request.args.get("page", "1")), 1)
        except ValueError:
            return 1

    def render(template: str, project, **context):
        return render_template(
            template, name=project.name, top=queries.top_metrics(project), **context
        )

    # ------------------------------------------------------------ 프로젝트 목록 (DSH-10)

    @app.get("/")
    def index():
        return render_template("index.html", projects=list_projects(app.config["SAT_ROOT"]))

    # ------------------------------------------------------------ 개요 (DSH-05, DSH-10)

    @app.get("/p/<name>/")
    def overview(name: str):
        project = project_of(name)
        return render(
            "overview.html",
            project,
            section="overview",
            resume=resume_summary(project),
            gates=queries.gates(project),
        )

    # ------------------------------------------------------------ 제외 현황과 품질 (DSH-06, 11, 12)

    @app.get("/p/<name>/scope")
    def scope(name: str):
        project = project_of(name)
        label = request.args.get("label", "")
        listing = queries.excluded_units(project, label, page_number()) if label else None
        return render(
            "scope.html",
            project,
            section="scope",
            counts=queries.scope_counts(project),
            listing=listing,
        )

    @app.get("/p/<name>/quality")
    def quality(name: str):
        project = project_of(name)
        return render("quality.html", project, section="quality", q=queries.quality(project))

    # ------------------------------------------------------------ 막힌 작업

    @app.get("/p/<name>/blocked")
    def blocked(name: str):
        project = project_of(name)
        return render(
            "blocked.html", project, section="blocked", items=queries.blocked_calls(project)
        )

    @app.get("/p/<name>/blocked/<key>")
    def blocked_one(name: str, key: str):
        project = project_of(name)
        detail = queries.blocked_detail(project, key)
        if detail is None:
            abort(404)
        return render("blocked_one.html", project, section="blocked", d=detail)

    # ------------------------------------------------------------ 사용자 요청 (DSH-07)

    @app.get("/p/<name>/requests")
    def requests_view(name: str):
        project = project_of(name)
        history = project.requests.history()
        return render(
            "requests.html",
            project,
            section="requests",
            pending=[r for r in history if r.response is None],
            answered=[r for r in reversed(history) if r.response is not None],
            deadlines=queries.request_deadlines(project),
            error=request.args.get("error"),
        )

    @app.post("/p/<name>/requests/<request_id>")
    def respond(name: str, request_id: str):
        project = project_of(name)
        choice = request.form.get("choice", "")
        note = request.form.get("note", "").strip() or None
        try:
            project.requests.respond(request_id, choice, note)
        except RequestError as exc:
            return redirect(url_for("requests_view", name=name, error=str(exc)))
        return redirect(url_for("requests_view", name=name))

    # ------------------------------------------------------------ 발견 (DSH-08, DSH-13)

    @app.get("/p/<name>/findings")
    def findings(name: str):
        project = project_of(name)
        chosen = {
            key: request.args.get(key, "").strip() for key in ("kind", "status", "category", "q")
        }
        listing = queries.findings_page(
            project,
            kind=chosen["kind"],
            status=chosen["status"],
            category=chosen["category"],
            text=chosen["q"],
            page=page_number(),
        )
        return render(
            "findings.html",
            project,
            section="findings",
            listing=listing,
            filters=queries.finding_filters(project),
            chosen=chosen,
        )

    @app.get("/p/<name>/findings/<finding_id>")
    def finding(name: str, finding_id: str):
        project = project_of(name)
        detail = queries.finding_detail(project, finding_id)
        if detail is None:
            abort(404)
        return render(
            "finding.html", project, section="findings", d=detail, error=request.args.get("error")
        )

    @app.post("/p/<name>/findings/<finding_id>/reject")
    def reject(name: str, finding_id: str):
        project = project_of(name)
        try:
            reject_finding(project, finding_id, request.form.get("reason", ""))
        except EscalateError as exc:
            return redirect(url_for("finding", name=name, finding_id=finding_id, error=str(exc)))
        return redirect(url_for("finding", name=name, finding_id=finding_id))

    @app.post("/p/<name>/findings/<finding_id>/restore")
    def restore(name: str, finding_id: str):
        project = project_of(name)
        try:
            restore_finding(project, finding_id, request.form.get("reason", ""))
        except EscalateError as exc:
            return redirect(url_for("finding", name=name, finding_id=finding_id, error=str(exc)))
        return redirect(url_for("finding", name=name, finding_id=finding_id))

    # ------------------------------------------------------------ 체인 (DSH-08)

    @app.get("/p/<name>/chains")
    def chains(name: str):
        project = project_of(name)
        status = request.args.get("status", "")
        if status and status not in [s.value for s in ChainStatus]:
            status = ""
        return render(
            "chains.html",
            project,
            section="chains",
            c=queries.chains_page(
                project,
                status=status,
                sort=request.args.get("sort", ""),
                attackers=request.args.getlist("attacker"),
            ),
            chosen=status,
        )

    @app.get("/p/<name>/chains/<chain_id>")
    def chain(name: str, chain_id: str):
        project = project_of(name)
        detail = queries.chain_detail(project, chain_id)
        if detail is None:
            abort(404)
        return render("chain.html", project, section="chains", d=detail)

    # ------------------------------------------------------------ 보고서

    @app.get("/p/<name>/reports")
    def reports(name: str):
        project = project_of(name)
        files = queries.report_files(project)
        chosen = request.args.get("file", "")
        text = queries.report_text(project, chosen) if chosen else None
        if chosen and text is None:
            abort(404)
        return render(
            "reports.html", project, section="reports", files=files, chosen=chosen, text=text
        )

    return app


def run_dashboard(root: Path, port: int, tailnet: Tailnet | None = None) -> None:
    """DSH-14: 로컬 주소에 연다. `tailnet`을 주면 이 기기의 Tailscale 주소에도 연다.

    모든 주소(0.0.0.0)에 여는 일은 없다. 같은 공유기에 물린 기기에서는 닿지 않는다.
    """
    from werkzeug.serving import make_server

    app = create_app(root, tailnet)
    hosts = [DASHBOARD_HOST, *(tailnet.addresses if tailnet else ())]
    servers = [make_server(host, port, app, threaded=True) for host in hosts]
    threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in servers]
    for thread in threads:
        thread.start()
    try:
        for thread in threads:
            while thread.is_alive():
                thread.join(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        for server in servers:
            server.shutdown()
