"""알려진 취약점 대조 (SCP-10, SCP-11).

앱 안에 남아 있는 버전 표기로 서드파티 라이브러리의 버전을 식별하고, 공개 취약점
데이터베이스 OSV와 대조한다. 사용자가 받아 둔 OSV 형식의 로컬 파일이 있으면 그것을 쓰고,
없으면 OSV 서버에 라이브러리의 이름과 버전만 보내 조회한다 (명세 v1.2).

여기서 나가는 통신의 상대는 `OSV_API` 하나뿐이다. 대상 앱에서 나온 주소로는 통신하지
않는다 (P-8, NFR-07).
"""

from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from sat.extract.base import RAW_DIR
from sat.models.records import (
    Finding,
    FindingKind,
    KnownVuln,
    Origin,
    RequestType,
    UserRequest,
)
from sat.project import EVIDENCE_DIR, Project
from sat.userreq.requests import OPTION_SKIP, OPTION_SUPPLIED

ECOSYSTEM = "Maven"
CATEGORY = "알려진 취약점"
META_VULN_DATA = "vuln_data"
REQUEST_KEY = "vuln-data"
SOURCE_LOCAL = "로컬 파일"
SOURCE_ONLINE = "OSV 서버 조회"

# 조회 상대는 이 주소로 고정한다. 설정으로 바꿀 수 없게 둔다 (NFR-07).
OSV_API = "https://api.osv.dev"
OSV_BATCH = 500
OSV_TIMEOUT_SECONDS = 30
_MAX_PAGES = 50

Fetch = Callable[[str, dict | None], dict]

_VERSION_FILE = re.compile(r"^META-INF/([\w.\-]+)_([\w.\-]+)\.version$")
_POM_FILE = re.compile(r"^META-INF/maven/([^/]+)/([^/]+)/pom\.properties$")
_VERSION = re.compile(r"^\d[\w.\-+]*$")
# 버전 파일의 이름이 `그룹_아티팩트` 꼴이 아닌 라이브러리.
_KOTLINX_FILE = re.compile(r"^META-INF/(kotlinx_coroutines\w*)\.version$")
_KOTLINX_GROUP = "org.jetbrains.kotlinx"


@dataclass(frozen=True)
class Library:
    """버전이 식별된 라이브러리 하나."""

    coordinate: str  # group:artifact
    version: str
    evidence: str


def identify_libraries(project: Project) -> list[Library]:
    """SCP-13: 앱 안에 남은 버전 표기에서 라이브러리와 버전을 읽는다."""
    evidence_dir = project.directory / EVIDENCE_DIR
    found: dict[str, Library] = {}
    for row in project.store.list_files():
        container = row["container_path"]
        inner = container.split("!/", 1)[1] if "!/" in container else ""
        if not row["bundle_path"] or not row["bundle_path"].startswith(RAW_DIR):
            continue
        kotlinx = _KOTLINX_FILE.match(inner)
        match = _VERSION_FILE.match(inner)
        if kotlinx or match:
            text = (evidence_dir / row["bundle_path"]).read_text("utf-8", "replace").strip()
            version = text.splitlines()[0].strip() if text else ""
            if kotlinx:
                coordinate = f"{_KOTLINX_GROUP}:{kotlinx.group(1).replace('_', '-')}"
            else:
                coordinate = f"{match.group(1)}:{match.group(2)}"
        else:
            match = _POM_FILE.match(inner)
            if not match:
                continue
            text = (evidence_dir / row["bundle_path"]).read_text("utf-8", "replace")
            line = re.search(r"^version=(.+)$", text, flags=re.M)
            version = line.group(1).strip() if line else ""
            coordinate = f"{match.group(1)}:{match.group(2)}"
        # 빌드 도구가 버전 대신 남긴 문구는 버전이 아니다.
        if _VERSION.match(version) and coordinate not in found:
            found[coordinate] = Library(coordinate, version, f"`{container}`의 버전 표기")
    return [found[key] for key in sorted(found)]


# ---------------------------------------------------------------- 버전 비교


def version_key(version: str) -> tuple:
    """Maven 버전을 비교할 수 있는 꼴로 바꾼다. 숫자는 수로, 한정자는 정식판보다 앞으로 둔다."""
    parts = re.split(r"[.\-+_]", version.strip().lower())
    key = []
    for part in parts:
        for piece in re.findall(r"\d+|[a-z]+", part):
            key.append((1, int(piece), "") if piece.isdigit() else (0, 0, piece))
    # 한정자가 없는 정식판이 `-alpha`, `-rc` 붙은 것보다 뒤에 오게 끝을 표시한다.
    return (*key, (1, -1, ""))


def _in_range(version: str, events: list[dict]) -> bool:
    current = version_key(version)
    affected = False
    for event in events:
        if "introduced" in event:
            start = event["introduced"]
            affected = start == "0" or current >= version_key(start)
        elif "fixed" in event and current >= version_key(event["fixed"]):
            affected = False
        elif "last_affected" in event and current > version_key(event["last_affected"]):
            affected = False
    return affected


def is_affected(library: Library, record: dict) -> bool:
    for affected in record.get("affected", []):
        package = affected.get("package", {})
        if package.get("ecosystem") != ECOSYSTEM or package.get("name") != library.coordinate:
            continue
        if library.version in affected.get("versions", []):
            return True
        for rng in affected.get("ranges", []):
            if rng.get("type") in ("ECOSYSTEM", "SEMVER") and _in_range(
                library.version, rng.get("events", [])
            ):
                return True
    return False


def load_osv(path: Path) -> list[dict]:
    """OSV 기록을 읽는다. 기록 하나짜리 JSON 파일들이 든 폴더이거나 파일 하나이다."""
    path = Path(path)
    files = sorted(path.rglob("*.json")) if path.is_dir() else [path]
    records = []
    for file in files:
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for record in data if isinstance(data, list) else [data]:
            if isinstance(record, dict) and "id" in record and "affected" in record:
                records.append(record)
    return records


# ---------------------------------------------------------------- OSV 서버 조회


def http_json(url: str, body: dict | None = None) -> dict:
    """OSV 서버에 JSON을 보내고 받는다. `body`가 없으면 GET이다."""
    if not url.startswith(OSV_API + "/"):
        raise ValueError(f"허용하지 않은 주소이다: {url}")
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(  # noqa: S310 - 주소는 위에서 OSV_API로 고정했다
        url, data=data, headers={"Content-Type": "application/json", "User-Agent": "sat"}
    )
    with urllib.request.urlopen(request, timeout=OSV_TIMEOUT_SECONDS) as response:  # noqa: S310
        return json.loads(response.read().decode("utf-8"))


def query_osv(
    libraries: list[Library], fetch: Fetch | None = None
) -> tuple[dict[Library, list[str]], dict[str, dict]]:
    """라이브러리마다 영향을 받는 취약점 ID를 묻고, 그 기록을 받아 온다.

    보내는 것은 라이브러리의 이름과 버전뿐이다. 영향 범위의 판정은 OSV 서버가 한다.
    """
    fetch = fetch or http_json
    ids: dict[Library, list[str]] = {library: [] for library in libraries}
    pending: list[tuple[Library, str | None]] = [(library, None) for library in libraries]
    pages = 0
    while pending:
        pages += 1
        if pages > _MAX_PAGES + len(libraries) // OSV_BATCH:
            raise ValueError("OSV 응답의 쪽 넘김이 끝나지 않는다")
        batch, pending = pending[:OSV_BATCH], pending[OSV_BATCH:]
        queries = []
        for library, token in batch:
            query: dict = {
                "package": {"name": library.coordinate, "ecosystem": ECOSYSTEM},
                "version": library.version,
            }
            if token:
                query["page_token"] = token
            queries.append(query)
        results = fetch(f"{OSV_API}/v1/querybatch", {"queries": queries}).get("results") or []
        if len(results) != len(batch):
            raise ValueError("OSV 응답의 결과 수가 질의 수와 다르다")
        for (library, _), result in zip(batch, results, strict=True):
            ids[library] += [vuln["id"] for vuln in result.get("vulns") or []]
            if result.get("next_page_token"):
                pending.append((library, result["next_page_token"]))
    records = {}
    for vuln_id in sorted({vuln_id for found in ids.values() for vuln_id in found}):
        records[vuln_id] = fetch(f"{OSV_API}/v1/vulns/{urllib.parse.quote(vuln_id, safe='')}", None)
    return ids, records


# ---------------------------------------------------------------- 실행


@dataclass
class VulnSummary:
    libraries: int = 0
    records: int = 0
    registered: int = 0
    request: UserRequest | None = None
    data_modified: str | None = None
    source: str | None = None
    error: str | None = None
    withdrawn: str | None = None


def _request_data(project: Project, libraries: int, error: str | None) -> UserRequest | None:
    """대조할 데이터를 얻지 못했을 때의 자료 공급 요청. 이미 응답했으면 다시 묻지 않는다."""
    answered = project.store.scalar(
        "SELECT COUNT(*) FROM requests WHERE dedupe_key = ? AND state = 'responded'",
        [REQUEST_KEY],
    )
    if answered:
        return None
    if error:
        why = f"OSV 서버 조회에 실패했다 ({error})."
        retry = "네트워크를 확인하고 추출을 다시 실행하면 다시 조회한다. 또는 "
    else:
        why = "설정이 로컬 파일만 쓰도록 되어 있는데 (tools.vuln_lookup) 데이터가 없다."
        retry = ""
    return project.requests.create(
        type=RequestType.MATERIAL,
        reason=(
            f"버전이 식별된 서드파티 라이브러리가 {libraries}개 있다. 알려진 취약점과 "
            f"대조하려면 OSV 형식의 취약점 데이터가 필요하다. {why}"
        ),
        todo=(
            f"{retry}OSV의 Maven 데이터를 받아 풀어 둔 폴더의 경로를 프로젝트 설정의 "
            f"tools.vuln_data에 적은 뒤 `{OPTION_SUPPLIED}`을 고르고 추출을 다시 실행한다. "
            f"대조하지 않으려면 `{OPTION_SKIP}`을 고른다."
        ),
        options=[OPTION_SUPPLIED, OPTION_SKIP],
        error_text=error,
        dedupe_key=REQUEST_KEY,
    )


def _register(project: Project, library: Library, record: dict, basis: str) -> None:
    store = project.store
    text = record.get("summary") or record.get("details", "")[:200] or record["id"]
    store.add_finding(
        Finding(
            id=store.next_id("F"),
            kind=FindingKind.KNOWN_VULN,
            category=CATEGORY,
            rationale=f"{library.coordinate} {library.version}: {text}",
            known_vuln=KnownVuln(
                library=library.coordinate,
                version=library.version,
                vuln_id=record["id"],
                version_evidence=library.evidence,
            ),
            verified=[basis],
            unverified=["자체 코드가 취약한 기능에 도달하는지는 확인하지 않았다"],
            origin=Origin(stage="S1", run_id="extract"),
        )
    )


def match_known_vulnerabilities(project: Project, fetch: Fetch | None = None) -> VulnSummary:
    """SCP-10: 로컬 파일이 있으면 그것과, 없으면 OSV 서버에 물어 대조한다."""
    store = project.store
    libraries = identify_libraries(project)
    summary = VulnSummary(libraries=len(libraries))
    tools = project.config.tools
    if not libraries:
        return summary

    # (라이브러리, 기록)의 쌍과, 대조의 근거로 적을 말.
    matches: list[tuple[Library, dict]] = []
    if tools.vuln_data and Path(tools.vuln_data).exists():
        summary.source = SOURCE_LOCAL
        records = load_osv(Path(tools.vuln_data))
        matches = [(lib, rec) for lib in libraries for rec in records if is_affected(lib, rec)]
        basis = "앱 안의 버전 표기와 취약점 데이터의 영향 범위가 일치한다"
    elif tools.vuln_lookup == "online":
        summary.source = SOURCE_ONLINE
        try:
            ids, by_id = query_osv(libraries, fetch)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            summary.error = f"{type(exc).__name__}: {exc}"
            summary.request = _request_data(project, len(libraries), summary.error)
            return summary
        records = list(by_id.values())
        matches = [(lib, by_id[vuln_id]) for lib in libraries for vuln_id in ids[lib]]
        basis = "앱 안의 버전 표기로 OSV 서버에 물은 결과 이 버전이 영향 범위에 든다"
    else:
        summary.request = _request_data(project, len(libraries), None)
        return summary

    summary.records = len(records)
    newest = max((r.get("modified", "") for r in records), default="")
    summary.data_modified = newest or None
    known = {
        (f.known_vuln.library, f.known_vuln.version, f.known_vuln.vuln_id)
        for f in store.list_findings(FindingKind.KNOWN_VULN)
    }
    with store.transaction():
        store.set_meta(
            META_VULN_DATA,
            {
                "source": summary.source,
                "records": len(records),
                "newest_modified": newest,
                "checked_at": store.now(),
            },
        )
        for library, record in matches:
            key = (library.coordinate, library.version, record["id"])
            if key in known:
                continue
            known.add(key)
            _register(project, library, record, basis)
            summary.registered += 1
    # 데이터를 얻었으므로, 데이터가 없어 만들었던 요청은 사정이 없어졌다.
    stale = project.requests.pending_keys().get(REQUEST_KEY)
    if stale:
        project.requests.withdraw(stale)
        summary.withdrawn = stale
    return summary
