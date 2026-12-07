"""알려진 취약점 조회 (SCP-10, SCP-11).

사용자가 승인한 구성요소(공개 라이브러리) 가운데 버전을 식별한 것을 공개 취약점 데이터베이스
OSV와 대조한다. 사용자가 받아 둔 OSV 형식의 로컬 파일이 있으면 그것을 쓰고, 없으면 OSV 서버에
상류 저장소의 주소와 버전만 보내 조회한다.

C·C++ 라이브러리의 기록은 꾸러미 이름이 아니라 저장소 주소와 커밋 범위로 적혀 있다. 그래서
`{"package": {"name": <저장소 주소>, "ecosystem": "GIT"}, "version": <상류 버전>}`으로 묻고,
같은 주소에 버전 없는 질의를 함께 보내 그 저장소의 기록이 OSV에 있는지를 본다
(docs/검증메모/osv-c-cpp.md).

조회가 비었다고 취약점이 없는 것이 아니다. 구성요소마다 조회의 상태를 다섯 가운데 하나로
적고, "알려진 취약점 없음"이라는 말은 어디에도 쓰지 않는다.

여기서 나가는 통신의 상대는 `OSV_API` 하나뿐이다. 보내는 것은 공개 라이브러리의 저장소 주소와
버전뿐이며, 대상 바이너리에서 나온 주소로는 통신하지 않는다 (P-8, NFR-07).
"""

from __future__ import annotations

import http.client
import json
import re
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from sat.extract.components import known_by_id
from sat.models.records import (
    Component,
    Finding,
    FindingKind,
    KnownVuln,
    Origin,
    RequestType,
    UserRequest,
)
from sat.project import Project
from sat.userreq.requests import OPTION_SKIP, OPTION_SUPPLIED

ECOSYSTEM = "GIT"
CATEGORY = "알려진 취약점"
META_VULN_DATA = "vuln_data"
REQUEST_KEY = "vuln-data"
SOURCE_LOCAL = "로컬 파일"
SOURCE_ONLINE = "OSV 서버 조회"

# 구성요소마다 적는 조회의 상태.
STATE_NOT_QUERIED = "조회하지 않음"
STATE_FAILED = "조회 실패"
STATE_NO_RECORDS = "이 저장소의 기록이 OSV에 없음"
STATE_NO_MATCH = "기록은 있으나 이 버전에 걸리는 것이 없음"
STATE_MATCHED = "해당 기록 있음"

UNVERIFIED_BACKPORT = (
    "버전 표기로 대조했다. 수정이 백포트되었을 수 있고, 취약한 코드가 실제로 들어 있는지는 "
    "확인하지 않았다"
)
UNVERIFIED_PATCH = "수정 여부를 원문으로 확인하지 않음"
UNVERIFIED_REACH = "자체 코드가 취약한 기능에 도달하는지는 확인하지 않았다"

# 조회 상대는 이 주소로 고정한다. 설정으로 바꿀 수 없게 둔다 (NFR-07).
OSV_API = "https://api.osv.dev"
OSV_BATCH = 500
OSV_TIMEOUT_SECONDS = 30
_MAX_PAGES = 50

Fetch = Callable[[str, dict | None], dict]


@dataclass(frozen=True)
class Library:
    """조회할 구성요소 하나."""

    binary_id: str
    component: str
    label: str
    version: str
    repos: tuple[str, ...]
    evidence: str

    @property
    def title(self) -> str:
        return f"{self.label} {self.version}"


def lookup_targets(project: Project) -> tuple[list[Library], dict[tuple[str, str], str]]:
    """조회할 구성요소와, 조회하지 않는 구성요소의 사유."""
    libraries: list[Library] = []
    skipped: dict[tuple[str, str], str] = {}
    for component in project.store.list_components():
        key = (component.binary_id, component.name)
        known = known_by_id(component.name)
        if not component.approved:
            skipped[key] = "사용자가 승인하지 않은 후보이다"
        elif known is None or not known.repos:
            skipped[key] = "상류 저장소를 알 수 없어 OSV에 조회하지 않았다"
        elif not component.version:
            skipped[key] = "버전을 식별하지 못해 OSV에 조회하지 않았다"
        else:
            libraries.append(
                Library(
                    binary_id=component.binary_id,
                    component=component.name,
                    label=component.label,
                    version=component.version,
                    repos=known.repos,
                    evidence=component.version_evidence or "버전 문자열",
                )
            )
    return libraries, skipped


# ---------------------------------------------------------------- 로컬 파일 대조


def _tags(version: str) -> set[str]:
    """상류 버전이 태그로 적히는 꼴들. `1.2.11` → `v1.2.11`, `1.2.11`, `R_1_2_11` 따위."""
    plain = version.strip()
    under = plain.replace(".", "_")
    return {
        plain,
        f"v{plain}",
        f"V{plain}",
        f"R_{under}",
        f"VER-{plain.replace('.', '-')}",
        f"version-{plain}",
        f"release-{plain}",
        f"{under}",
    }


def _same_repo(left: str, right: str) -> bool:
    def norm(url: str) -> str:
        return re.sub(r"\.git$", "", url.strip().lower().rstrip("/"))

    return norm(left) == norm(right)


def record_repos(record: dict) -> set[str]:
    return {
        rng.get("repo", "")
        for affected in record.get("affected", [])
        for rng in affected.get("ranges", [])
        if rng.get("type") == "GIT" and rng.get("repo")
    }


def is_affected(library: Library, record: dict) -> bool:
    """로컬 기록 하나가 이 구성요소의 이 버전에 걸리는가.

    저장소 주소가 맞는 `affected` 항목의 `versions`에 이 버전의 태그가 있는지만 본다. 커밋
    범위는 저장소 사본 없이 판정할 수 없으므로 보지 않는다.
    """
    tags = _tags(library.version)
    for affected in record.get("affected", []):
        repos = [
            rng.get("repo", "") for rng in affected.get("ranges", []) if rng.get("type") == "GIT"
        ]
        if not any(_same_repo(repo, mine) for repo in repos for mine in library.repos):
            continue
        if tags & set(affected.get("versions", [])):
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


def _batch(queries: list[dict], fetch: Fetch) -> list[list[str]]:
    """질의마다 돌아온 기록 ID. 쪽 넘김을 끝까지 따라간다."""
    ids: list[list[str]] = [[] for _ in queries]
    pending: list[tuple[int, str | None]] = [(index, None) for index in range(len(queries))]
    pages = 0
    while pending:
        pages += 1
        if pages > _MAX_PAGES + len(queries) // OSV_BATCH:
            raise ValueError("OSV 응답의 쪽 넘김이 끝나지 않는다")
        batch, pending = pending[:OSV_BATCH], pending[OSV_BATCH:]
        body = []
        for index, token in batch:
            query = dict(queries[index])
            if token:
                query["page_token"] = token
            body.append(query)
        results = fetch(f"{OSV_API}/v1/querybatch", {"queries": body}).get("results") or []
        if len(results) != len(batch):
            raise ValueError("OSV 응답의 결과 수가 질의 수와 다르다")
        for (index, _), result in zip(batch, results, strict=True):
            ids[index] += [vuln["id"] for vuln in result.get("vulns") or []]
            if result.get("next_page_token"):
                pending.append((index, result["next_page_token"]))
    return ids


@dataclass
class Lookup:
    """구성요소 하나의 조회 결과."""

    matched: dict[str, str] = field(default_factory=dict)  # 기록 ID → 조회한 저장소 주소
    repo_records: int = 0  # 버전 없이 물었을 때의 기록 수 (저장소 주소들의 합집합)


def query_osv(
    libraries: list[Library], fetch: Fetch | None = None
) -> tuple[dict[Library, Lookup], dict[str, dict]]:
    """구성요소마다 저장소 주소와 버전으로 묻고, 걸린 기록을 받아 온다.

    보내는 것은 저장소 주소와 버전뿐이다. 영향 범위의 판정은 OSV 서버가 한다.
    """
    fetch = fetch or http_json
    queries: list[dict] = []
    owners: list[tuple[Library, str, bool]] = []
    for library in libraries:
        for repo in library.repos:
            package = {"name": repo, "ecosystem": ECOSYSTEM}
            queries.append({"package": package, "version": library.version})
            owners.append((library, repo, True))
            queries.append({"package": package})
            owners.append((library, repo, False))
    answers = _batch(queries, fetch)
    lookups = {library: Lookup() for library in libraries}
    seen: dict[Library, set[str]] = {library: set() for library in libraries}
    for (library, repo, with_version), ids in zip(owners, answers, strict=True):
        if with_version:
            for vuln_id in ids:
                lookups[library].matched.setdefault(vuln_id, repo)
        else:
            seen[library] |= set(ids)
    for library in libraries:
        lookups[library].repo_records = len(seen[library])
    records = {}
    wanted = sorted({vuln_id for lookup in lookups.values() for vuln_id in lookup.matched})
    for vuln_id in wanted:
        records[vuln_id] = fetch(f"{OSV_API}/v1/vulns/{urllib.parse.quote(vuln_id, safe='')}", None)
    return lookups, records


# ---------------------------------------------------------------- 실행


@dataclass
class VulnSummary:
    libraries: int = 0
    skipped: int = 0
    records: int = 0
    registered: int = 0
    states: dict[str, int] = field(default_factory=dict)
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
            f"버전이 식별된 공개 라이브러리가 {libraries}개 있다. 알려진 취약점과 대조하려면 "
            f"OSV 형식의 취약점 데이터가 필요하다. {why}"
        ),
        todo=(
            f"{retry}OSV의 기록을 받아 풀어 둔 폴더의 경로를 프로젝트 설정의 tools.vuln_data에 "
            f"적은 뒤 `{OPTION_SUPPLIED}`을 고르고 추출을 다시 실행한다. 대조하지 않으려면 "
            f"`{OPTION_SKIP}`을 고른다."
        ),
        options=[OPTION_SUPPLIED, OPTION_SKIP],
        error_text=error,
        dedupe_key=REQUEST_KEY,
    )


def _register(project: Project, library: Library, record: dict, basis: str, repo: str) -> None:
    store = project.store
    text = record.get("summary") or record.get("details", "")[:200] or record["id"]
    store.add_finding(
        Finding(
            id=store.next_id("F"),
            kind=FindingKind.KNOWN_VULN,
            category=CATEGORY,
            rationale=f"{library.title} [{library.component}]: {text}",
            known_vuln=KnownVuln(
                library=library.component,
                version=library.version,
                vuln_id=record["id"],
                version_evidence=library.evidence,
                binary_id=library.binary_id,
                component=library.component,
                repo=repo or None,
                patch_checked=False,
            ),
            verified=[basis],
            unverified=[UNVERIFIED_BACKPORT, UNVERIFIED_PATCH, UNVERIFIED_REACH],
            origin=Origin(stage="S1", run_id="extract"),
        )
    )


def _save_state(project: Project, component: Component, state: str, detail: str) -> None:
    if (component.vuln_lookup, component.vuln_lookup_detail) != (state, detail):
        component.vuln_lookup = state
        component.vuln_lookup_detail = detail
        project.store.save_component(component)


def match_known_vulnerabilities(project: Project, fetch: Fetch | None = None) -> VulnSummary:
    """SCP-10: 로컬 파일이 있으면 그것과, 없으면 OSV 서버에 물어 대조한다."""
    store = project.store
    libraries, skipped = lookup_targets(project)
    summary = VulnSummary(libraries=len(libraries), skipped=len(skipped))
    components = {(c.binary_id, c.name): c for c in store.list_components()}
    tools = project.config.tools
    states: dict[tuple[str, str], tuple[str, str]] = {
        key: (STATE_NOT_QUERIED, why) for key, why in skipped.items()
    }

    def finish() -> VulnSummary:
        with store.transaction():
            for key, (state, detail) in sorted(states.items()):
                _save_state(project, components[key], state, detail)
        counts: dict[str, int] = {}
        for state, _detail in states.values():
            counts[state] = counts.get(state, 0) + 1
        summary.states = dict(sorted(counts.items()))
        return summary

    def withdraw_stale() -> None:
        stale = project.requests.pending_keys().get(REQUEST_KEY)
        if stale:
            project.requests.withdraw(stale)
            summary.withdrawn = stale

    if not libraries:
        # 조회할 구성요소가 없어졌으면, 데이터가 없어 만들었던 요청도 사정이 없어졌다.
        withdraw_stale()
        return finish()

    # (구성요소, 기록, 조회한 저장소 주소)와, 대조의 근거로 적을 말.
    matches: list[tuple[Library, dict, str]] = []
    if tools.vuln_data and Path(tools.vuln_data).exists():
        summary.source = SOURCE_LOCAL
        records = load_osv(Path(tools.vuln_data))
        basis = (
            "바이너리 안의 버전 표기가 취약점 데이터의 영향 버전 목록에 있다 (로컬 파일, 저장소 "
            "주소와 버전 태그로 대조)"
        )
        for library in libraries:
            key = (library.binary_id, library.component)
            mine = [
                record
                for record in records
                if any(_same_repo(r, m) for r in record_repos(record) for m in library.repos)
            ]
            hits = [record for record in mine if is_affected(library, record)]
            matches += [(library, record, "") for record in hits]
            if hits:
                states[key] = (STATE_MATCHED, f"로컬 파일의 기록 {len(hits)}건이 이 버전에 걸린다")
            elif mine:
                states[key] = (
                    STATE_NO_MATCH,
                    f"로컬 파일에 이 저장소의 기록 {len(mine)}건이 있으나 이 버전을 영향 버전 "
                    "목록에 넣은 것은 없다. 커밋 범위는 판정하지 못했고, 기록의 범위가 빠졌거나 "
                    "틀렸을 수 있다",
                )
            else:
                states[key] = (
                    STATE_NO_RECORDS,
                    "로컬 파일에 이 저장소의 기록이 없다. 취약점이 없다는 뜻이 아니다",
                )
    elif tools.vuln_lookup == "online":
        summary.source = SOURCE_ONLINE
        try:
            lookups, by_id = query_osv(libraries, fetch)
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            http.client.HTTPException,
        ) as exc:
            # 응답이 중간에 끊기거나(IncompleteRead) 꼴이 다른 답이 와도 조회 실패로 적는다.
            summary.error = f"{type(exc).__name__}: {exc}"
            for library in libraries:
                states[(library.binary_id, library.component)] = (STATE_FAILED, summary.error)
            summary.request = _request_data(project, len(libraries), summary.error)
            return finish()
        records = list(by_id.values())
        basis = "바이너리 안의 버전 표기로 OSV 서버에 물은 결과 이 버전이 영향 범위에 든다"
        for library in libraries:
            key = (library.binary_id, library.component)
            lookup = lookups[library]
            asked = ", ".join(library.repos)
            matches += [(library, by_id[vid], repo) for vid, repo in sorted(lookup.matched.items())]
            if lookup.matched:
                states[key] = (
                    STATE_MATCHED,
                    f"{asked}에 버전 {library.version}으로 물어 {len(lookup.matched)}건이 걸렸다",
                )
            elif lookup.repo_records:
                states[key] = (
                    STATE_NO_MATCH,
                    f"OSV에 이 저장소({asked})의 기록 {lookup.repo_records}건이 있으나 버전 "
                    f"{library.version}을 영향 범위에 넣은 것은 없다. 기록의 범위가 빠졌거나 "
                    "틀렸을 수 있다. OSV가 이 버전을 아는지 확인하지 못했다",
                )
            else:
                states[key] = (
                    STATE_NO_RECORDS,
                    f"조회했으나 OSV에 이 저장소({asked})의 기록이 없다. 취약점이 없다는 뜻이 "
                    "아니다",
                )
    else:
        why = "설정의 tools.vuln_lookup이 `online`이 아니고 tools.vuln_data의 파일도 없다"
        for library in libraries:
            states[(library.binary_id, library.component)] = (STATE_NOT_QUERIED, why)
        summary.request = _request_data(project, len(libraries), None)
        return finish()

    summary.records = len(records)
    newest = max((r.get("modified", "") for r in records), default="")
    summary.data_modified = newest or None
    known = {
        (f.known_vuln.binary_id, f.known_vuln.library, f.known_vuln.version, f.known_vuln.vuln_id)
        for f in store.list_findings(FindingKind.KNOWN_VULN)
    }
    with store.transaction():
        store.set_meta(
            META_VULN_DATA,
            {
                "source": summary.source,
                "query": "저장소 주소(GIT)와 상류 버전, 같은 주소에 버전 없는 질의",
                "repos": sorted({repo for library in libraries for repo in library.repos}),
                "records": len(records),
                "newest_modified": newest,
                "checked_at": store.now(),
            },
        )
        for library, record, repo in matches:
            key = (library.binary_id, library.component, library.version, record["id"])
            if key in known:
                continue
            known.add(key)
            _register(project, library, record, basis, repo)
            summary.registered += 1
    # 데이터를 얻었으므로, 데이터가 없어 만들었던 요청은 사정이 없어졌다.
    withdraw_stale()
    return finish()
