"""공개 라이브러리와 구성요소의 식별 (SCP-01, SCP-03, SCP-16, SCP-17).

두 가지를 가린다.

- 통째로 공개 라이브러리인 대상 바이너리. 파일 이름과 버전 문자열로 가린다.
- 대상 바이너리 안에 정적으로 링크된 구성요소. 함수의 무리로 가린다. 근거는 남아 있는 심볼
  이름, 버전·저작권 문자열과 그것을 참조하는 함수, 닫힌 호출 관계이다.

가려낸 것은 후보일 뿐이다. 사용자가 승인하기 전에는 자체 코드로 두고 검토 대상에 남긴다
(SCP-02). 승인은 판단 요청으로 받는다. `조회만`을 고르면 알려진 취약점만 조회하고 검토에서
빼며, `전수 검토`를 고르면 검토 대상에 둔다.

닫힌 호출 관계는 이렇게 따진다. 이름으로 가린 함수가, 어느 구성요소에도 런타임 코드에도
속하지 않는 이름 있는 함수(자체 코드)를 부르면 무리에서 뺀다. 빠진 함수를 부르는 함수도
같은 까닭으로 빠진다. 이름이 지워진 함수는 그것을 부르는 함수가 모두 무리 안에 있을 때에만
무리에 넣는다. 호출 관계에는 함수 포인터 표를 거친 간선이 들어 있다. 실행 중에 채워지는
포인터는 보이지 않으므로, 닫힘은 "보이는 호출 안에서"이다.

판별 데이터는 로컬 파일(`resources/native/components.json`)이며 스스로 내려받지 않는다.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources

from sat.extract.base import RequestDraft
from sat.extract.callgraph import read_functions
from sat.extract.thirdparty import match_native_name, native_patterns
from sat.models.records import (
    FLAG_AUTO_NAME,
    FLAG_THUNK,
    Component,
    RequestType,
    UnitKind,
)
from sat.project import EVIDENCE_DIR, Project

TREATMENT_LOOKUP = "조회만"
TREATMENT_FULL = "전수 검토"
REQUEST_PREFIX = "components:"
CLOSED_NOTE = (
    "보이는 호출 안에서 닫힘 (표를 거친 간선 포함. 실행 중에 채워지는 포인터는 보이지 않는다)"
)
# 판단 요청에 근거로 보이는 이름의 수.
_SAMPLES = 5


@dataclass(frozen=True)
class Known:
    id: str
    label: str
    repos: tuple[str, ...]
    symbols: tuple[str, ...]
    strings: tuple[re.Pattern, ...]
    files: tuple[str, ...]


@lru_cache(maxsize=1)
def known_components() -> tuple[Known, ...]:
    source = resources.files("sat.resources.native").joinpath("components.json")
    table = json.loads(source.read_text(encoding="utf-8"))["components"]
    return tuple(
        Known(
            id=row["id"],
            label=row["label"],
            repos=tuple(row["repos"]),
            symbols=tuple(row["symbols"]),
            strings=tuple(re.compile(pattern) for pattern in row["strings"]),
            files=tuple(row["files"]),
        )
        for row in table
    )


def components_digest() -> str:
    """SCP-13: 쓴 판별 데이터의 해시. 실행 기록에 남긴다."""
    source = resources.files("sat.resources.native").joinpath("components.json")
    return hashlib.sha256(source.read_bytes()).hexdigest()


def known_by_id(component_id: str) -> Known | None:
    return next((known for known in known_components() if known.id == component_id), None)


def function_name(symbol: str) -> str:
    """`이름@주소` → 이름."""
    return symbol.rsplit("@", 1)[0]


def _matcher(patterns: tuple[str, ...]):
    """이름 패턴 여럿을 한 번에 견주는 함수. 접두사만 보는 패턴은 빠른 길로 간다."""
    prefixes = tuple(p[:-1] for p in patterns if p.endswith("*") and not set(p[:-1]) & set("*?["))
    exact = frozenset(p for p in patterns if not set(p) & set("*?["))
    rest = [p for p in patterns if p not in exact and not (p.endswith("*") and p[:-1] in prefixes)]
    compiled = [re.compile(fnmatch.translate(p)) for p in rest]

    def match(name: str) -> bool:
        if name in exact or (prefixes and name.startswith(prefixes)):
            return True
        return any(pattern.match(name) for pattern in compiled)

    return match


def find_versions(
    strings: list[tuple[int, int, str]],
) -> dict[str, tuple[str | None, int, int, str]]:
    """문자열 표에서 구성요소의 표지를 찾는다. 식별자 → (버전, 주소, 길이, 문자열)."""
    found: dict[str, tuple[str | None, int, int, str]] = {}
    patterns = [(known.id, p) for known in known_components() for p in known.strings]
    for address, length, text in strings:
        for component_id, pattern in patterns:
            if component_id in found and found[component_id][0]:
                continue
            match = pattern.search(text)
            if match:
                version = match.group(1) if match.groups() and match.group(1) else None
                found[component_id] = (version, address, length, text[:120])
    return found


@dataclass
class Cluster:
    known: Known
    members: set[str] = field(default_factory=set)  # 단위 ID
    named: int = 0  # 이름으로 가린 함수
    dropped: int = 0  # 자체 코드를 불러 무리에서 뺀 함수
    adopted: int = 0  # 이름이 지워졌으나 무리에서만 불려 넣은 함수
    samples: list[str] = field(default_factory=list)
    blockers: Counter = field(default_factory=Counter)  # 무리에서 빠지게 한 자체 코드의 이름
    version: tuple[str | None, int, int, str] | None = None
    string_refs: int = 0


@dataclass
class ComponentSummary:
    components: list[Component] = field(default_factory=list)
    requests: list[RequestDraft] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _strings(index) -> list[tuple[int, int, str]]:
    path = index / "strings.tsv"
    if not path.is_file():
        return []
    rows = []
    # 줄은 "\n"으로만 나눈다. 문자열 안의 U+2028, U+0085 따위는 JSON으로 적어도 그대로 남는데,
    # `splitlines`는 그것도 줄의 끝으로 보아 칸이 깨진다.
    for line in path.read_text(encoding="utf-8").split("\n")[1:]:
        if not line:
            continue
        address, length, text = line.split("\t", 2)
        rows.append((int(address, 16), int(length, 16), json.loads(text)))
    return rows


def find_clusters(
    units: list[dict],
    edges: dict[str, set[str]],
    runtime: set[str],
    seeds: dict[str, set[str]] | None = None,
) -> list[Cluster]:
    """함수의 무리를 가린다. 손으로 만든 호출 그래프로 시험할 수 있게 저장소와 떼어 둔다.

    `units`는 단위마다 `unit_id`, `name`, `kind`, `flags`가 든 것이다. `edges`는 호출하는 쪽 →
    호출 대상(표의 데이터 단위 포함)이고, `runtime`은 런타임 코드로 가린 단위이다. `seeds`는
    구성요소의 식별자 → 그 표지 문자열을 참조하는 단위이다. 이름으로 가린 함수와 똑같이, 자체
    코드를 부르면 무리에서 빠진다. 표지 문자열을 찍기만 하는 자체 함수가 구성요소로 끌려 들어가
    검토에서 빠지면 안 되기 때문이다.
    """
    seeds = seeds or {}
    kinds = {unit["unit_id"]: unit["kind"] for unit in units}

    def callees(unit_id: str) -> set[str]:
        """표의 데이터 단위는 투명하게 본다. 표를 부르면 표가 가리키는 함수를 부르는 것이다."""
        found = set()
        for callee in edges.get(unit_id, ()):
            if kinds.get(callee) == UnitKind.DATA:
                found |= edges.get(callee, set())
            else:
                found.add(callee)
        return found

    functions = [unit for unit in units if unit["kind"] == UnitKind.NATIVE_FUNCTION]
    named = {
        unit["unit_id"]
        for unit in functions
        if FLAG_AUTO_NAME not in unit["flags"] and FLAG_THUNK not in unit["flags"]
    }
    clusters = []
    owner: dict[str, Cluster] = {}
    function_ids = {unit["unit_id"] for unit in functions}
    by_id: dict[str, Cluster] = {}
    for known in known_components():
        if not known.symbols and not seeds.get(known.id):
            continue
        cluster = Cluster(known)
        if known.symbols:
            match = _matcher(known.symbols)
            for unit in functions:
                uid = unit["unit_id"]
                if uid in named and uid not in owner and match(unit["name"]):
                    cluster.members.add(uid)
                    owner[uid] = cluster
                    if len(cluster.samples) < _SAMPLES:
                        cluster.samples.append(unit["name"])
        cluster.named = len(cluster.members)
        by_id[known.id] = cluster
        clusters.append(cluster)
    # 표지 문자열을 참조하는 함수. 이름으로 이미 어느 무리에 든 것은 그대로 둔다.
    for component_id, unit_ids in sorted(seeds.items()):
        cluster = by_id.get(component_id)
        if cluster is None:
            continue
        for uid in sorted(unit_ids):
            if uid in function_ids and uid not in owner and uid not in runtime:
                cluster.members.add(uid)
                owner[uid] = cluster
    clusters = [cluster for cluster in clusters if cluster.members]

    # 자체 코드를 부르는 함수를 무리에서 뺀다. 빠진 함수는 자체 코드가 되어 또 번진다.
    names = {unit["unit_id"]: unit["name"] for unit in functions}
    callers: dict[str, set[str]] = defaultdict(set)
    for unit in functions:
        for callee in callees(unit["unit_id"]):
            callers[callee].add(unit["unit_id"])
    own = [uid for uid in sorted(named) if uid not in owner and uid not in runtime]
    seen = set(own)
    while own:
        current = own.pop()
        for caller in sorted(callers.get(current, ())):
            cluster = owner.pop(caller, None)
            if cluster is None:
                continue
            cluster.members.discard(caller)
            cluster.dropped += 1
            cluster.blockers[names[current]] += 1
            if caller not in seen:
                seen.add(caller)
                own.append(caller)

    # 이름이 지워진 함수는 그것을 부르는 함수가 모두 한 무리 안에 있을 때에만 그 무리에 넣는다.
    unnamed = sorted(u["unit_id"] for u in functions if FLAG_AUTO_NAME in u["flags"])
    changed = True
    while changed:
        changed = False
        for unit_id in unnamed:
            if unit_id in owner:
                continue
            who = callers.get(unit_id)
            if not who:
                continue
            homes = {id(owner[c]) if c in owner else None for c in who}
            if len(homes) == 1 and None not in homes:
                cluster = owner[next(iter(who))]
                cluster.members.add(unit_id)
                cluster.adopted += 1
                owner[unit_id] = cluster
                changed = True
    return [cluster for cluster in clusters if cluster.members]


def _candidate_text(component: Component) -> str:
    version = f" {component.version}" if component.version else " (버전을 알 수 없음)"
    whole = "대상 바이너리 전체. " if component.whole_binary else ""
    return (
        f"  - {component.label}{version} [{component.name}]: {whole}함수 "
        f"{component.functions:,}개. 근거: {'; '.join(component.evidence)}"
    )


def identify_components(
    project: Project, decisions: dict[str, str], runtime: set[str]
) -> ComponentSummary:
    """모든 대상 바이너리의 구성요소 후보를 다시 가려 저장한다. 결정적이다."""
    from sat.extract.native import FUNCTIONS_INDEX, LIBRARIES_JSON

    store = project.store
    evidence = project.directory / EVIDENCE_DIR
    summary = ComponentSummary()
    scope = project.config.scope
    path = evidence / LIBRARIES_JSON
    libraries = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []
    rows = store.query(
        "SELECT unit_id, json_extract(data, '$.kind') AS kind, "
        "json_extract(data, '$.symbol') AS symbol, json_extract(data, '$.flags') AS flags, "
        "json_extract(data, '$.native.binary_sha256') AS sha, "
        "json_extract(data, '$.native.virtual_address') AS va FROM units ORDER BY unit_id"
    )
    by_binary: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        by_binary[row["sha"]].append(
            {
                "unit_id": row["unit_id"],
                "kind": row["kind"],
                "name": function_name(row["symbol"]),
                "flags": json.loads(row["flags"] or "[]"),
                "va": row["va"],
            }
        )
    edges: dict[str, set[str]] = defaultdict(set)
    for row in store.query("SELECT caller, callee FROM call_edges"):
        edges[row["caller"]].add(row["callee"])
    file_patterns = [(p, "사용자 설정(third_party_native)") for p in scope.third_party_native]
    file_patterns += native_patterns()
    membership: dict[str, str] = {}
    kept: set[tuple[str, str]] = set()

    for lib in sorted(libraries, key=lambda item: item["container_path"]):
        binary_id, sha = lib["binary_id"], lib["sha256"]
        units = by_binary.get(sha, [])
        index = evidence / lib["directory"] / "index"
        if not units or not (index / FUNCTIONS_INDEX).is_file():
            continue
        strings = _strings(index)
        versions = find_versions(strings)
        found: list[Component] = []

        # 통째로 공개 라이브러리인 대상 (SCP-01).
        whole = None
        if not any(fnmatch.fnmatchcase(lib["name"], pattern) for pattern in scope.own_native):
            for known in known_components():
                hit = next((p for p in known.files if fnmatch.fnmatchcase(lib["name"], p)), None)
                if hit:
                    whole = (known.id, known.label, f"파일 이름이 `{hit}`에 해당한다")
                    break
            if whole is None:
                match = match_native_name(lib["name"], file_patterns)
                if match is not None:
                    whole = (f"file:{lib['name']}", match.label, match.evidence)
        functions = [u for u in units if u["kind"] == UnitKind.NATIVE_FUNCTION]
        if whole is not None:
            component_id, label, why = whole
            version = versions.get(component_id)
            reasons = [why]
            if version:
                reasons.append(f"문자열 `{version[3]}` (주소 {version[1]:#x})")
            found.append(
                Component(
                    binary_id=binary_id,
                    name=component_id,
                    label=label,
                    version=version[0] if version else None,
                    version_evidence=f"버전 문자열 (주소 {version[1]:#x})"
                    if version and version[0]
                    else None,
                    whole_binary=True,
                    evidence=reasons,
                    functions=len(functions),
                )
            )
            for unit in functions:
                membership[unit["unit_id"]] = component_id
        else:
            # 문자열을 참조하는 함수를 씨앗에 더한다. 문자열의 범위 안으로 가는 참조를 본다.
            by_va = {unit["va"]: unit for unit in functions}
            marks = {cid: v for cid, v in versions.items() if known_by_id(cid) is not None}
            seeds: dict[str, set[str]] = defaultdict(set)
            if marks:
                for row in read_functions(index / FUNCTIONS_INDEX):
                    unit = by_va.get(row["va"])
                    if unit is None:
                        continue
                    for component_id, (_version, start, length, _text) in marks.items():
                        if any(start <= ref < start + length for ref in row["refs"] or ()):
                            seeds[component_id].add(unit["unit_id"])
            clusters = {c.known.id: c for c in find_clusters(units, edges, runtime, seeds)}
            for component_id, cluster in clusters.items():
                cluster.string_refs = len(seeds.get(component_id, ()))
            for component_id, cluster in sorted(clusters.items()):
                version = versions.get(component_id)
                reasons = []
                if cluster.named:
                    sample = ", ".join(f"`{name}`" for name in cluster.samples)
                    reasons.append(f"이름이 맞는 함수 {cluster.named:,}개 ({sample} 따위)")
                if version:
                    reasons.append(
                        f"문자열 `{version[3]}` (주소 {version[1]:#x}), 그것을 참조하는 함수 "
                        f"{cluster.string_refs}개"
                    )
                if cluster.adopted:
                    reasons.append(
                        f"이름이 지워졌으나 이 무리에서만 불리는 함수 {cluster.adopted:,}개"
                    )
                if cluster.dropped:
                    top = ", ".join(f"`{n}`" for n, _ in cluster.blockers.most_common(3))
                    reasons.append(
                        f"자체 코드를 불러 무리에서 뺀 함수 {cluster.dropped:,}개 ({top} 따위를 "
                        "부른다)"
                    )
                reasons.append(CLOSED_NOTE)
                if not cluster.members:
                    continue
                found.append(
                    Component(
                        binary_id=binary_id,
                        name=component_id,
                        label=cluster.known.label,
                        version=version[0] if version else None,
                        version_evidence=f"버전 문자열 (주소 {version[1]:#x})"
                        if version and version[0]
                        else None,
                        evidence=reasons,
                        functions=len(cluster.members),
                    )
                )
                for unit_id in cluster.members:
                    membership[unit_id] = component_id

        if not found:
            continue
        digest = hashlib.sha256(
            "\n".join(f"{c.name}:{c.functions}:{c.version}" for c in found).encode()
        ).hexdigest()[:12]
        key = f"{REQUEST_PREFIX}{sha[:16]}:{digest}"
        choice = decisions.get(key)
        full = set(scope.full_review_components)
        for component in found:
            if choice in (TREATMENT_LOOKUP, TREATMENT_FULL):
                component.approved = True
                component.treatment = TREATMENT_FULL if component.name in full else choice
            previous = next(
                (
                    c
                    for c in store.list_components()
                    if (c.binary_id, c.name) == (component.binary_id, component.name)
                ),
                None,
            )
            if previous is not None and previous.version == component.version:
                component.vuln_lookup = previous.vuln_lookup
                component.vuln_lookup_detail = previous.vuln_lookup_detail
            store.save_component(component)
            kept.add((component.binary_id, component.name))
            summary.components.append(component)
        if choice not in (TREATMENT_LOOKUP, TREATMENT_FULL):
            listing = "\n".join(_candidate_text(component) for component in found)
            summary.requests.append(
                RequestDraft(
                    type=RequestType.DECISION,
                    reason=(
                        f"{lib['name']}({binary_id})에서 공개 라이브러리로 보이는 것 "
                        f"{len(found)}개를 가렸다. 후보이며, 응답하기 전에는 자체 코드로 두고 "
                        f"검토 대상에 남긴다.\n{listing}"
                    ),
                    todo=(
                        f"`{TREATMENT_LOOKUP}`을 고르면 이 후보들을 검토에서 빼고 알려진 "
                        "취약점만 조회한다. 대상이 내보내는 함수와 자체 코드가 직접 부르는 "
                        f"함수는 경계 코드로 검토 대상에 남는다. `{TREATMENT_FULL}`를 고르면 "
                        "모두 검토 대상에 둔다. 일부만 전수 검토하려면 설정의 "
                        "scope.full_review_components에 식별자(대괄호 안의 이름)를 적고 "
                        f"`{TREATMENT_LOOKUP}`을 고른다. 잘못 가린 함수는 scope.own_functions에 "
                        "이름 패턴을 적으면 자체 코드로 남는다. 고른 뒤 추출을 다시 실행한다."
                    ),
                    options=[TREATMENT_LOOKUP, TREATMENT_FULL],
                    dedupe_key=key,
                )
            )
        for component in found:
            state = component.treatment or "응답을 기다림"
            summary.notes.append(
                f"{lib['name']}: {component.label}"
                f"{' ' + component.version if component.version else ''} 후보, 함수 "
                f"{component.functions:,}개 ({state})"
            )

    with store.transaction():
        for component in store.list_components():
            if (component.binary_id, component.name) not in kept:
                store.delete_component(component.binary_id, component.name)
        store.execute(
            "UPDATE units SET data = json_remove(data, '$.component') "
            "WHERE json_extract(data, '$.component') IS NOT NULL"
        )
        store.conn.executemany(
            "UPDATE units SET data = json_set(data, '$.component', ?) WHERE unit_id = ?",
            [(component_id, unit_id) for unit_id, component_id in sorted(membership.items())],
        )
        store.log_event(
            "components_identified",
            {"components": len(summary.components), "data_sha256": components_digest()},
        )
    return summary


def membership_of(clusters: dict[str, Cluster]) -> set[str]:
    return {unit_id for cluster in clusters.values() for unit_id in cluster.members}
