"""난독화된 서드파티의 판별 (SCP-01, SCP-02, SCP-07, SCP-08).

코드 축소 도구는 라이브러리의 패키지 이름을 `J3`, `a.b`처럼 짧게 바꾼다. 이름으로는
서드파티 목록과 견줄 수 없으므로, 이름이 남은 코드와의 호출 관계로 가린다.

근거는 하나이다. 라이브러리는 앱의 코드를 부르지 않는다. 그래서 자체 코드를 부르지 않는
패키지 가운데

- 1단: 이름이 남은 서드파티 코드가 직접 부르는 패키지 (그 라이브러리의 일부이다)
- 2단: 1단이나 2단의 패키지만 부르는 패키지 (그 라이브러리의 안쪽이다)
- 3단: 이름이 남은 자체 코드와 호출 관계가 전혀 없는 패키지

를 후보로 낸다. 판별은 기계적이지만 제외는 사용자가 승인한 것만 한다 (SCP-07). 승인이
없으면 모두 자체 코드로 둔다 (SCP-02).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass

from sat.extract.base import EXTRACTED_DIR, write_artifact
from sat.extract.thirdparty import Match, match_package, package_prefixes
from sat.models.records import CodeKind, RequestType, UnitKind, UserRequest
from sat.project import EVIDENCE_DIR, Project

OBFUSCATED_JSON = f"{EXTRACTED_DIR}/obfuscated-packages.json"
REQUEST_PREFIX = "obfuscated-scope:"
OPTION_TIER_2 = "1단과 2단을 제외"
OPTION_TIER_3 = "1단, 2단, 3단을 제외"
OPTION_NONE = "제외하지 않음"
EXCLUDED_TIERS = {OPTION_TIER_2: (1, 2), OPTION_TIER_3: (1, 2, 3), OPTION_NONE: ()}
TIER_NAMES = {
    1: "이름이 남은 서드파티 코드가 직접 부른다",
    2: "1단이나 2단의 패키지만 이 패키지를 부른다",
    3: "이름이 남은 자체 코드와 호출 관계가 없다",
}
# 어느 코드나 쓰는 라이브러리. 어느 라이브러리의 일부인지 짐작하는 데는 쓰지 않는다.
GENERIC_LABELS = frozenset(
    {"Kotlin 표준 라이브러리", "kotlinx", "AndroidX", "JetBrains 어노테이션"}
)
# 여러 라이브러리가 함께 쓰는 코드(표준 라이브러리 등)에 붙이는 이름.
SHARED_LABEL = "여러 서드파티가 함께 쓰는 코드"
# 부르는 쪽의 이 비율 이상이 한 라이브러리이면 그 라이브러리의 일부로 짐작한다.
DOMINANT_SHARE = 0.8
MAX_NAME_PART = 2
LISTED_PER_TIER = 12
SAMPLE_STRINGS = 6
_LITERAL = re.compile(r'"([^"\\\n]{6,60})"')


@dataclass(frozen=True)
class Candidate:
    package: str
    tier: int
    units: int
    lines: int
    label: str | None
    called_by_third_party: int
    called_by_own: int
    calls_third_party: dict[str, int]
    strings: tuple[str, ...] = ()

    def evidence(self) -> str:
        """SCP-01: 제외할 때 단위마다 남기는 판별 근거."""
        guess = ""
        if self.label == SHARED_LABEL:
            guess = " 여러 서드파티가 함께 쓰는 코드이다."
        elif self.label:
            guess = f" `{self.label}`의 일부로 보인다."
        return (
            f"난독화된 서드파티 ({self.tier}단: {TIER_NAMES[self.tier]}. "
            f"이 패키지는 자체 코드를 부르지 않는다).{guess}"
        )


def is_obfuscated_package(package: str) -> bool:
    """마디가 모두 한두 글자이면 이름이 줄여진 패키지로 본다. 패키지가 없는 것도 포함한다."""
    return all(len(part) <= MAX_NAME_PART for part in package.split(".")) if package else True


def _class_of(symbol: str, kind: str) -> str:
    return symbol.split("(", 1)[0].rsplit(".", 1)[0] if kind == UnitKind.METHOD else symbol


def _package_of(class_name: str) -> str:
    return class_name.rpartition(".")[0]


def _samples(project: Project, bundle_paths: list[str]) -> tuple[str, ...]:
    """패키지에서 가장 자주 나오는 문자열 상수. 사람이 어떤 코드인지 알아보는 데 쓴다."""
    counts: Counter = Counter()
    evidence = project.directory / EVIDENCE_DIR
    for bundle_path in sorted(set(bundle_paths))[:200]:
        path = evidence / bundle_path
        if path.is_file():
            counts.update(_LITERAL.findall(path.read_text(encoding="utf-8", errors="replace")))
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return tuple(text for text, _ in ranked[:SAMPLE_STRINGS])


def _dominant(callers: Counter) -> str | None:
    """부르는 쪽의 대부분이 한 라이브러리이면 그 이름, 여럿이 섞였으면 함께 쓰는 코드."""
    if not callers:
        return None
    name, count = callers.most_common(1)[0]
    return name if count / sum(callers.values()) >= DOMINANT_SHARE else SHARED_LABEL


def find_candidates(project: Project) -> list[Candidate]:
    return survey(project)[0]


def survey(project: Project) -> tuple[list[Candidate], list[dict]]:
    """이름이 줄여진 패키지를 호출 관계로 가린다. (후보, 후보가 아닌 패키지의 사정)을 돌려준다.

    같은 상태에서는 같은 결과가 나온다.
    """
    store = project.store
    scope = project.config.scope
    own_prefixes = [(p, "") for p in scope.own_packages]
    third_prefixes = [(p, "사용자 설정") for p in scope.third_party_packages] + package_prefixes()
    labels: dict[str, str | None] = {}

    def listed(class_name: str) -> Match | None:
        if match_package(class_name, own_prefixes) is not None:
            return None
        return match_package(class_name, third_prefixes)

    # 단위 → (패키지, 갈래, 서드파티 이름). 갈래는 own, third, short 가운데 하나이다.
    info: dict[str, tuple[str, str, str | None]] = {}
    units: Counter = Counter()
    lines: Counter = Counter()
    files: dict[str, list[str]] = defaultdict(list)
    rows = store.query(
        "SELECT unit_id, line_count, json_extract(data, '$.symbol') AS symbol, "
        "json_extract(data, '$.kind') AS kind, json_extract(data, '$.bundle_path') AS path "
        "FROM units WHERE code_kind IN (?, ?) ORDER BY unit_id",
        [CodeKind.JAVA, CodeKind.SMALI],
    )
    for row in rows:
        class_name = _class_of(row["symbol"], row["kind"])
        package = _package_of(class_name)
        if class_name not in labels:
            match = listed(class_name)
            labels[class_name] = match.label if match else None
        label = labels[class_name]
        kept_own = match_package(class_name, own_prefixes) is not None
        if label is not None:
            kind = "third"
        elif is_obfuscated_package(package) and not kept_own:
            kind = "short"
            units[package] += 1
            lines[package] += row["line_count"]
            files[package].append(row["path"])
        else:
            kind = "own"
        info[row["unit_id"]] = (package, kind, label)

    calls_own: Counter = Counter()
    called_by_own: Counter = Counter()
    called_by_third: dict[str, Counter] = defaultdict(Counter)
    calls_third: dict[str, Counter] = defaultdict(Counter)
    called_by_short: dict[str, set[str]] = defaultdict(set)
    for row in store.query("SELECT caller, callee FROM call_edges"):
        caller, callee = info.get(row["caller"]), info.get(row["callee"])
        if caller is None or callee is None:
            continue
        if caller[1] == "short":
            if callee[1] == "own":
                calls_own[caller[0]] += 1
            elif callee[1] == "third":
                calls_third[caller[0]][callee[2]] += 1
        if callee[1] == "short":
            if caller[1] == "own":
                called_by_own[callee[0]] += 1
            elif caller[1] == "third":
                called_by_third[callee[0]][caller[2]] += 1
            elif caller[0] != callee[0]:
                called_by_short[callee[0]].add(caller[0])

    tiers: dict[str, int] = {}
    guess: dict[str, str | None] = {}
    for package in units:
        if not calls_own[package] and called_by_third[package]:
            tiers[package] = 1
            guess[package] = _dominant(called_by_third[package])
    changed = True
    while changed:
        changed = False
        for package in sorted(units):
            callers = called_by_short[package]
            if package in tiers or calls_own[package] or called_by_own[package] or not callers:
                continue
            if all(tiers.get(caller) in (1, 2) for caller in callers):
                tiers[package] = 2
                guess[package] = _dominant(Counter(guess[c] for c in callers if guess.get(c)))
                changed = True
    for package in units:
        if package not in tiers and not calls_own[package] and not called_by_own[package]:
            tiers[package] = 3
            specific = [
                (count, name)
                for name, count in calls_third[package].items()
                if name not in GENERIC_LABELS
            ]
            guess[package] = max(specific)[1] if specific else None

    candidates = [
        Candidate(
            package=package,
            tier=tier,
            units=units[package],
            lines=lines[package],
            label=guess.get(package),
            called_by_third_party=sum(called_by_third[package].values()),
            called_by_own=called_by_own[package],
            calls_third_party=dict(sorted(calls_third[package].items())),
            strings=_samples(project, files[package]),
        )
        for package, tier in tiers.items()
    ]
    # 후보가 아닌 패키지도 사정을 적어 둔다. 사용자가 설정으로 직접 정할 때 본다.
    kept = [
        {
            "package": package or "(패키지 없음)",
            "units": units[package],
            "lines": lines[package],
            "calls_own": calls_own[package],
            "called_by_own": called_by_own[package],
            "called_by_third_party": sum(called_by_third[package].values()),
            "why_kept": (
                "자체 코드를 부른다" if calls_own[package] else "자체 코드가 부르는 것만 확인된다"
            ),
            "frequent_strings": list(_samples(project, files[package])),
        }
        for package in sorted(units, key=lambda name: (-units[name], name))
        if package not in tiers
    ]
    return sorted(candidates, key=lambda c: (c.tier, -c.units, c.package)), kept


def _digest(candidates: list[Candidate]) -> str:
    text = "\n".join(f"{c.package}:{c.tier}:{c.units}:{c.label}" for c in candidates)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def write_candidates(
    project: Project, candidates: list[Candidate], kept: list[dict] | None = None
) -> None:
    listing = [
        {
            "package": c.package or "(패키지 없음)",
            "tier": c.tier,
            "units": c.units,
            "lines": c.lines,
            "likely_library": c.label,
            "called_by_third_party": c.called_by_third_party,
            "called_by_own": c.called_by_own,
            "calls_third_party": c.calls_third_party,
            "frequent_strings": list(c.strings),
        }
        for c in candidates
    ]
    data = json.dumps(
        {
            "tiers": {str(tier): name for tier, name in TIER_NAMES.items()},
            "packages": listing,
            "kept_in_scope": kept or [],
        },
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    )
    path = project.directory / EVIDENCE_DIR / OBFUSCATED_JSON
    write_artifact(path, (data + "\n").encode())
    project.store.record_artifact(
        OBFUSCATED_JSON, hashlib.sha256((data + "\n").encode()).hexdigest(), "sat", "obfuscated"
    )


def _request_text(candidates: list[Candidate]) -> str:
    lines = [
        "이름이 줄여진(난독화된) 패키지 가운데 서드파티로 보이는 것이 있다. 이름으로는 서드파티 "
        "목록과 견줄 수 없어, 지금은 모두 자체 코드로 검토 대상에 들어 있다. 호출 관계로 가린 "
        "후보는 다음과 같다. 세 단 모두 자체 코드를 부르지 않는 패키지이다.",
    ]
    for tier in (1, 2, 3):
        chosen = [c for c in candidates if c.tier == tier]
        total = sum(c.units for c in chosen)
        lines.append(f"\n{tier}단 ({TIER_NAMES[tier]}): 패키지 {len(chosen)}개, 단위 {total:,}개")
        for c in chosen[:LISTED_PER_TIER]:
            label = f" ({c.label})" if c.label else ""
            lines.append(f"  {c.package or '(패키지 없음)'}: 단위 {c.units:,}개{label}")
        if len(chosen) > LISTED_PER_TIER:
            lines.append(f"  외 {len(chosen) - LISTED_PER_TIER}개")
    lines.append(
        f"\n패키지마다의 근거와 자주 나오는 문자열은 증적 묶음의 `{OBFUSCATED_JSON}`에 있다."
    )
    return "\n".join(lines)


def sync_request(project: Project, candidates: list[Candidate]) -> UserRequest | None:
    """후보가 있으면 판단 요청을 만든다. 후보가 바뀌면 지난 요청은 거둔다 (SCP-07)."""
    key = f"{REQUEST_PREFIX}{_digest(candidates)}" if candidates else None
    for old_key, request_id in sorted(project.requests.pending_keys().items()):
        if old_key.startswith(REQUEST_PREFIX) and old_key != key:
            project.requests.withdraw(request_id)
    if key is None or decision_for(project, key) is not None:
        return None
    return project.requests.create(
        type=RequestType.DECISION,
        reason=_request_text(candidates),
        todo=(
            "1단과 2단은 이름이 남은 서드파티 코드에서 이어지는 패키지이다. 3단은 자체 코드와의 "
            "호출 관계가 보이지 않는다는 것뿐이라, 난독화된 자체 코드가 섞여 있을 수 있다. "
            "제외한 패키지 가운데 자체 코드가 직접 부르는 메서드는 경계 코드로 검토 대상에 남는다. "
            "특정 패키지를 남기려면 프로젝트 설정의 scope.own_packages에 `J3.`처럼 적고, 후보에 "
            "없는 패키지를 빼려면 scope.third_party_packages에 적은 뒤 추출을 다시 실행한다. "
            "고른 뒤에는 `sat extract`를 다시 실행해야 분류에 반영된다."
        ),
        options=[OPTION_TIER_2, OPTION_TIER_3, OPTION_NONE],
        dedupe_key=key,
    )


def decision_for(project: Project, key: str) -> str | None:
    return project.store.scalar(
        "SELECT json_extract(data, '$.response') FROM requests WHERE dedupe_key = ? "
        "AND state = 'responded' ORDER BY request_id DESC LIMIT 1",
        [key],
    )


def approved_exclusions(project: Project) -> dict[str, Candidate]:
    """사용자가 제외를 승인한 패키지 → 후보. 분류기가 쓴다.

    후보 목록이 승인받은 때와 달라졌으면 그 승인은 쓰지 않는다. 다시 물어야 한다.
    """
    path = project.directory / EVIDENCE_DIR / OBFUSCATED_JSON
    if not path.is_file():
        return {}
    listing = json.loads(path.read_text(encoding="utf-8"))["packages"]
    candidates = [
        Candidate(
            package="" if item["package"] == "(패키지 없음)" else item["package"],
            tier=item["tier"],
            units=item["units"],
            lines=item["lines"],
            label=item["likely_library"],
            called_by_third_party=item["called_by_third_party"],
            called_by_own=item["called_by_own"],
            calls_third_party=item["calls_third_party"],
        )
        for item in listing
    ]
    answer = decision_for(project, f"{REQUEST_PREFIX}{_digest(candidates)}")
    tiers = EXCLUDED_TIERS.get(answer or "", ())
    return {c.package: c for c in candidates if c.tier in tiers}


def analyze_obfuscated(project: Project) -> list[Candidate]:
    """후보를 다시 가려 목록을 쓰고 판단 요청을 맞춘다."""
    candidates, kept = survey(project)
    if candidates or kept or (project.directory / EVIDENCE_DIR / OBFUSCATED_JSON).is_file():
        write_candidates(project, candidates, kept)
    sync_request(project, candidates)
    return candidates
