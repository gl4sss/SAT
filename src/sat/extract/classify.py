"""검토 단위의 분류 (요구 명세서 5.2절).

분류는 검토 범위를 정하는 데만 쓴다 (SCP-09). 판별할 수 없는 코드는 자체 코드로 보고 검토
대상에 둔다 (SCP-02, SCP-06). 근거는 단위마다 기록한다 (SCP-01).

함수 단위 하나를 가리는 순서는 다음과 같다. 앞의 것이 이긴다.

1. 사용자 판단이나 추출의 사정으로 이미 정해진 것(면제, ABI 중복, 미확보, 검토 불가)은 손대지
   않는다.
2. `scope.own_functions`, `scope.own_ranges`에 해당하면 자체 코드로 둔다 (SCP-08).
3. `scope.exclude_patterns`, `scope.exclude_ranges`에 해당하면 `검토하지 않기로 한 범위`로
   뺀다 (SCP-07).
4. 다른 함수로 넘기기만 하는 함수는 `연결용 함수`로 뺀다. 호출 그래프는 그것이 가리키는
   함수로 이어 두었다.
5. 이름이 런타임 코드의 이름 꼴에 맞으면 `런타임 코드`로 뺀다 (SCP-05). 디컴파일러가 지은
   이름의 함수에는 견주지 않는다. IDA가 라이브러리 함수로 표시한 것만으로는 빼지 않는다.
6. 사용자가 `조회만`으로 승인한 구성요소에 속하면 `식별된 오픈소스`로 뺀다 (SCP-17).
7. `scope.only_*`로 범위를 좁혔고 거기에 들지 않으면 `검토하지 않기로 한 범위`로 뺀다
   (SCP-14).
8. 나머지는 검토 대상이다.

데이터 단위(함수 포인터 표)는 검토 대상에 둔다. 다만 칸이 아주 많은 표는 런타임이 모든 함수를
담아 두는 표일 가능성이 높아, 검토에 넣을지를 사용자에게 묻는다. 응답하기 전에는 검토 대상에
둔다.
"""

from __future__ import annotations

import bisect
import fnmatch
import hashlib
import json
import re
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources

from sat.config import Config, parse_range
from sat.extract.base import EXTRACTED_DIR, RequestDraft, write_artifact
from sat.models.records import (
    FLAG_AUTO_NAME,
    FLAG_THUNK,
    ExclusionReason,
    RequestType,
    ReviewState,
    Scope,
    UnitKind,
)
from sat.project import EVIDENCE_DIR, Project

EXCLUSIONS_JSON = f"{EXTRACTED_DIR}/exclusions.json"
BIG_TABLE_PREFIX = "big-tables:"
BIG_TABLE_REVIEW = "검토한다"
BIG_TABLE_SKIP = "검토에서 뺀다"

# 분류가 다시 손대지 않는 제외 사유. 사용자 판단이나 추출 단계의 사정으로 정해진 것이다.
_FIXED_REASONS = (
    ExclusionReason.EXEMPTED,
    ExclusionReason.ABI_DUPLICATE,
    ExclusionReason.UNOBTAINED,
    ExclusionReason.DUPLICATE,
)
# 제외 목록에 견본으로 남기는 이름의 수.
_SAMPLES = 20


@dataclass(frozen=True)
class Decision:
    scope: Scope
    reason: ExclusionReason | None
    evidence: str | None
    label: str | None = None


IN_SCOPE = Decision(Scope.IN_SCOPE, None, None)


def function_name(symbol: str) -> str:
    """`이름@주소` → 이름."""
    return symbol.rsplit("@", 1)[0]


@lru_cache(maxsize=1)
def default_runtime_names() -> tuple[tuple[str, str], ...]:
    """패키지에 든 런타임 코드의 이름 꼴. (패턴, 범주)."""
    text = (
        resources.files("sat.resources.native")
        .joinpath("runtime_names.txt")
        .read_text(encoding="utf-8")
    )
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # 패턴과 범주는 공백 둘 이상이나 탭으로 나눈다. `operator new*`처럼 패턴에 공백이 든다.
        parts = re.split(r"\t+| {2,}", line, maxsplit=1)
        if len(parts) == 1:
            parts = line.split(" ", 1)
        pattern = parts[0].strip()
        category = parts[1].strip() if len(parts) > 1 else ""
        rows.append((pattern, category or "런타임 코드"))
    return tuple(rows)


def runtime_digest() -> str:
    """SCP-13: 쓴 판별 데이터의 해시."""
    source = resources.files("sat.resources.native").joinpath("runtime_names.txt")
    return hashlib.sha256(source.read_bytes()).hexdigest()


def _name_matcher(patterns: list[tuple[str, str]]) -> Callable[[str], tuple[str, str] | None]:
    """이름 → (맞은 패턴, 딸린 말). 패턴이 많고 함수가 수십만이므로 꼴에 따라 나누어 견준다."""
    exact: dict[str, tuple[str, str]] = {}
    prefixes: list[tuple[str, tuple[str, str]]] = []
    rest: list[tuple[re.Pattern, tuple[str, str]]] = []
    for pattern, label in patterns:
        if not set(pattern) & set("*?["):
            exact.setdefault(pattern, (pattern, label))
        elif pattern.endswith("*") and not set(pattern[:-1]) & set("*?["):
            prefixes.append((pattern[:-1], (pattern, label)))
        else:
            rest.append((re.compile(fnmatch.translate(pattern)), (pattern, label)))
    heads = tuple(prefix for prefix, _ in prefixes)

    def match(name: str) -> tuple[str, str] | None:
        hit = exact.get(name)
        if hit is not None:
            return hit
        if heads and name.startswith(heads):
            return next(found for prefix, found in prefixes if name.startswith(prefix))
        for compiled, found in rest:
            if compiled.match(name):
                return found
        return None

    return match


def runtime_matcher(config: Config) -> Callable[[str], tuple[str, str] | None]:
    extra = [(pattern, "사용자 설정(runtime_names)") for pattern in config.scope.runtime_names]
    return _name_matcher(extra + list(default_runtime_names()))


class _Ranges:
    """`대상 이름:0x시작-0x끝` 여럿. 대상 이름은 파일 이름이다."""

    def __init__(self, items: tuple[str, ...]) -> None:
        self.by_name: dict[str, list[tuple[int, int, str]]] = defaultdict(list)
        for item in items:
            name, start, end = parse_range(item)
            self.by_name[name].append((start, end, item))

    def __bool__(self) -> bool:
        return bool(self.by_name)

    def find(self, binary_name: str, address: int | None) -> str | None:
        if address is None:
            return None
        for start, end, item in self.by_name.get(binary_name, ()):
            if start <= address < end:
                return item
        return None


@dataclass
class ClassificationSummary:
    units: int = 0
    in_scope: int = 0
    excluded: Counter = field(default_factory=Counter)  # 제외 사유 → 단위 수
    boundary: int = 0
    changed: int = 0
    big_tables: int = 0
    requests: list[RequestDraft] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def text(self) -> str:
        parts = [f"검토 대상 {self.in_scope:,}개"]
        parts += [f"{reason} {count:,}개" for reason, count in sorted(self.excluded.items())]
        if self.boundary:
            parts.append(f"경계 코드 {self.boundary:,}개")
        return ", ".join(parts)


def _libraries(project: Project) -> list[dict]:
    from sat.extract.native import LIBRARIES_JSON

    path = project.directory / EVIDENCE_DIR / LIBRARIES_JSON
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []


INNER_LABEL = "다른 함수의 범위 안"
INNER_MARK = "의 범위 안에 있는 주소이다"
INNER_EVIDENCE = (
    "`{owner}`" + INNER_MARK + ". 디컴파일러가 따로 함수로 만들지 못했다. "
    "그 단위의 원문에 들어 있으므로 거기서 함께 검토한다"
)
NO_SOURCE_PREFIX = "no-source:"
OPTION_KEEP_UNREVIEWABLE = "그대로 둔다"


def settle_inner_functions(project: Project) -> int:
    """다른 함수의 범위 안에 있어 따로 함수가 되지 못한 주소를 그 함수의 단위에 맡긴다.

    이름표나 포인터 칸이 가리키는 주소가 디컴파일러가 잡은 다른 함수의 가운데에 있으면, 그 주소는
    함수로 만들어지지 않아 원문 없는 단위(`검토 불가`)로 등록된다. 그 바이트는 감싼 함수의
    원문에 이미 들어 있으므로 `중복`으로 제외하고, 어느 단위가 맡는지를 근거에 적는다. 감싼
    함수에 원문이 없으면(그것도 `검토 불가`이면) 그대로 둔다. 고친 단위의 수를 돌려준다.
    """
    from sat.extract.native import FUNCTIONS_INDEX

    store = project.store
    rows = store.query(
        "SELECT unit_id, json_extract(data, '$.native.binary_sha256') AS sha, "
        "json_extract(data, '$.native.virtual_address') AS va FROM units "
        "WHERE scope = ? AND json_extract(data, '$.kind') = ? "
        "AND json_extract(data, '$.native.size') = 0",
        [Scope.UNREVIEWABLE, UnitKind.NATIVE_FUNCTION],
    )
    if not rows:
        return 0
    wanted: dict[str, list] = defaultdict(list)
    for row in rows:
        wanted[row["sha"]].append(row)
    evidence = project.directory / EVIDENCE_DIR
    updates = []
    for lib in _libraries(project):
        pending = wanted.get(lib["sha256"])
        path = evidence / lib["directory"] / "index" / FUNCTIONS_INDEX
        if not pending or not path.is_file():
            continue
        ranges = []
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    record = json.loads(line)
                    ranges += [(start, end, record["va"]) for start, end in record["chunks"]]
        ranges.sort()
        starts = [item[0] for item in ranges]
        owners = {
            row["va"]: row
            for row in store.query(
                "SELECT json_extract(data, '$.native.virtual_address') AS va, scope, "
                "json_extract(data, '$.symbol') AS symbol FROM units "
                "WHERE json_extract(data, '$.native.binary_sha256') = ? "
                "AND json_extract(data, '$.kind') = ?",
                [lib["sha256"], UnitKind.NATIVE_FUNCTION],
            )
        }
        for row in pending:
            at = bisect.bisect_right(starts, row["va"]) - 1
            if at < 0 or not ranges[at][0] <= row["va"] < ranges[at][1]:
                continue
            owner = owners.get(ranges[at][2])
            if owner is None or owner["va"] == row["va"] or owner["scope"] == Scope.UNREVIEWABLE:
                continue
            text = INNER_EVIDENCE.format(owner=owner["symbol"])
            reason = ExclusionReason.DUPLICATE
            updates.append((Scope.EXCLUDED, reason, Scope.EXCLUDED, reason, text, row["unit_id"]))
    if updates:
        with store.transaction():
            store.conn.executemany(
                "UPDATE units SET scope = ?, exclusion_reason = ?, data = json_set(data, "
                "'$.scope', ?, '$.exclusion_reason', ?, '$.scope_evidence', ?) WHERE unit_id = ?",
                updates,
            )
            store.log_event("inner_functions_settled", {"units": len(updates)})
    return len(updates)


def no_source_requests(project: Project, decisions: dict[str, str]) -> list[RequestDraft]:
    """원문을 얻지 못해 `검토 불가`로 남은 함수를 사용자가 면제할 수 있게 묻는다 (COV-07).

    묻지 않으면 이 단위들이 분모에 남아 G2를 끝내 막는다. 면제는 사용자만 할 수 있으므로
    대상 바이너리마다 요청 하나로 모아 낸다. `그대로 둔다`를 고른 무리는 다시 묻지 않는다.
    검토 단계에서 반복 실패해 `검토 불가`가 된 단위는 그 단계가 따로 묻는다.
    """
    from sat.userreq.requests import OPTION_EXEMPT

    rows = project.store.query(
        "SELECT unit_id, json_extract(data, '$.native.binary_sha256') AS sha, "
        "json_extract(data, '$.symbol') AS symbol, "
        "json_extract(data, '$.scope_evidence') AS evidence FROM units "
        "WHERE scope = ? AND json_extract(data, '$.review_state') != ? "
        "AND json_extract(data, '$.scope_evidence') NOT LIKE '검토에 반복 실패함%' "
        "ORDER BY unit_id",
        [Scope.UNREVIEWABLE, ReviewState.REVIEWED],
    )
    groups: dict[str, list] = defaultdict(list)
    for row in rows:
        groups[row["sha"] or ""].append(row)
    names = {lib["sha256"]: lib["name"] for lib in _libraries(project)}
    drafts = []
    for sha, members in sorted(groups.items()):
        ids = [row["unit_id"] for row in members]
        digest = hashlib.sha256("\n".join(ids).encode()).hexdigest()[:12]
        key = f"{NO_SOURCE_PREFIX}{sha[:16]}:{digest}"
        if decisions.get(key) == OPTION_KEEP_UNREVIEWABLE:
            continue
        samples = "; ".join(f"{row['symbol']} ({row['evidence']})" for row in members[:_SAMPLES])
        drafts.append(
            RequestDraft(
                type=RequestType.DECISION,
                reason=(
                    f"{names.get(sha, '대상 바이너리')}에서 원문(의사코드와 디스어셈블리)을 "
                    f"얻지 못한 함수가 {len(ids):,}개 있다. `검토 불가`로 등록했으며, 면제하기 "
                    f"전에는 분모에 남아 코드 검토가 끝나지 않는다. 예: {samples}"
                ),
                todo=(
                    f"검토하지 않고 넘어가려면 `{OPTION_EXEMPT}`를 고른다. 면제한 수는 보고서에 "
                    f"적힌다. `{OPTION_KEEP_UNREVIEWABLE}`를 고르면 분모에 남고, 원문을 얻기 "
                    "전에는 코드 검토의 게이트(G2)가 열리지 않는다."
                ),
                options=[OPTION_EXEMPT, OPTION_KEEP_UNREVIEWABLE],
                dedupe_key=key,
                affected_units=tuple(ids),
            )
        )
    return drafts


def mangled_names(project: Project) -> dict[tuple[str, int], str]:
    """(바이너리 해시, 주소) → 풀어 쓰기 전의 이름. 단위의 식별자는 풀어 쓴 이름이다."""
    from sat.extract.callgraph import read_functions
    from sat.extract.native import FUNCTIONS_INDEX

    names: dict[tuple[str, int], str] = {}
    evidence = project.directory / EVIDENCE_DIR
    for lib in _libraries(project):
        path = evidence / lib["directory"] / "index" / FUNCTIONS_INDEX
        if not path.is_file():
            continue
        for row in read_functions(path):
            names[(lib["sha256"], row["va"])] = row["name"]
    return names


def runtime_units(project: Project) -> dict[str, tuple[str, str]]:
    """런타임 코드로 가릴 단위. 단위 ID → (맞은 패턴, 범주). 재정의는 여기서 보지 않는다."""
    match = runtime_matcher(project.config)
    names = mangled_names(project)
    found: dict[str, tuple[str, str]] = {}
    rows = project.store.query(
        "SELECT unit_id, json_extract(data, '$.symbol') AS symbol, "
        "json_extract(data, '$.flags') AS flags, "
        "json_extract(data, '$.native.binary_sha256') AS sha, "
        "json_extract(data, '$.native.virtual_address') AS va FROM units "
        "WHERE json_extract(data, '$.kind') = ? ORDER BY unit_id",
        (UnitKind.NATIVE_FUNCTION,),
    )
    for row in rows:
        if FLAG_AUTO_NAME in (row["flags"] or ""):
            continue
        hit = match(function_name(row["symbol"]))
        if hit is None:
            raw = names.get((row["sha"], row["va"]))
            hit = match(raw) if raw else None
        if hit is not None:
            found[row["unit_id"]] = hit
    return found


def _table_sizes(project: Project) -> dict[tuple[str, str], int]:
    """(바이너리 해시, 단위 식별자) → 표의 칸 수."""
    from sat.extract.native import DATA_UNITS_FILE

    sizes: dict[tuple[str, str], int] = {}
    evidence = project.directory / EVIDENCE_DIR
    for lib in _libraries(project):
        path = evidence / lib["directory"] / "index" / DATA_UNITS_FILE
        if not path.is_file():
            continue
        for unit in json.loads(path.read_text(encoding="utf-8")):
            sizes[(lib["sha256"], unit["symbol"])] = len(unit["slots"])
    return sizes


def classify_units(
    project: Project,
    decisions: dict[str, str] | None = None,
    runtime: dict[str, tuple[str, str]] | None = None,
    skip_binaries: set[str] | None = None,
) -> ClassificationSummary:
    """모든 검토 단위를 분류한다. 설정이 바뀌면 다시 실행해 결과를 고칠 수 있다 (SCP-08)."""
    from sat.extract.components import TREATMENT_LOOKUP

    store = project.store
    scope = project.config.scope
    decisions = decisions or {}
    if runtime is None:
        runtime = runtime_units(project)
    libraries = {lib["sha256"]: lib for lib in _libraries(project)}
    own_names = _name_matcher([(p, "scope.own_functions") for p in scope.own_functions])
    exclude_names = _name_matcher([(p, "scope.exclude_patterns") for p in scope.exclude_patterns])
    only_names = _name_matcher([(p, "scope.only_functions") for p in scope.only_functions])
    own_ranges = _Ranges(scope.own_ranges)
    exclude_ranges = _Ranges(scope.exclude_ranges)
    only_ranges = _Ranges(scope.only_ranges)
    narrowed = bool(scope.only_binaries or scope.only_functions or scope.only_ranges)
    lookup_only = {
        (component.binary_id, component.name): component
        for component in store.list_components()
        if component.approved and component.treatment == TREATMENT_LOOKUP
    }
    table_sizes = _table_sizes(project)
    limit = project.config.extract.big_table_slots

    summary = ClassificationSummary()
    updates = []
    listing: dict[tuple[str, str], dict] = {}
    big: dict[str, list[tuple[str, str, int]]] = defaultdict(list)
    rows = store.query(
        "SELECT unit_id, scope, exclusion_reason, "
        "json_extract(data, '$.symbol') AS symbol, json_extract(data, '$.kind') AS kind, "
        "json_extract(data, '$.flags') AS flags, json_extract(data, '$.component') AS component, "
        "json_extract(data, '$.scope_evidence') AS evidence, "
        "json_extract(data, '$.boundary') AS boundary, "
        "json_extract(data, '$.native.binary_sha256') AS sha, "
        "json_extract(data, '$.native.virtual_address') AS va FROM units ORDER BY unit_id"
    )

    def narrowing(name: str, binary_name: str, va: int | None) -> Decision | None:
        """SCP-14: 범위를 좁혔을 때, 고르지 않은 단위."""
        if not narrowed:
            return None
        chosen = True
        if scope.only_binaries:
            chosen = any(fnmatch.fnmatchcase(binary_name, p) for p in scope.only_binaries)
        if chosen and (scope.only_functions or scope.only_ranges):
            chosen = bool(
                (scope.only_functions and only_names(name))
                or (only_ranges and only_ranges.find(binary_name, va))
            )
        if chosen:
            return None
        return Decision(
            Scope.EXCLUDED,
            ExclusionReason.NOT_SELECTED,
            "설정의 scope.only_binaries, only_functions, only_ranges로 좁힌 범위에 들지 않는다",
            "좁힌 범위 밖",
        )

    def decide(row, name: str, binary_name: str, binary_id: str) -> Decision:
        va = row["va"]
        flags = row["flags"] or ""
        if skip_binaries and row["sha"] in skip_binaries:
            return Decision(
                Scope.EXCLUDED,
                ExclusionReason.NOT_SELECTED,
                "작성 언어 때문에 사용자가 이 대상을 검토에서 빼기로 했다 (EXT-25)",
                "작성 언어 때문에 뺀 대상",
            )
        if scope.own_functions and (hit := own_names(name)):
            return Decision(
                Scope.IN_SCOPE, None, f"자체 코드: 설정의 scope.own_functions `{hit[0]}`에 해당한다"
            )
        if own_ranges and (item := own_ranges.find(binary_name, va)):
            return Decision(
                Scope.IN_SCOPE, None, f"자체 코드: 설정의 scope.own_ranges `{item}`에 든다"
            )
        if scope.exclude_patterns and (hit := exclude_names(name)):
            return Decision(
                Scope.EXCLUDED,
                ExclusionReason.NOT_SELECTED,
                f"설정의 scope.exclude_patterns `{hit[0]}`에 해당한다",
                f"exclude_patterns `{hit[0]}`",
            )
        if exclude_ranges and (item := exclude_ranges.find(binary_name, va)):
            return Decision(
                Scope.EXCLUDED,
                ExclusionReason.NOT_SELECTED,
                f"설정의 scope.exclude_ranges `{item}`에 든다",
                f"exclude_ranges `{item}`",
            )
        if row["kind"] == UnitKind.DATA:
            outside = narrowing(name, binary_name, va)
            if outside is not None:
                # 이미 범위 밖인 표는 묻지 않는다. 응답이 결과를 바꾸지 않는다.
                return outside
            slots = table_sizes.get((row["sha"], row["symbol"]), 0)
            if slots > limit:
                big[row["sha"]].append((row["unit_id"], row["symbol"], slots))
            return IN_SCOPE
        if FLAG_THUNK in flags:
            return Decision(
                Scope.EXCLUDED,
                ExclusionReason.THUNK,
                "다른 함수로 넘기기만 하는 함수이다. 호출 그래프는 가리키는 함수로 이었다",
                "연결용 함수",
            )
        hit = runtime.get(row["unit_id"])
        if hit is not None:
            return Decision(
                Scope.EXCLUDED,
                ExclusionReason.RUNTIME,
                f"{hit[1]}. 이름이 `{hit[0]}`에 해당한다",
                hit[1],
            )
        component = lookup_only.get((binary_id, row["component"])) if row["component"] else None
        if component is not None:
            version = f" {component.version}" if component.version else ""
            return Decision(
                Scope.EXCLUDED,
                ExclusionReason.OPEN_SOURCE,
                f"{component.label}{version} [{component.name}]. 사용자가 `{TREATMENT_LOOKUP}`"
                "으로 승인했다",
                f"{component.label} [{component.name}]",
            )
        return narrowing(name, binary_name, va) or IN_SCOPE

    decided: dict[str, tuple] = {}
    stale_boundary: list[tuple[str]] = []
    inner: dict[str, list[str]] = defaultdict(list)
    for row in rows:
        summary.units += 1
        if row["exclusion_reason"] in _FIXED_REASONS or row["scope"] == Scope.UNREVIEWABLE:
            if row["exclusion_reason"] == ExclusionReason.DUPLICATE and INNER_MARK in (
                row["evidence"] or ""
            ):
                inner[(libraries.get(row["sha"]) or {}).get("name", "")].append(row["symbol"])
            continue
        lib = libraries.get(row["sha"]) or {}
        name = function_name(row["symbol"])
        decision = decide(row, name, lib.get("name", ""), lib.get("binary_id", ""))
        decided[row["unit_id"]] = (row, decision, name, lib.get("name", ""))

    # 칸이 아주 많은 표: 사용자의 응답을 따른다. 응답이 없으면 검토 대상에 두고 묻는다.
    for sha, tables in sorted(big.items()):
        lib = libraries.get(sha) or {}
        digest = hashlib.sha256(
            "\n".join(f"{symbol}:{slots}" for _, symbol, slots in sorted(tables)).encode()
        ).hexdigest()[:12]
        key = f"{BIG_TABLE_PREFIX}{sha[:16]}:{digest}"
        choice = decisions.get(key)
        summary.big_tables += len(tables)
        text = "\n".join(
            f"  - {symbol}: 칸 {slots:,}개"
            for _, symbol, slots in sorted(tables, key=lambda t: t[1])
        )
        if choice == BIG_TABLE_SKIP:
            for unit_id, _symbol, slots in tables:
                row, _decision, name, binary_name = decided[unit_id]
                decided[unit_id] = (
                    row,
                    Decision(
                        Scope.EXCLUDED,
                        ExclusionReason.NOT_SELECTED,
                        f"칸이 {slots:,}개인 함수 포인터 표이다. 사용자가 검토에서 빼기로 했다 "
                        "(표가 가리키는 함수는 각각 검토 단위로 남는다)",
                        "칸이 많은 함수 포인터 표",
                    ),
                    name,
                    binary_name,
                )
            summary.notes.append(
                f"{lib.get('name', sha[:16])}: 칸이 {limit:,}개를 넘는 표 {len(tables)}개를 "
                "사용자의 응답에 따라 검토에서 뺐다"
            )
        elif choice != BIG_TABLE_REVIEW:
            summary.requests.append(
                RequestDraft(
                    type=RequestType.DECISION,
                    reason=(
                        f"{lib.get('name', sha[:16])}에 칸이 {limit:,}개를 넘는 함수 포인터 표가 "
                        f"{len(tables)}개 있다. 런타임이 모든 함수의 주소를 담아 두는 표로 "
                        "보인다. 표가 가리키는 함수는 표와 관계없이 각각 검토 단위이다.\n" + text
                    ),
                    todo=(
                        f"`{BIG_TABLE_SKIP}`를 고르면 이 표들을 `검토하지 않기로 한 범위`로 빼고 "
                        f"보고서에 그 수를 남긴다. `{BIG_TABLE_REVIEW}`를 고르면 표의 목록도 "
                        "검토 단위로 읽는다 (표가 크면 묶음이 많아진다). 응답하기 전에는 검토 "
                        "대상에 둔다. 기준은 설정의 extract.big_table_slots이다."
                    ),
                    options=[BIG_TABLE_SKIP, BIG_TABLE_REVIEW],
                    dedupe_key=key,
                )
            )

    for unit_id, (row, decision, name, binary_name) in decided.items():
        # 경계 코드로 다시 들인 단위는 그대로 둔다. 경계 코드 선정이 따로 관리한다.
        if row["boundary"] and decision.reason is ExclusionReason.OPEN_SOURCE:
            summary.boundary += 1
            summary.in_scope += 1
            continue
        if row["boundary"]:
            # 구성요소가 더는 검토에서 빠지지 않는다. 경계 코드가 아니라 보통의 단위이다.
            stale_boundary.append((unit_id,))
        if decision.scope is Scope.IN_SCOPE:
            summary.in_scope += 1
        else:
            summary.excluded[decision.reason.value] += 1
            entry = listing.setdefault(
                (decision.reason.value, decision.label or ""),
                {
                    "reason": decision.reason.value,
                    "name": decision.label or "",
                    "units": 0,
                    "binaries": set(),
                    "samples": [],
                },
            )
            entry["units"] += 1
            entry["binaries"].add(binary_name)
            if len(entry["samples"]) < _SAMPLES:
                entry["samples"].append(name)
        current = (row["scope"], row["exclusion_reason"], row["evidence"])
        if current != (decision.scope, decision.reason, decision.evidence):
            updates.append(
                (
                    decision.scope,
                    decision.reason,
                    decision.scope,
                    decision.reason,
                    decision.evidence,
                    unit_id,
                )
            )

    with store.transaction():
        store.conn.executemany(
            "UPDATE units SET scope = ?, exclusion_reason = ?, data = json_set(data, "
            "'$.scope', ?, '$.exclusion_reason', ?, '$.scope_evidence', ?) WHERE unit_id = ?",
            updates,
        )
        store.conn.executemany(
            "UPDATE units SET data = json_set(data, '$.boundary', json('false')) WHERE unit_id = ?",
            stale_boundary,
        )
        store.log_event(
            "units_classified",
            {
                "units": summary.units,
                "in_scope": summary.in_scope,
                "excluded": dict(sorted(summary.excluded.items())),
                "changed": len(updates),
                "runtime_names_sha256": runtime_digest(),
            },
        )
    summary.changed = len(updates)
    for binary_name, symbols in sorted(inner.items()):
        # 분류가 건드리지 않는 것이지만 제외 목록에는 함께 싣는다 (AC-25).
        summary.excluded[ExclusionReason.DUPLICATE.value] += len(symbols)
        entry = listing.setdefault(
            (ExclusionReason.DUPLICATE.value, INNER_LABEL),
            {
                "reason": ExclusionReason.DUPLICATE.value,
                "name": INNER_LABEL,
                "units": 0,
                "binaries": set(),
                "samples": [],
            },
        )
        entry["units"] += len(symbols)
        entry["binaries"].add(binary_name)
        entry["samples"] += [function_name(s) for s in symbols[: _SAMPLES - len(entry["samples"])]]
    _write_exclusion_list(project, listing)
    return summary


def _write_exclusion_list(project: Project, listing: dict[tuple[str, str], dict]) -> None:
    """SCP-03: 제외한 것의 이름과 판별 근거를 목록으로 남긴다."""
    rows = [
        {**entry, "binaries": sorted(entry["binaries"])} for _key, entry in sorted(listing.items())
    ]
    data = json.dumps(rows, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    path = project.directory / EVIDENCE_DIR / EXCLUSIONS_JSON
    write_artifact(path, data.encode())
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    project.store.record_artifact(EXCLUSIONS_JSON, digest, "sat", "unit-classifier")
