"""코드 추출 단계(S1)의 흐름.

인벤토리를 만들고, 대상 바이너리를 정하고, 등록된 추출기를 차례로 돌리고, 그 결과를 상태
저장소에 반영한다. 검토 단위의 ID는 여기서만 정한다.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from sat.extract.base import (
    ExtractContext,
    ExtractionResult,
    Extractor,
    UnitDraft,
    sha256_file,
)
from sat.extract.inventory import InventorySummary, load_entries, run_inventory
from sat.extract.policy import sync_policy
from sat.extract.targets import select_targets
from sat.models.records import ReviewUnit
from sat.orchestrator import stages
from sat.project import EVIDENCE_DIR, Project
from sat.store import unit_key


@dataclass
class ExtractionSummary:
    inventory: InventorySummary
    skipped: list[str]
    units_added: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    requests_created: list[str] = field(default_factory=list)
    unclassified_files: int = 0
    binaries: int = 0
    stage: str = "S1"


# 추출기 이름 → 사람이 읽을 설명. 진행 상황을 알릴 때 쓴다.
EXTRACTOR_LABELS = {
    "native": "대상 바이너리를 IDA로 디컴파일한다. 바이너리마다 여러 분이 걸릴 수 있다",
}
Progress = Callable[[str], None]


def _silent(_: str) -> None:
    return None


# 추출기가 만드는 요청의 중복 방지 키 접두사. 추출을 다시 돌릴 때 대기 중인 요청과 맞춘다.
EXTRACTOR_REQUEST_PREFIXES = ("tool:", "native-scope:")
# 추출 뒤의 분석이 만드는 요청: 구성요소 후보, 칸이 많은 표, 인식되지 않은 코드, 작성 언어,
# 원문을 얻지 못한 함수.
ANALYSIS_REQUEST_PREFIXES = (
    "components:",
    "big-tables:",
    "unrecognized:",
    "language:",
    "no-source:",
)
# 대상을 정하는 단계가 만드는 요청. 이 단계는 추출기를 바꾸어 돌려도 늘 돈다.
TARGET_REQUEST_PREFIXES = ("packer:", "unsupported:")


def default_extractors() -> list[Extractor]:
    # 순서가 결과에 영향을 주지 않도록, 추출기는 서로 다른 파일을 맡는다.
    from sat.extract.native import NativeExtractor

    return [NativeExtractor()]


def _decisions(project: Project) -> dict[str, str]:
    """중복 방지 키마다 가장 최근에 받은 응답."""
    rows = project.store.query(
        "SELECT dedupe_key, data FROM requests WHERE dedupe_key IS NOT NULL "
        "AND state = 'responded' ORDER BY request_id"
    )
    return {row["dedupe_key"]: json.loads(row["data"])["response"] for row in rows}


def _sort_key(draft: UnitDraft) -> tuple:
    return (draft.bundle_path, draft.line_start, draft.line_end, draft.kind, draft.symbol)


def _register_units(project: Project, drafts: list[UnitDraft]) -> int:
    """초안을 정해진 순서로 정렬해 ID를 붙인다. 이미 등록된 단위는 건너뛴다 (NFR-01)."""
    store = project.store
    with store.transaction():
        fresh = []
        seen = set()
        for draft in sorted(drafts, key=_sort_key):
            key = unit_key(draft.container_path, draft.kind, draft.symbol)
            if key in seen or store.has_unit_key(key):
                continue
            seen.add(key)
            fresh.append(draft)
        ids = store.next_ids("U", len(fresh))
        units = [
            ReviewUnit(id=unit_id, **draft.model_dump())
            for unit_id, draft in zip(ids, fresh, strict=True)
        ]
        return store.add_units(units)


def _apply(project: Project, ctx: ExtractContext, name: str, result: ExtractionResult) -> int:
    store = project.store
    with store.transaction():
        for artifact in result.artifacts:
            store.record_artifact(
                artifact.bundle_path,
                sha256_file(ctx.local(artifact.bundle_path)),
                artifact.tool,
                artifact.tool_version,
            )
        for container_path, (scope, reason) in sorted(result.file_scopes.items()):
            store.set_file_scope(container_path, scope, reason)
        added = _register_units(project, result.units)
        for draft in result.requests:
            project.requests.create(
                type=draft.type,
                reason=draft.reason,
                todo=draft.todo,
                options=draft.options,
                error_text=draft.error_text,
                dedupe_key=draft.dedupe_key,
                affected_units=draft.affected_units,
            )
        store.log_event(
            "extractor_finished",
            {"extractor": name, "units_added": added, "artifacts": len(result.artifacts)},
        )
    return added


def _analyze(
    project: Project,
    summary: ExtractionSummary,
    decisions: dict[str, str],
    *,
    units_changed: bool,
    progress: Progress = _silent,
) -> set[str]:
    """추출 뒤의 분석: 호출 그래프, 구성요소, 분류, 경계 코드, 층, 진입점 후보, 바이너리 지도,
    알려진 취약점 조회.

    모두 결정적이며 LLM을 쓰지 않는다. 다시 실행하면 설정의 변경이 반영된다 (SCP-08). 이번에 낸
    요청의 중복 방지 키를 돌려준다.
    """
    from sat.extract.binmap import build_bin_map, skipped_binaries
    from sat.extract.boundary import select_boundary
    from sat.extract.callgraph import (
        CALLGRAPH_SCHEME,
        META_CALLGRAPH_SCHEME,
        assign_layers,
        build_call_graph,
    )
    from sat.extract.classify import (
        classify_units,
        no_source_requests,
        runtime_units,
        settle_inner_functions,
    )
    from sat.extract.components import identify_components
    from sat.extract.entrypoints import describe, find_entry_candidates
    from sat.extract.osv import match_known_vulnerabilities

    store = project.store
    drafts = []
    has_edges = store.scalar("SELECT COUNT(*) FROM call_edges") > 0
    # 만드는 방식이 바뀌면 단위가 그대로여도 다시 만든다. 호출 목록이 검증의 기준이기 때문이다.
    current = store.get_meta(META_CALLGRAPH_SCHEME) == CALLGRAPH_SCHEME
    if units_changed or not has_edges or not current:
        progress("호출 그래프를 만든다")
        graph = build_call_graph(project)
        store.set_meta(META_CALLGRAPH_SCHEME, CALLGRAPH_SCHEME)
        kinds = ", ".join(f"{kind} {count:,}개" for kind, count in sorted(graph.by_kind.items()))
        summary.notes.append(
            f"[호출 그래프] 호출이 있는 단위 {graph.units_with_calls:,}개, "
            f"호출 관계 {graph.edges:,}개 ({kinds}), 연결용 함수를 건너 이은 호출 "
            f"{graph.thunks_folded:,}개, 호출을 뽑을 수 없는 단위 "
            f"{graph.units_without_extraction:,}개"
        )
    progress("런타임 코드와 구성요소를 가린다")
    runtime = runtime_units(project)
    found = identify_components(project, decisions, set(runtime))
    drafts += found.requests
    summary.notes += [f"[구성요소] {note}" for note in found.notes]
    progress("검토 단위를 분류하고 경계 코드를 고른다")
    settled = settle_inner_functions(project)
    if settled:
        summary.notes.append(
            f"[분류] 다른 함수의 범위 안에 있어 따로 함수가 되지 못한 주소 {settled:,}개를 "
            "그 함수의 단위에 맡기고 `중복`으로 제외했다"
        )
    drafts += no_source_requests(project, decisions)
    skip = skipped_binaries(project, decisions)
    classified = classify_units(project, decisions, runtime, skip)
    boundary = select_boundary(project)
    if boundary.total or boundary.removed:
        classified = classify_units(project, decisions, runtime, skip)
    drafts += classified.requests
    layers = assign_layers(project)
    summary.notes.append(
        f"[분류] {classified.text()} (경계 코드: 내보낸 함수 {boundary.exported_units:,}개, "
        f"자체 코드가 직접 부르는 함수 {boundary.called_units:,}개), 층 {layers}개"
    )
    summary.notes += [f"[분류] {note}" for note in classified.notes]
    progress("진입점 후보를 뽑는다")
    entries = find_entry_candidates(project)
    store.set_meta("entry_unknowns", entries.unknowns)
    summary.notes += [f"[진입점 후보] {line}" for line in describe(entries)]
    for binary_id, reasons in sorted(entries.unknowns.items()):
        summary.notes += [f"[진입점 후보] {binary_id}: {reason}" for reason in reasons]
    progress("바이너리 지도를 만들고 알려진 취약점을 조회한다")
    vulns = match_known_vulnerabilities(project)
    if vulns.error:
        summary.notes.append(
            f"[알려진 취약점] 버전이 식별된 구성요소 {vulns.libraries}개. "
            f"OSV 서버 조회에 실패함 ({vulns.error})"
        )
    elif vulns.request is not None:
        summary.notes.append(
            f"[알려진 취약점] 버전이 식별된 구성요소 {vulns.libraries}개. "
            "취약점 데이터가 없어 요청을 만듦"
        )
    elif vulns.source:
        states = ", ".join(f"{state} {count}개" for state, count in vulns.states.items())
        summary.notes.append(
            f"[알려진 취약점] 구성요소 {vulns.libraries}개를 조회해 ({vulns.source}, "
            f"기록 {vulns.records}건) {vulns.registered}건을 새로 등록함. 구성요소별 상태: {states}"
        )
    elif vulns.skipped:
        summary.notes.append(
            f"[알려진 취약점] 조회할 수 있는 구성요소가 없다 (조회하지 않은 구성요소 "
            f"{vulns.skipped}개: 승인 전이거나 저장소·버전을 모른다)"
        )
    if vulns.withdrawn:
        summary.notes.append(f"요청 {vulns.withdrawn}을 거두었다 (사정이 없어짐)")
    bin_map = build_bin_map(project, decisions)
    drafts += bin_map.requests
    summary.notes += [f"[바이너리 지도] {note}" for note in bin_map.notes]
    with store.transaction():
        for draft in drafts:
            project.requests.create(
                type=draft.type,
                reason=draft.reason,
                todo=draft.todo,
                options=draft.options,
                error_text=draft.error_text,
                dedupe_key=draft.dedupe_key,
                affected_units=draft.affected_units,
            )
    return {draft.dedupe_key for draft in drafts}


def run_extraction(
    project: Project,
    extractors: list[Extractor] | None = None,
    *,
    analyze: bool | None = None,
    progress: Progress = _silent,
) -> ExtractionSummary:
    """S1의 추출을 실행한다. 다시 실행해도 단위와 분류가 중복되지 않는다.

    `analyze`를 주지 않으면 기본 추출기를 쓸 때만 추출 뒤의 분석을 한다. `progress`에는 지금
    하는 일을 한 줄씩 알린다. 디컴파일은 오래 걸리므로, 알리지 않으면 멈춘 것처럼 보인다.
    """
    if analyze is None:
        analyze = extractors is None
    progress("대상을 풀어 파일 목록을 만든다")
    inventory, skipped = run_inventory(project)
    progress(f"파일 {inventory.files:,}개를 목록에 넣었다")
    summary = ExtractionSummary(inventory=inventory, skipped=skipped)
    before_requests = {r.id for r in project.requests.history()}
    decisions = _decisions(project)
    summary.notes += [f"[제보 범위 문서] {note}" for note in sync_policy(project)]
    progress("대상 바이너리를 정한다")
    targets = select_targets(project, decisions)
    summary.binaries = targets.binaries
    summary.notes += [f"[대상] {note}" for note in targets.notes]
    emitted: set[str] = set()
    with project.store.transaction():
        for draft in targets.requests:
            emitted.add(draft.dedupe_key)
            project.requests.create(
                type=draft.type,
                reason=draft.reason,
                todo=draft.todo,
                options=draft.options,
                error_text=draft.error_text,
                dedupe_key=draft.dedupe_key,
                affected_units=draft.affected_units,
            )
    ctx = ExtractContext(
        project_dir=project.directory,
        evidence_dir=project.directory / EVIDENCE_DIR,
        config=project.config,
        decisions=decisions,
        progress=progress,
    )
    total_added = 0
    sync_requests = extractors is None
    for extractor in extractors if extractors is not None else default_extractors():
        files = extractor.select(load_entries(project))
        if not files:
            continue
        label = EXTRACTOR_LABELS.get(extractor.name, "")
        progress(
            f"추출기 {extractor.name} 시작: 파일 {len(files):,}개"
            + (f" ({label})" if label else "")
        )
        project.store.log_event(
            "extractor_started", {"extractor": extractor.name, "files": len(files)}
        )
        started = time.monotonic()
        result = extractor.run(ctx, files)
        emitted |= {draft.dedupe_key for draft in result.requests}
        added = _apply(project, ctx, extractor.name, result)
        seconds = time.monotonic() - started
        progress(f"추출기 {extractor.name} 끝: 새 검토 단위 {added:,}개, {seconds:.0f}초")
        summary.units_added[extractor.name] = added
        summary.notes += [f"[{extractor.name}] {note}" for note in result.notes]
        total_added += added
    prefixes = TARGET_REQUEST_PREFIXES + (EXTRACTOR_REQUEST_PREFIXES if sync_requests else ())
    if analyze:
        emitted |= _analyze(
            project, summary, decisions, units_changed=bool(total_added), progress=progress
        )
        prefixes += ANALYSIS_REQUEST_PREFIXES
    if prefixes:
        # 이번에 다시 내지 않은 요청은 사정이 없어진 것이므로 거둔다.
        for key, request_id in sorted(project.requests.pending_keys().items()):
            if key.startswith(prefixes) and key not in emitted:
                project.requests.withdraw(request_id)
                summary.notes.append(f"요청 {request_id}을 거두었다 (사정이 없어짐)")
    if total_added:
        # 단위가 늘면 재진입 규칙을 적용한다 (COV-08, OPS-03).
        stages.on_denominator_grew(project.store, total_added)
    summary.requests_created = sorted(
        r.id for r in project.requests.history() if r.id not in before_requests
    )
    summary.unclassified_files = project.store.count_unclassified_files()
    summary.stage = stages.read_snapshot(project.store).stage
    return summary
