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
            )
        store.log_event(
            "extractor_finished",
            {"extractor": name, "units_added": added, "artifacts": len(result.artifacts)},
        )
    return added


def _analyze(
    project: Project,
    summary: ExtractionSummary,
    *,
    units_changed: bool,
    progress: Progress = _silent,
) -> None:
    """추출 뒤의 분석: 분류, 호출 그래프, 경계 코드, 층, 앱 지도, 알려진 취약점 대조.

    모두 결정적이며 LLM을 쓰지 않는다. 다시 실행하면 설정의 변경이 반영된다 (SCP-08).
    """
    from sat.extract.appmap import build_app_map
    from sat.extract.boundary import select_boundary
    from sat.extract.callgraph import assign_layers, build_call_graph
    from sat.extract.classify import classify_units
    from sat.extract.obfuscated import analyze_obfuscated, approved_exclusions
    from sat.extract.osv import match_known_vulnerabilities

    store = project.store
    has_edges = store.scalar("SELECT COUNT(*) FROM call_edges") > 0
    if units_changed or not has_edges:
        progress("호출 그래프를 만든다")
        graph = build_call_graph(project)
        summary.notes.append(
            f"[호출 그래프] 호출이 있는 단위 {graph.units_with_calls}개, "
            f"호출 관계 {graph.edges}개, "
            f"호출을 뽑을 수 없는 단위 {graph.units_without_extraction}개"
        )
    # 이름이 줄여진 서드파티의 후보를 호출 관계로 가린다. 제외는 사용자가 승인한 것만 한다.
    progress("검토 단위를 분류하고 경계 코드를 고른다")
    candidates = analyze_obfuscated(project)
    if candidates:
        approved = approved_exclusions(project)
        by_tier = {tier: sum(c.units for c in candidates if c.tier == tier) for tier in (1, 2, 3)}
        summary.notes.append(
            f"[난독화된 서드파티] 후보 패키지 {len(candidates)}개 (단위: 1단 {by_tier[1]}개, "
            f"2단 {by_tier[2]}개, 3단 {by_tier[3]}개). 제외를 승인받은 패키지 {len(approved)}개"
        )
    classified = classify_units(project)
    boundary = select_boundary(project)
    if boundary.removed:
        classified = classify_units(project)
    layers = assign_layers(project)
    summary.notes.append(
        f"[분류] 검토 대상 {classified.in_scope}개, 서드파티 {classified.third_party}개, "
        f"보일러플레이트 {classified.boilerplate}개, 검토하지 않기로 한 코드 종류 "
        f"{classified.not_selected}개, 경계 코드 "
        f"{boundary.exported_component_units + boundary.called_method_units}개 "
        f"(공개 컴포넌트 {boundary.exported_component_units}, 직접 호출 "
        f"{boundary.called_method_units}), 층 {layers}개"
    )
    progress("앱 지도를 만들고 알려진 취약점을 대조한다")
    build_app_map(project)
    vulns = match_known_vulnerabilities(project)
    if vulns.error:
        summary.notes.append(
            f"[알려진 취약점] 버전이 식별된 라이브러리 {vulns.libraries}개. "
            f"OSV 서버 조회에 실패함 ({vulns.error})"
        )
    elif vulns.request is not None:
        summary.notes.append(
            f"[알려진 취약점] 버전이 식별된 라이브러리 {vulns.libraries}개. "
            "취약점 데이터가 없어 요청을 만듦"
        )
    elif vulns.source:
        summary.notes.append(
            f"[알려진 취약점] 라이브러리 {vulns.libraries}개를 대조해 ({vulns.source}, "
            f"기록 {vulns.records}건) {vulns.registered}건을 새로 등록함"
        )
    if vulns.withdrawn:
        summary.notes.append(f"요청 {vulns.withdrawn}을 거두었다 (사정이 없어짐)")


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
    if prefixes:
        # 이번에 다시 내지 않은 요청은 사정이 없어진 것이므로 거둔다.
        for key, request_id in sorted(project.requests.pending_keys().items()):
            if key.startswith(prefixes) and key not in emitted:
                project.requests.withdraw(request_id)
                summary.notes.append(f"요청 {request_id}을 거두었다 (사정이 없어짐)")
    if analyze:
        _analyze(project, summary, units_changed=bool(total_added), progress=progress)
    if total_added:
        # 단위가 늘면 재진입 규칙을 적용한다 (COV-08, OPS-03).
        stages.on_denominator_grew(project.store, total_added)
    summary.requests_created = sorted(
        r.id for r in project.requests.history() if r.id not in before_requests
    )
    summary.unclassified_files = project.store.count_unclassified_files()
    summary.stage = stages.read_snapshot(project.store).stage
    return summary
