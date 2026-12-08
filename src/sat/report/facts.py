"""보고서에 쓸 자료 (부록 C.5의 3, RPT-01, RPT-03, RPT-06).

상태 저장소에서 수치와 레코드를 뽑아 프롬프트에 실을 글로 만든다. 보고서의 수치는 여기서 낸
값과 대조한다 (RPT-10). 모두 결정적이며 LLM을 쓰지 않는다.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field

from sat.attack_surface import ATTACK_SURFACES
from sat.escalate import overlap
from sat.escalate.prompt import render_chain, render_finding
from sat.extract.binmap import BIN_MAP_JSON
from sat.extract.classify import EXCLUSIONS_JSON
from sat.models.records import (
    Chain,
    ChainStatus,
    ExclusionReason,
    Finding,
    FindingKind,
    FindingStatus,
    Impact,
    Likelihood,
    RequestType,
    Scope,
)
from sat.orchestrator import stages
from sat.project import EVIDENCE_DIR, META_TARGETS, Project
from sat.userreq.requests import OPTION_EXEMPT

SECRET_CATEGORY = "비밀값"
SECRET_MIN_LENGTH = 8
SECRET_KEEP = 4
MASK = "****"
_N = SECRET_MIN_LENGTH
_LITERAL = re.compile(rf"\"([^\"\\\n]{{{_N},}})\"|'([^'\\\n]{{{_N},}})'")
TOP_CATEGORIES = 15
FINDINGS_MD = "findings.md"
THIRD_PARTY_MD = "third-party.md"
CHAINS_MD = "chains.md"
META_GROUPS = "report_groups"


@dataclass
class Facts:
    """보고서 하나에 주는 자료."""

    numbers: dict[str, float] = field(default_factory=dict)
    sections: list[tuple[str, list[str]]] = field(default_factory=list)
    required_ids: list[str] = field(default_factory=list)

    def number(self, section: list[str], name: str, value: float) -> None:
        self.numbers[name] = value
        shown = f"{value:,}" if isinstance(value, int) else f"{value}"
        section.append(f"- {name}: {shown}")

    def text(self) -> str:
        return "\n\n".join(f"[{title}]\n" + "\n".join(lines) for title, lines in self.sections)

    def version(self) -> str:
        """자료가 바뀌면 달라지는 값. 같은 자료로 보고서를 다시 쓰지 않기 위해 쓴다."""
        return hashlib.sha256(self.text().encode()).hexdigest()[:12]


# ---------------------------------------------------------------- 비밀값 (RPT-06)


def secret_literals(project: Project) -> list[str]:
    """비밀값으로 분류된 발견의 스니펫에 든 문자열 상수. 긴 것부터 돌려준다."""
    found: set[str] = set()
    for finding in project.store.list_findings():
        if SECRET_CATEGORY not in finding.category or not finding.location:
            continue
        for location in finding.location:
            for match in _LITERAL.finditer(location.snippet):
                found.add(match.group(1) or match.group(2))
    return sorted(found, key=lambda s: (-len(s), s))


def mask(text: str, secrets: list[str]) -> str:
    """비밀값의 앞 몇 글자만 남기고 가린다."""
    for secret in secrets:
        text = text.replace(secret, secret[:SECRET_KEEP] + MASK)
    return text


# ---------------------------------------------------------------- 공통


def _excluded_components(project: Project) -> list[dict]:
    """제외 목록(SCP-03)에서 식별된 오픈소스로 뺀 구성요소."""
    rows = _read_json(project, EXCLUSIONS_JSON) or []
    return [row for row in rows if row.get("reason") == ExclusionReason.OPEN_SOURCE.value]


def _read_json(project: Project, bundle_path: str):
    path = project.directory / EVIDENCE_DIR / bundle_path
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def _registered(project: Project, kind: str | None = None) -> list[Finding]:
    return [f for f in project.store.list_findings(kind) if f.status is FindingStatus.REGISTERED]


SURFACE_STAGES = {"review-": "코드 검토", "escalate-": "취약점 키우기"}


def surfaces_used(project: Project) -> dict[str, list[tuple[str, ...]]]:
    """단계마다 실제 실행에 쓰인 공격 표면 선택. 실행 기록에 남은 설정에서 읽는다 (OPS-04).

    지금의 설정값만 보면, 단계마다 선택이 달랐거나 도중에 바꾼 것이 보고서에 드러나지 않는다.
    """
    used: dict[str, list[tuple[str, ...]]] = {name: [] for name in SURFACE_STAGES.values()}
    for row in project.store.query("SELECT data FROM runs ORDER BY run_id"):
        run = json.loads(row["data"])
        version = run.get("prompt_version") or ""
        stage = next(
            (n for prefix, n in SURFACE_STAGES.items() if version.startswith(prefix)), None
        )
        if stage is None:
            continue
        scope = (run.get("config") or {}).get("scope") or {}
        # 이 설정이 생기기 전의 실행은 모든 공격 표면을 본 것이다.
        chosen = tuple(scope.get("attack_surfaces") or ("all",))
        if chosen not in used[stage]:
            used[stage].append(chosen)
    return used


def _surface_names(selected: tuple[str, ...]) -> str:
    return ", ".join(ATTACK_SURFACES.get(key, key) for key in selected)


def surfaces_line(project: Project) -> str:
    """종합 보고서의 검토 범위에 적는, 우선 조사한 공격 표면."""
    used = surfaces_used(project)
    tail = "코드 검토의 범위 제한이 아니라 체인 조사 우선순위이다."
    distinct = {chosen for selections in used.values() for chosen in selections}
    if len(distinct) <= 1:
        chosen = next(iter(distinct), project.config.scope.attack_surfaces)
        return f"- 우선 조사한 공격 표면: {_surface_names(chosen)}. {tail}"
    parts = [
        f"{stage}: " + " → ".join(_surface_names(chosen) for chosen in selections)
        for stage, selections in used.items()
        if selections
    ]
    return (
        "- 우선 조사한 공격 표면은 실행마다 달랐다: "
        + "; ".join(parts)
        + ". 선택을 바꾸기 전에 끝난 작업은 다시 하지 않았다. "
        + tail
    )


def reportable_chains(project: Project) -> list[Chain]:
    """RPT-02: 등급으로 보아 취약점 보고서를 쓸 수 있는 성립한 체인."""
    wanted = [Likelihood.CONFIRMED]
    if project.config.report.include_likely:
        wanted.append(Likelihood.LIKELY)
    return [
        chain
        for chain in project.store.list_chains(ChainStatus.ESTABLISHED)
        if chain.likelihood.grade in wanted
    ]


def group_candidates(project: Project) -> list[Chain]:
    """묶기의 대상. 보고서를 쓸 수 있고 다른 체인에 덮이지 않는 체인이다."""
    kept, _ = overlap.split_covered(reportable_chains(project))
    return kept


def grouping_version(chains: list[Chain]) -> str:
    """묶기의 대상이 바뀌면 달라지는 값. 대상이 같으면 다시 묶지 않는다."""
    text = json.dumps(
        [
            [
                chain.id,
                [link.finding_id for link in chain.links],
                chain.likelihood.grade,
                chain.impact.grade,
                chain.hypothesis,
            ]
            for chain in sorted(chains, key=lambda c: c.id)
        ],
        ensure_ascii=False,
    )
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def stored_groups(project: Project, candidates: list[Chain]) -> list[list[str]] | None:
    """RPT-11: 지금의 대상으로 묶어 둔 결과. 없거나 대상이 바뀌었으면 None이다."""
    stored = project.store.get_meta(META_GROUPS)
    if not stored or stored.get("version") != grouping_version(candidates):
        return None
    return stored["groups"]


@dataclass(frozen=True)
class ReportGroup:
    """취약점 보고서 하나가 다루는 체인들."""

    lead: Chain
    # 같은 취약점으로 묶인 체인. 고리가 대표와 다르다.
    grouped: tuple[Chain, ...] = ()
    # 대표나 묶인 체인에 고리가 모두 들어 있는 체인.
    covered: tuple[Chain, ...] = ()


def report_groups(project: Project) -> list[ReportGroup]:
    """RPT-02, RPT-11: 취약점 보고서의 단위.

    다른 체인에 덮이는 체인은 덮는 체인과 함께 다루고, 워커가 같은 취약점이라고 묶은 체인은
    등급이 가장 높은 체인을 대표로 삼아 한 보고서에서 다룬다.
    """
    top, covered = overlap.split_covered(reportable_chains(project))
    by_id = {chain.id: chain for chain in top}
    groups = stored_groups(project, top) or [[chain.id] for chain in top]
    result = []
    for ids in groups:
        members = sorted((by_id[chain_id] for chain_id in ids), key=overlap.rank)
        under = [chain for member in members for chain in covered.get(member.id, [])]
        result.append(ReportGroup(members[0], tuple(members[1:]), tuple(under)))
    return sorted(result, key=lambda group: group.lead.id)


def report_chains(project: Project) -> list[Chain]:
    """RPT-02: 따로 취약점 보고서를 쓸 체인."""
    return [group.lead for group in report_groups(project)]


def covered_chains(project: Project) -> dict[str, list[Chain]]:
    """보고서를 쓰는 체인 ID → 그 보고서가 함께 다루는 체인."""
    return {group.lead.id: [*group.grouped, *group.covered] for group in report_groups(project)}


def vuln_report_name(chain_id: str) -> str:
    return f"vuln-{chain_id}.md"


# ---------------------------------------------------------------- 종합 보고서의 자료


def summary_facts(project: Project, today: str) -> Facts:
    store = project.store
    facts = Facts()
    secrets = secret_literals(project)
    snapshot = stages.read_snapshot(store)
    coverage = stages.coverage(snapshot)

    section: list[str] = [f"- 프로젝트: {project.name}", f"- 보고서 작성일: {today}"]
    targets = store.get_meta(META_TARGETS, [])
    facts.number(section, "대상 파일 수", len(targets))
    for target in targets:
        section.append(
            f"- 대상 파일: {target['name']} | SHA-256 {target['sha256']} | {target['size']:,}바이트"
        )
    bin_map = _read_json(project, BIN_MAP_JSON) or {}
    for binary in bin_map.get("binaries", []):
        language = f", 작성 언어 {binary['language']}" if binary.get("language") else ""
        section.append(
            f"- 대상 바이너리: {binary['id']} {binary['name']} ({binary['format']}, "
            f"{binary['machine']} {binary['bits']}비트{language})"
        )
    run = store.scalar("SELECT data FROM runs ORDER BY run_id DESC LIMIT 1")
    if run:
        run = json.loads(run)
        section.append(
            f"- 워커 모델: {run['model']} (추론 강도 {run['reasoning_effort']}), "
            f"Codex CLI {run.get('codex_cli_version') or '알 수 없음'}"
        )
    facts.sections.append(("대상 정보", section))

    section = [surfaces_line(project)]
    facts.number(section, "추출한 검토 단위 전체 수", store.scalar("SELECT COUNT(*) FROM units"))
    facts.number(section, "검토 대상 단위 수", coverage.total_units)
    facts.number(section, "검토 완료 단위 수", coverage.done_units)
    facts.number(section, "검토하지 못하고 남은 단위 수", coverage.remaining_units)
    facts.number(section, "커버리지(%)", round(coverage.percent, 1))
    facts.number(section, "검토 대상 줄 수", snapshot.total_lines)
    facts.number(section, "검토 완료 줄 수", snapshot.done_lines)
    facts.sections.append(("검토 범위와 커버리지", section))

    section = []
    for label, count in store.exclusion_counts().items():
        facts.number(section, f"분모에서 제외한 단위 수: {label}", count)
    # 사용자가 검토하지 않기로 한 코드 종류. 읽지 않은 코드이므로 종류별로 밝힌다.
    skipped = store.query(
        "SELECT code_kind, COUNT(*) AS n, COALESCE(SUM(line_count), 0) AS total FROM units "
        "WHERE exclusion_reason = ? GROUP BY code_kind ORDER BY code_kind",
        [ExclusionReason.NOT_SELECTED],
    )
    for row in skipped:
        section.append(
            f"- 검토하지 않기로 한 코드 종류: {row['code_kind']} "
            f"(단위 {row['n']:,}개, {row['total']:,}줄). 설정에 따라 읽지 않았다."
        )
        facts.numbers[f"검토하지 않은 {row['code_kind']} 단위 수"] = row["n"]
        facts.numbers[f"검토하지 않은 {row['code_kind']} 줄 수"] = row["total"]
    unreviewable = store.scalar("SELECT COUNT(*) FROM units WHERE scope = ?", [Scope.UNREVIEWABLE])
    facts.number(section, "면제되지 않은 검토 불가 단위 수", unreviewable)
    for request in project.requests.history():
        # 자료 공급 요청과, 검토 단위를 면제한 요청만 싣는다.
        exempted = request.response == OPTION_EXEMPT and request.affected_units
        if request.type is RequestType.MATERIAL or exempted:
            answer = request.response or "응답 대기"
            why = request.reason[:300]
            section.append(f"- 요청 {request.id} ({request.type}, {answer}): {why}")
    facts.sections.append(("제외·미확보·검토 불가 현황", section))

    section = []
    recheck = store.get_meta("recheck_result") or {}
    section.append(f"- 표본 재검토 상태: {recheck.get('status', '하지 않음')}")
    for kind, entry in sorted(recheck.get("by_kind", {}).items()):
        facts.number(section, f"재검토한 표본 단위 수: {kind}", entry["rechecked"])
        facts.number(section, f"첫 검토가 놓친 단위 수: {kind}", entry["missed"])
        facts.number(section, f"미탐률(%): {kind}", round(entry["miss_rate"] * 100, 1))
    if recheck.get("full_recheck_kinds"):
        section.append(f"- 전체를 다시 검토한 종류: {', '.join(recheck['full_recheck_kinds'])}")
    if recheck.get("remaining_units"):
        facts.number(section, "재검토를 돌리지 않고 남긴 단위 수", recheck["remaining_units"])
    facts.sections.append(("표본 재검토", section))

    section = []
    sloppy = _registered(project, FindingKind.SLOPPY)
    facts.number(section, "부실 코드 수", len(sloppy))
    facts.number(section, "진입점 수", len(_registered(project, FindingKind.ENTRY)))
    facts.number(section, "영향 지점 수", len(_registered(project, FindingKind.IMPACT)))
    rejected = store.scalar(
        "SELECT COUNT(*) FROM findings WHERE status = ?", [FindingStatus.USER_REJECTED]
    )
    facts.number(section, "사용자가 오탐으로 표시한 발견 수", rejected)
    categories: dict[str, int] = {}
    for finding in sloppy:
        categories[finding.category] = categories.get(finding.category, 0) + 1
    ranked = sorted(categories.items(), key=lambda item: (-item[1], item[0]))
    for category, count in ranked[:TOP_CATEGORIES]:
        facts.number(section, f"부실 코드 수: 분류 {category}", count)
    assessments = {a.finding_id: a for a in store.list_assessments()}
    for grade in Likelihood:
        count = sum(1 for a in assessments.values() if a.likelihood.grade is grade)
        facts.number(section, f"단독 평가 수: 발생 가능성 {grade.value}", count)
    # ESC-22: 선별 평가만 받고 체인 구성에는 넣지 않은 부실 코드. 원문을 따라가며 평가하지 않았다.
    triaged = [a for a in assessments.values() if a.triage]
    if triaged:
        facts.number(section, "선별 평가만 받은 부실 코드 수", len(triaged))
        section.append(
            "- 선별 평가만 받은 부실 코드는 원문을 열지 않고 기록만으로 등급을 매긴 것이다. "
            "체인 구성의 재료로 쓰지 않았다. 사소한 결함이 이어져 생기는 취약점 가운데 놓친 "
            "것이 있을 수 있다."
        )
    section.append(f"- 전체 목록은 보고서 폴더의 `{FINDINGS_MD}`에 있다 (오케스트레이터가 만든다).")
    facts.sections.append(("부실 코드", section))

    # 단독으로도 눈에 띄는 부실 코드. 본문에서 짚을 수 있게 레코드를 싣는다.
    notable = [
        f
        for f in sloppy
        if f.id in assessments
        and (
            assessments[f.id].likelihood.grade in (Likelihood.CONFIRMED, Likelihood.LIKELY)
            or assessments[f.id].impact.grade in (Impact.CRITICAL, Impact.HIGH)
        )
    ][: project.config.report.notable_findings_max]
    if notable:
        lines = []
        for finding in notable:
            grade = assessments[finding.id]
            note = f" | 단독 평가: 발생 가능성 {grade.likelihood.grade}, 영향 {grade.impact.grade}"
            lines.append(mask(render_finding(finding, note), secrets))
        facts.sections.append(("단독 평가가 높은 부실 코드", lines))

    section = []
    third_party = _excluded_components(project)
    facts.number(section, "검토에서 제외한 구성요소 수", len(third_party))
    for item in third_party:
        section.append(f"- 구성요소: {item['name']} (단위 {item['units']:,}개)")
    known = _registered(project, FindingKind.KNOWN_VULN)
    facts.number(section, "알려진 취약점 수", len(known))
    vuln_data = store.get_meta("vuln_data") or {}
    if vuln_data:
        section.append(
            f"- 취약점 데이터의 출처: {vuln_data.get('source', '로컬 파일')}, "
            f"조회 시각: {vuln_data.get('checked_at', '알 수 없음')}"
        )
    else:
        section.append("- 알려진 취약점 대조: 하지 않았거나 버전이 식별된 라이브러리가 없다")
    for finding in known:
        vuln = finding.known_vuln
        section.append(
            f"- {finding.id}: {vuln.library} {vuln.version} | {vuln.vuln_id} | "
            f"{finding.rationale[:200]}"
        )
    section.append(f"- 전체 목록은 보고서 폴더의 `{THIRD_PARTY_MD}`에 있다.")
    facts.sections.append(("서드파티와 알려진 취약점", section))

    section = []
    chains = store.list_chains()
    facts.number(section, "체인 수", len(chains))
    for status in ChainStatus:
        count = sum(1 for c in chains if c.status is status)
        facts.number(section, f"체인 수: {status.value}", count)
    established = [c for c in chains if c.status is ChainStatus.ESTABLISHED]
    for grade in Likelihood:
        count = sum(1 for c in established if c.likelihood.grade is grade)
        facts.number(section, f"성립한 체인 수: 발생 가능성 {grade.value}", count)
    reported = report_chains(project)
    facts.number(section, "따로 취약점 보고서를 쓴 체인 수", len(reported))
    covered = covered_chains(project)
    for chain in reported:
        also = ", ".join(c.id for c in covered.get(chain.id, []))
        note = f" | 함께 다루는 체인: {also}" if also else ""
        section.append(f"- 취약점 보고서: `{vuln_report_name(chain.id)}` ({chain.id}){note}")
    state = store.get_meta("escalate_state") or {}
    if state.get("reason"):
        section.append(f"- 취약점 키우기 탐색의 종료 사유: {state['reason']}")
        facts.number(section, "취약점 키우기 라운드 수", state.get("round", 1))
    # 본문에는 다른 체인에 덮이지 않는 것을 등급이 높은 순서로 싣는다. 나머지는 목록 파일에 있다.
    limit = project.config.report.notable_chains_max
    top, _ = overlap.split_covered(established)
    shown_established = sorted(top, key=overlap.rank)[:limit]
    others = [c for c in chains if c.status is not ChainStatus.ESTABLISHED]
    shown_others = sorted(others, key=overlap.rank)[:limit]
    facts.number(section, "아래에 내용을 실은 성립한 체인 수", len(shown_established))
    facts.number(section, "아래에 내용을 실은 성립하지 못한 체인 수", len(shown_others))
    section.append(
        "- 내용을 싣지 않은 체인은 실은 체인에 고리가 모두 들어 있거나 등급이 낮은 것이다. "
        f"체인의 전체 목록은 보고서 폴더의 `{CHAINS_MD}`에 있다."
    )
    facts.sections.append(("체인과 판정", section))
    if shown_established:
        rendered = [mask(render_chain(c), secrets) for c in shown_established]
        facts.sections.append(("성립한 체인", rendered))
        facts.required_ids += [c.id for c in shown_established]
    if shown_others:
        rendered = [mask(render_chain(c), secrets) for c in shown_others]
        facts.sections.append(("성립하지 못한 체인과 빠진 고리", rendered))
        facts.required_ids += [c.id for c in shown_others]

    # 사용량은 싣지 않는다. 보고서를 쓰는 동안에도 늘어나, 자료가 매번 달라지기 때문이다.
    return facts


# ---------------------------------------------------------------- 취약점 보고서의 자료


def vuln_facts(project: Project, chain: Chain, today: str) -> Facts:
    store = project.store
    facts = Facts()
    secrets = secret_literals(project)
    section = [f"- 프로젝트: {project.name}", f"- 보고서 작성일: {today}"]
    for target in store.get_meta(META_TARGETS, []):
        section.append(f"- 대상 파일: {target['name']} | SHA-256 {target['sha256']}")
    facts.number(section, "고리 수", len(chain.links))
    verified = sum(1 for link in chain.links if link.verified)
    facts.number(section, "원문으로 확인한 고리 수", verified)
    facts.sections.append(("대상 정보", section))

    lines = [mask(render_chain(chain), secrets)]
    lines.append(f"발생 가능성의 근거: {chain.likelihood.rationale}")
    lines.append(f"영향의 근거: {chain.impact.rationale}")
    for check in chain.dynamic_checks:
        lines.append(f"동적 검증 필요 항목: {check.what} | 확인 방법: {check.how}")
    if chain.repro_draft:
        lines.append("재현 절차 초안 (실행하지 않음):\n" + mask(chain.repro_draft, secrets))
    facts.sections.append(("체인", lines))
    facts.required_ids.append(chain.id)

    group = next((g for g in report_groups(project) if g.lead.id == chain.id), None)
    if group is not None and group.grouped:
        lines = [
            "아래 체인은 이 체인과 같은 취약점을 다른 고리로 엮은 것이다. 따로 보고서를 쓰지 "
            "않으므로, 이 보고서의 공격 경로에서 다른 경로로 함께 다룬다."
        ]
        lines += [mask(render_chain(other), secrets) for other in group.grouped]
        facts.sections.append(("같은 취약점으로 묶인 체인", lines))
        facts.required_ids += [other.id for other in group.grouped]
    if group is not None and group.covered:
        lines = [
            "아래 체인은 고리가 위의 체인에 모두 들어 있고 등급이 그보다 높지 않다. 따로 "
            "보고서를 쓰지 않으므로, 이 보고서의 공격 경로에서 함께 다룬다."
        ]
        for other in group.covered:
            ids = ", ".join(link.finding_id for link in other.links)
            lines.append(
                f"- {other.id} | 발생 가능성 {other.likelihood.grade} | "
                f"영향 {other.impact.grade} | 고리: {ids} | "
                f"가설: {mask(other.hypothesis, secrets)}"
            )
        facts.sections.append(("이 보고서가 함께 다루는 체인", lines))

    lines = []
    assessments = {a.finding_id: a for a in store.list_assessments()}
    for link in chain.links:
        finding = store.get_finding(link.finding_id)
        if finding is None:
            continue
        note = ""
        if finding.id in assessments:
            grade = assessments[finding.id]
            note = f" | 단독 평가: 발생 가능성 {grade.likelihood.grade}, 영향 {grade.impact.grade}"
        lines.append(mask(render_finding(finding, note), secrets))
        facts.required_ids.append(finding.id)
    facts.sections.append(("고리의 발견", lines))
    return facts


# ---------------------------------------------------------------- 오케스트레이터가 만드는 목록


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def findings_markdown(project: Project) -> str:
    """RPT-01: 부실 코드, 진입점, 영향 지점의 전체 목록. 상태 저장소에서 그대로 만든다."""
    assessments = {a.finding_id: a for a in project.store.list_assessments()}
    lines = [
        "# 발견 목록",
        "",
        "상태 저장소에서 기계적으로 만든 목록이다. 발견의 자세한 내용은 증적 묶음의 "
        "`records/findings/<발견 ID>.json`에 있다.",
        "",
        "| ID | 종류 | 상태 | 분류 | 위치 | 전제 → 능력 | 단독 평가 |",
        "|---|---|---|---|---|---|---|",
    ]
    for finding in project.store.list_findings():
        if finding.kind is FindingKind.KNOWN_VULN:
            continue
        location = finding.location[0]
        where = f"`{location.bundle_path}` {location.line_start}-{location.line_end}행"
        pre = finding.precondition.tag if finding.precondition else "-"
        cap = finding.capability.tag if finding.capability else "-"
        grade = assessments.get(finding.id)
        solo = f"{grade.likelihood.grade} / {grade.impact.grade}" if grade else "-"
        if grade and grade.triage:
            solo += " (선별 평가)"
        lines.append(
            f"| {finding.id} | {finding.kind} | {finding.status} | {_cell(finding.category)} | "
            f"{where} | {_cell(pre)} → {_cell(cap)} | {solo} |"
        )
    return "\n".join(lines) + "\n"


def chains_markdown(project: Project) -> str:
    """RPT-01, RPT-09: 체인의 전체 목록. 성립하지 못한 체인과 빠진 고리도 모두 싣는다."""
    secrets = secret_literals(project)
    chains = sorted(project.store.list_chains(), key=overlap.rank)
    report_of: dict[str, str] = {}
    for owner, covered in covered_chains(project).items():
        report_of[owner] = owner
        report_of.update({chain.id: owner for chain in covered})
    lines = [
        "# 체인 목록",
        "",
        "상태 저장소에서 기계적으로 만든 목록이다. 등급이 높은 순서로 적었다. 체인의 자세한 "
        "내용은 증적 묶음의 `records/chains/<체인 ID>.json`에 있다.",
        "",
        "| ID | 상태 | 발생 가능성 | 영향 | 공격자 전제 | 고리 | 취약점 보고서 | 가설 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for chain in chains:
        owner = report_of.get(chain.id)
        report = f"`{vuln_report_name(owner)}`" if owner else "-"
        lines.append(
            f"| {chain.id} | {chain.status} | {chain.likelihood.grade} | {chain.impact.grade} | "
            f"{_cell(', '.join(chain.attacker_model))} | "
            f"{', '.join(link.finding_id for link in chain.links)} | {report} | "
            f"{_cell(mask(chain.hypothesis, secrets))} |"
        )
    open_chains = [chain for chain in chains if chain.missing_links]
    if open_chains:
        lines += [
            "",
            "## 빠진 고리",
            "",
            "| 체인 | 필요한 전제 | 필요한 능력 | 찾아본 범위 |",
            "|---|---|---|---|",
        ]
        for chain in open_chains:
            for missing in chain.missing_links:
                lines.append(
                    f"| {chain.id} | {_cell(mask(missing.precondition, secrets))} | "
                    f"{_cell(mask(missing.capability, secrets))} | "
                    f"{_cell(mask(missing.searched, secrets))} |"
                )
    return "\n".join(lines) + "\n"


def third_party_markdown(project: Project) -> str:
    """SCP-03, RPT-01: 제외한 서드파티와 알려진 취약점 대조 결과의 전체 목록."""
    lines = [
        "# 서드파티와 알려진 취약점",
        "",
        "상태 저장소와 추출 산출물에서 기계적으로 만든 목록이다.",
        "",
        "## 검토에서 제외한 구성요소",
        "",
        "| 이름 | 단위 수 | 제외한 함수의 견본 |",
        "|---|---|---|",
    ]
    for item in _excluded_components(project):
        samples = ", ".join(f"`{p}`" for p in item.get("samples", [])[:8])
        lines.append(f"| {_cell(item['name'])} | {item['units']:,} | {samples} |")
    lines += [
        "",
        "## 알려진 취약점 대조 결과",
        "",
        "| ID | 라이브러리 | 버전 | 취약점 | 버전 식별 근거 |",
        "|---|---|---|---|---|",
    ]
    for finding in _registered(project, FindingKind.KNOWN_VULN):
        vuln = finding.known_vuln
        lines.append(
            f"| {finding.id} | {_cell(vuln.library)} | {_cell(vuln.version)} | "
            f"{_cell(vuln.vuln_id)} | {_cell(vuln.version_evidence)} |"
        )
    vuln_data = project.store.get_meta("vuln_data") or {}
    if vuln_data:
        lines += [
            "",
            f"취약점 데이터의 출처는 {vuln_data.get('source', '로컬 파일')}이고, 조회 시각은 "
            f"{vuln_data.get('checked_at', '알 수 없음')}이다. 자체 코드가 취약한 기능에 "
            "도달하는지는 이 목록에서 확인하지 않았다.",
        ]
    return "\n".join(lines) + "\n"
