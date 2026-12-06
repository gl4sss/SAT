"""검토 단위의 서드파티·생성 코드 분류 (요구 명세서 5.2절).

분류는 검토 범위를 정하는 데만 쓴다 (SCP-09). 판별할 수 없는 코드는 자체 코드로
보고 검토 대상에 둔다 (SCP-02, SCP-06). 근거는 단위마다 기록한다 (SCP-01).
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from sat.config import Config
from sat.extract.base import EXTRACTED_DIR, write_artifact
from sat.extract.obfuscated import SHARED_LABEL, Candidate, approved_exclusions
from sat.extract.thirdparty import (
    Match,
    match_objc_class,
    match_package,
    objc_class_patterns,
    package_prefixes,
)
from sat.models.records import CodeKind, ExclusionReason, Scope, UnitKind
from sat.project import EVIDENCE_DIR, Project

THIRD_PARTY_JSON = f"{EXTRACTED_DIR}/third-party.json"

# SCP-05: 순수 보일러플레이트만 제외한다. 클래스의 단순 이름에 견주는 패턴이다.
BOILERPLATE_CLASS_PATTERNS: tuple[tuple[str, str], ...] = (
    ("R", "리소스 식별자 클래스"),
    ("R$*", "리소스 식별자 클래스"),
    ("*_Factory", "DI 팩토리"),
    ("*_Factory$*", "DI 팩토리"),
    ("*_MembersInjector", "DI 팩토리"),
    ("*_GeneratedInjector", "DI 팩토리"),
    ("Hilt_*", "DI 팩토리"),
    ("Dagger*Component", "DI 팩토리"),
    ("Dagger*Component$*", "DI 팩토리"),
    ("*_HiltModules*", "DI 팩토리"),
    ("*_HiltComponents*", "DI 팩토리"),
)
# 패키지 경로에 이 마디가 있고 클래스 이름이 Binding으로 끝나면 화면 바인딩 클래스로 본다.
BINDING_PACKAGE_PART = "databinding"

# 라이브러리가 패키지에 넣는 메타 파일. 설정 단위에서 뺀다.
LIBRARY_META_PREFIXES = ("META-INF/", "kotlin/", "okhttp3/")

# 분류가 다시 손대지 않는 제외 사유. 사용자 판단이나 추출 단계의 사정으로 정해진 것이다.
_FIXED_REASONS = (
    ExclusionReason.EXEMPTED,
    ExclusionReason.ABI_DUPLICATE,
    ExclusionReason.UNOBTAINED,
)


@dataclass(frozen=True)
class Decision:
    scope: Scope
    reason: ExclusionReason | None
    evidence: str | None
    label: str | None = None


IN_SCOPE = Decision(Scope.IN_SCOPE, None, None)
NOT_SELECTED = Decision(
    Scope.EXCLUDED,
    ExclusionReason.NOT_SELECTED,
    "설정의 scope.review_code_kinds에 없는 코드 종류이다",
)
OBFUSCATED_LABEL = "난독화된 서드파티"

# 디컴파일 도구가 붙인 Objective-C 메서드 이름: `-[Class method:]`, `+[Class(Category) m]`.
_OBJC_METHOD = re.compile(r"^[+-]\[([A-Za-z_$][\w$]*)[ (]")


def objc_class_of(symbol: str) -> str | None:
    match = _OBJC_METHOD.match(symbol)
    return match.group(1) if match else None


def class_of(symbol: str, kind: str) -> str:
    """단위의 식별자에서 클래스의 원래 이름을 꺼낸다."""
    if kind == UnitKind.METHOD:
        return symbol.split("(", 1)[0].rsplit(".", 1)[0]
    return symbol


def split_class(class_name: str) -> tuple[str, str]:
    """`com.a.B$C` → (`com.a`, `B$C`)."""
    package, _, simple = class_name.rpartition(".")
    return package, simple


@dataclass
class Classifier:
    config: Config
    # 사용자가 제외를 승인한, 이름이 줄여진 서드파티 패키지.
    approved: dict[str, Candidate] = field(default_factory=dict)
    own_prefixes: list[tuple[str, str]] = field(init=False)
    third_prefixes: list[tuple[str, str]] = field(init=False)
    boilerplate: list[tuple[str, str]] = field(init=False)

    def __post_init__(self) -> None:
        scope = self.config.scope
        self.own_prefixes = [(p, "사용자 설정(own_packages)") for p in scope.own_packages]
        self.third_prefixes = [
            (p, "사용자 설정(third_party_packages)") for p in scope.third_party_packages
        ] + package_prefixes()
        self.boilerplate = [(p, "사용자 설정(exclude_patterns)") for p in scope.exclude_patterns]
        self.boilerplate += list(BOILERPLATE_CLASS_PATTERNS)
        self.objc_patterns = [
            (p, "사용자 설정(third_party_objc)") for p in scope.third_party_objc
        ] + objc_class_patterns()

    def third_party(self, class_name: str) -> Match | None:
        if match_package(class_name, self.own_prefixes) is not None:
            return None
        return match_package(class_name, self.third_prefixes)

    def classify_class(self, class_name: str) -> Decision:
        match = self.third_party(class_name)
        if match is not None:
            evidence = f"{match.label}. {match.evidence}"
            return Decision(Scope.EXCLUDED, ExclusionReason.THIRD_PARTY, evidence, match.label)
        package, simple = split_class(class_name)
        candidate = self.approved.get(package)
        if candidate is not None and match_package(class_name, self.own_prefixes) is None:
            label = OBFUSCATED_LABEL
            if candidate.label == SHARED_LABEL:
                label += " (여러 서드파티가 함께 씀)"
            elif candidate.label:
                label += f" ({candidate.label} 추정)"
            return Decision(
                Scope.EXCLUDED, ExclusionReason.THIRD_PARTY, candidate.evidence(), label
            )
        for pattern, label in self.boilerplate:
            if fnmatch.fnmatchcase(simple, pattern) or fnmatch.fnmatchcase(class_name, pattern):
                evidence = f"{label}. 클래스 이름이 `{pattern}`에 해당한다"
                return Decision(Scope.EXCLUDED, ExclusionReason.BOILERPLATE, evidence)
        if BINDING_PACKAGE_PART in package.split(".") and simple.endswith("Binding"):
            evidence = "화면 바인딩 클래스. databinding 패키지의 Binding 클래스이다"
            return Decision(Scope.EXCLUDED, ExclusionReason.BOILERPLATE, evidence)
        return IN_SCOPE

    def classify_native(self, symbol: str) -> Decision:
        """네이티브 함수. Objective-C 메서드이면 클래스 이름으로 서드파티를 가려낸다."""
        class_name = objc_class_of(symbol)
        if class_name is None:
            return IN_SCOPE
        if any(fnmatch.fnmatchcase(class_name, p) for p in self.config.scope.own_objc):
            return IN_SCOPE
        match = match_objc_class(class_name, self.objc_patterns)
        if match is None:
            return IN_SCOPE
        evidence = f"{match.label}. {match.evidence}"
        return Decision(Scope.EXCLUDED, ExclusionReason.THIRD_PARTY, evidence, match.label)

    def classify_config(self, symbol: str) -> Decision:
        if symbol.startswith(LIBRARY_META_PREFIXES):
            evidence = "라이브러리가 패키지에 넣은 메타 파일이다"
            label = "라이브러리 메타 파일"
            return Decision(Scope.EXCLUDED, ExclusionReason.THIRD_PARTY, evidence, label)
        return IN_SCOPE


@dataclass
class ClassificationSummary:
    units: int = 0
    in_scope: int = 0
    third_party: int = 0
    boilerplate: int = 0
    # 사용자가 검토하지 않기로 한 코드 종류의 단위.
    not_selected: int = 0
    boundary: int = 0
    changed: int = 0
    labels: Counter = field(default_factory=Counter)
    own_packages: Counter = field(default_factory=Counter)


def classify_units(project: Project) -> ClassificationSummary:
    """모든 검토 단위를 분류한다. 설정이 바뀌면 다시 실행해 결과를 고칠 수 있다 (SCP-08)."""
    store = project.store
    classifier = Classifier(project.config, approved_exclusions(project))
    selected = project.config.scope.selected_code_kinds()
    summary = ClassificationSummary()
    cache: dict[str, Decision] = {}
    updates = []
    packages_by_label: dict[str, Counter] = defaultdict(Counter)
    rows = store.query(
        "SELECT unit_id, scope, exclusion_reason, code_kind, "
        "json_extract(data, '$.symbol') AS symbol, json_extract(data, '$.kind') AS kind, "
        "json_extract(data, '$.scope_evidence') AS evidence, "
        "json_extract(data, '$.boundary') AS boundary FROM units ORDER BY unit_id"
    )
    for row in rows:
        summary.units += 1
        if row["exclusion_reason"] in _FIXED_REASONS or row["scope"] == Scope.UNREVIEWABLE:
            continue
        if row["code_kind"] in (CodeKind.JAVA, CodeKind.SMALI):
            class_name = class_of(row["symbol"], row["kind"])
            decision = cache.get(class_name)
            if decision is None:
                decision = cache[class_name] = classifier.classify_class(class_name)
            if decision.label:
                packages_by_label[decision.label][split_class(class_name)[0]] += 1
            elif decision.scope is Scope.IN_SCOPE:
                summary.own_packages[split_class(class_name)[0] or "(패키지 없음)"] += 1
        elif row["code_kind"] == CodeKind.CONFIG:
            decision = classifier.classify_config(row["symbol"])
        elif row["code_kind"] == CodeKind.NATIVE:
            decision = classifier.classify_native(row["symbol"])
            if decision.label:
                packages_by_label[decision.label][objc_class_of(row["symbol"])] += 1
        else:
            decision = IN_SCOPE
        if selected is not None and decision.scope is Scope.IN_SCOPE:
            if row["code_kind"] not in selected:
                decision = NOT_SELECTED

        # 경계 코드로 다시 들인 단위는 그대로 둔다. 경계 코드 선정이 따로 관리한다.
        if row["boundary"] and decision.reason is ExclusionReason.THIRD_PARTY:
            summary.boundary += 1
            continue
        if decision.scope is Scope.IN_SCOPE:
            summary.in_scope += 1
        elif decision.reason is ExclusionReason.THIRD_PARTY:
            summary.third_party += 1
            summary.labels[decision.label] += 1
        elif decision.reason is ExclusionReason.NOT_SELECTED:
            summary.not_selected += 1
        else:
            summary.boilerplate += 1
        current = (row["scope"], row["exclusion_reason"], row["evidence"])
        if current != (decision.scope, decision.reason, decision.evidence):
            updates.append(
                (
                    decision.scope,
                    decision.reason,
                    decision.scope,
                    decision.reason,
                    decision.evidence,
                    row["unit_id"],
                )
            )

    with store.transaction():
        store.conn.executemany(
            "UPDATE units SET scope = ?, exclusion_reason = ?, data = json_set(data, "
            "'$.scope', ?, '$.exclusion_reason', ?, '$.scope_evidence', ?) WHERE unit_id = ?",
            updates,
        )
        store.log_event(
            "units_classified",
            {
                "units": summary.units,
                "third_party": summary.third_party,
                "boilerplate": summary.boilerplate,
                "not_selected": summary.not_selected,
                "changed": len(updates),
            },
        )
    summary.changed = len(updates)
    _write_third_party_list(project, summary, packages_by_label)
    return summary


def _write_third_party_list(
    project: Project, summary: ClassificationSummary, packages: dict[str, Counter]
) -> None:
    """SCP-03: 제외한 서드파티의 이름과 판별 근거를 목록으로 남긴다."""
    listing = [
        {
            "name": label,
            "units": count,
            "packages": sorted(packages.get(label, {})),
        }
        for label, count in sorted(summary.labels.items())
    ]
    data = json.dumps(listing, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    path = project.directory / EVIDENCE_DIR / THIRD_PARTY_JSON
    write_artifact(path, data.encode())
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    project.store.record_artifact(THIRD_PARTY_JSON, digest, "sat", "unit-classifier")
