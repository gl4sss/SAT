"""바이너리 지도 (EXT-17, EXT-22, EXT-25).

추출 단계에서 기계적으로 만드는 대상 바이너리의 구조 요약이다. 검토와 취약점 키우기의
프롬프트에 참고 자료로 들어간다 (REV-24). 같은 입력에서는 항상 같은 지도가 나온다.

대상 바이너리마다 형식, 아키텍처, 해시, 의존 라이브러리, 심볼의 요약, 진입점 후보, 보호
기법, 식별된 구성요소, 함수 수와 분류별 수를 담는다. 함수에 속하지 않는 실행 코드의 크기와
작성 언어도 여기서 재어 대상 바이너리의 기록에 채운다.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from sat.extract.base import EXTRACTED_DIR, RequestDraft, write_artifact
from sat.extract.entrypoints import GROUP_DIRECT, GROUPS
from sat.models.records import RequestType, Scope
from sat.project import EVIDENCE_DIR, Project

BIN_MAP_JSON = f"{EXTRACTED_DIR}/bin-map.json"
UNRECOGNIZED_PREFIX = "unrecognized:"
LANGUAGE_PREFIX = "language:"
OPTION_PROCEED = "진행"
LANGUAGE_SKIP = "이 대상을 검토에서 뺀다"

LANG_C = "C 또는 C++"
LANG_CPP = "C++"
LANG_IL2CPP = "C++ (IL2CPP가 C#에서 옮긴 코드)"
LANG_GO = "Go"
LANG_RUST = "Rust"
# 디컴파일 품질이 크게 떨어지는 언어. 진행 여부를 묻는다 (EXT-25).
POOR_LANGUAGES = (LANG_GO, LANG_RUST)

_RUST_SYMBOL = re.compile(r"17h[0-9a-f]{16}E$")
# 지도에 싣는 견본의 수.
_SAMPLES = 40
_DIRECT_SAMPLES = 60


@dataclass
class BinMapSummary:
    binaries: int = 0
    requests: list[RequestDraft] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _tsv(path: Path) -> list[list[str]]:
    if not path.is_file():
        return []
    # 줄은 "\n"으로만 나눈다. 문자열 안의 U+2028, U+0085 따위는 JSON으로 적어도 그대로 남는데,
    # `splitlines`는 그것도 줄의 끝으로 보아 칸이 깨진다.
    lines = path.read_text(encoding="utf-8").split("\n")[1:]
    return [line.split("\t") for line in lines if line]


def _names(path: Path) -> list[str]:
    return [json.loads(row[1]) for row in _tsv(path) if len(row) > 1 and row[1]]


def detect_language(index: Path, binary_name: str) -> tuple[str, str]:
    """작성 언어와 그 근거. 남아 있는 이름과 문자열로만 가린다."""
    exports = _names(index / "exports.tsv")
    header_path = index / "header.json"
    header = json.loads(header_path.read_text(encoding="utf-8")) if header_path.is_file() else {}
    segments = {
        (segment.get("name") if isinstance(segment, dict) else str(segment))
        for segment in header.get("segments", [])
    }
    names: list[str] = []
    path = index / "functions.jsonl"
    if path.is_file():
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                names.append(json.loads(line).get("name") or "")
    strings = [row[2] for row in _tsv(index / "strings.tsv") if len(row) > 2]

    if ".gopclntab" in segments or ".go.buildinfo" in segments:
        return LANG_GO, "Go의 구역(.gopclntab, .go.buildinfo)이 있다"
    go_names = sum(1 for name in names if name.startswith(("runtime.", "main.")))
    if "runtime.main" in names and go_names > 20:
        return LANG_GO, f"Go 런타임의 이름을 가진 함수가 {go_names:,}개 있다"
    if any('"Go build ID' in text or "go.buildid" in text for text in strings):
        return LANG_GO, "Go 빌드 표지 문자열이 있다"
    rust_names = sum(1 for name in names if _RUST_SYMBOL.search(name))
    if rust_names > 20:
        return LANG_RUST, f"Rust의 이름 꼴을 가진 함수가 {rust_names:,}개 있다"
    for marker in ("rust_begin_unwind", "rust_eh_personality"):
        if marker in names:
            return LANG_RUST, f"Rust 런타임의 함수 `{marker}`가 있다"
    if any("/rustc/" in text for text in strings):
        return LANG_RUST, "Rust 툴체인의 경로 문자열(/rustc/)이 있다"
    if "il2cpp_init" in exports:
        return LANG_IL2CPP, "IL2CPP 런타임의 내보낸 함수(il2cpp_init)가 있다"
    if binary_name == "libil2cpp.so":
        return LANG_IL2CPP, "파일 이름이 IL2CPP의 것(libil2cpp.so)이다"
    mangled = sum(1 for name in names if name.startswith("_Z"))
    if mangled:
        return LANG_CPP, f"C++의 이름 꼴(_Z…)을 가진 함수가 {mangled:,}개 있다"
    return LANG_C, "다른 언어의 표지가 없다"


def _toolchain(index: Path) -> str | None:
    """컴파일러가 남긴 표지 문자열 하나."""
    for row in _tsv(index / "strings.tsv"):
        if len(row) < 3:
            continue
        text = json.loads(row[2])
        if re.search(r"\b(clang version|GCC: \(|Android \(\d+.*clang|rustc version)", text):
            return text[:160]
    return None


def build_bin_map(project: Project, decisions: dict[str, str] | None = None) -> BinMapSummary:
    from sat.extract.native import LIBRARIES_JSON

    store = project.store
    decisions = decisions or {}
    evidence = project.directory / EVIDENCE_DIR
    summary = BinMapSummary()
    path = evidence / LIBRARIES_JSON
    libraries = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []
    by_binary = {lib["binary_id"]: lib for lib in libraries}

    unit_counts: dict[str, Counter] = defaultdict(Counter)
    source_kinds: dict[str, Counter] = defaultdict(Counter)
    functions: Counter = Counter()
    rows = store.query(
        "SELECT scope, exclusion_reason, json_extract(data, '$.kind') AS kind, "
        "json_extract(data, '$.boundary') AS boundary, "
        "json_extract(data, '$.native.source_kind') AS source_kind, "
        "json_extract(data, '$.native.binary_sha256') AS sha FROM units"
    )
    for row in rows:
        if row["scope"] == Scope.IN_SCOPE:
            label = "검토 대상 (경계 코드)" if row["boundary"] else "검토 대상"
        elif row["scope"] == Scope.UNREVIEWABLE:
            label = "검토 불가"
        else:
            label = f"제외: {row['exclusion_reason']}"
        unit_counts[row["sha"]][label] += 1
        source_kinds[row["sha"]][row["source_kind"] or "알 수 없음"] += 1
        if row["kind"] == "함수":
            functions[row["sha"]] += 1

    candidates = defaultdict(list)
    for candidate in store.list_entry_candidates():
        candidates[candidate.binary_id].append(candidate)
    components = defaultdict(list)
    for component in store.list_components():
        components[component.binary_id].append(component)
    unknowns = store.get_meta("entry_unknowns", {})
    ratio_limit = project.config.extract.unrecognized_code_ratio

    listing = []
    for binary in store.list_binaries():
        lib = by_binary.get(binary.id)
        entry = {
            "id": binary.id,
            "name": binary.name,
            "container_path": binary.container_path,
            "sha256": binary.sha256,
            "size": binary.size,
            "format": binary.format,
            "machine": binary.machine,
            "bits": binary.bits,
            "big_endian": binary.big_endian,
            "soname": binary.soname,
            "needed": binary.needed,
            "stripped": binary.stripped,
            "symbol_source": binary.symbol_source,
            "exported_functions": binary.exported_functions,
            "imported_symbols": binary.imported_symbols,
            "protections": [
                {"label": p.label, "state": p.state, "detail": p.detail} for p in binary.protections
            ],
            "module_info": binary.module_info,
            "problems": binary.problems,
        }
        if lib is None:
            entry["extracted"] = False
            listing.append(entry)
            continue
        index = evidence / lib["directory"] / "index"
        sha = lib["sha256"]
        header_path = index / "header.json"
        header = (
            json.loads(header_path.read_text(encoding="utf-8")) if header_path.is_file() else {}
        )
        coverage_path = index / "exec_coverage.json"
        coverage = (
            json.loads(coverage_path.read_text(encoding="utf-8")) if coverage_path.is_file() else []
        )
        in_function = sum(segment["in_function"] for segment in coverage)
        outside = sum(segment["code_outside"] + segment["unknown"] for segment in coverage)
        exec_bytes = sum(segment["end"] - segment["start"] for segment in coverage)
        language, language_basis = (
            detect_language(index, binary.name) if header else (None, "추출하지 못했다")
        )
        mine = sorted(candidates.get(binary.id, []), key=lambda c: c.unit_id)
        by_group = Counter(candidate.group for candidate in mine)
        by_kind = Counter(kind for candidate in mine for kind in candidate.kinds)
        by_route = Counter(route for candidate in mine for route in candidate.routes)
        direct = [c for c in mine if c.group == GROUP_DIRECT]
        entry.update(
            {
                "extracted": bool(header),
                "extractor": (
                    f"{header.get('backend', '')} {header.get('backend_version', '')}".strip()
                    or None
                ),
                "decompiler": header.get("hexrays"),
                "language": language,
                "language_basis": language_basis,
                "toolchain": _toolchain(index) if header else None,
                "functions": functions[sha],
                "unit_counts": dict(sorted(unit_counts[sha].items())),
                "source_kinds": dict(sorted(source_kinds[sha].items())),
                "exec_bytes": exec_bytes,
                "exec_in_functions": in_function,
                "code_outside_functions": outside,
                "imports": sorted(set(_names(index / "imports.tsv")))[:_SAMPLES],
                "exports": sorted(set(_names(index / "exports.tsv")))[:_SAMPLES],
                "entry_candidates": {
                    "total": len(mine),
                    "by_group": {group: by_group[group] for group in GROUPS if by_group[group]},
                    "by_kind": dict(sorted(by_kind.items())),
                    "by_route": dict(sorted(by_route.items())),
                    "direct": [
                        {"unit_id": c.unit_id, "symbol": c.symbol, "routes": c.routes}
                        for c in direct[:_DIRECT_SAMPLES]
                    ],
                    "direct_omitted": max(0, len(direct) - _DIRECT_SAMPLES),
                },
                "components": [
                    {
                        "name": c.name,
                        "label": c.label,
                        "version": c.version,
                        "functions": c.functions,
                        "whole_binary": c.whole_binary,
                        "treatment": c.treatment or "승인을 기다림 (자체 코드로 둔다)",
                        "vuln_lookup": c.vuln_lookup,
                    }
                    for c in components.get(binary.id, [])
                ],
                "static_unknowns": list(unknowns.get(binary.id, [])),
            }
        )
        listing.append(entry)

        binary.extractor = entry["extractor"]
        binary.functions = functions[sha]
        binary.unit_counts = entry["unit_counts"]
        binary.exec_bytes = exec_bytes
        binary.code_outside_functions = outside
        binary.language = language
        binary.static_unknowns = entry["static_unknowns"]
        store.save_binary(binary)

        ratio = outside / exec_bytes if exec_bytes else 0.0
        if outside:
            summary.notes.append(
                f"{binary.name}: 실행 영역 {exec_bytes:,}바이트 가운데 함수에 속하지 않는 코드 "
                f"{outside:,}바이트 ({ratio:.2%}). 이 부분은 읽히지 않는다"
            )
        if ratio > ratio_limit:
            key = f"{UNRECOGNIZED_PREFIX}{sha[:16]}"
            if decisions.get(key) != OPTION_PROCEED:
                summary.requests.append(
                    RequestDraft(
                        type=RequestType.DECISION,
                        reason=(
                            f"{binary.name}({binary.id})의 실행 영역 {exec_bytes:,}바이트 가운데 "
                            f"{outside:,}바이트({ratio:.2%})가 어느 함수에도 속하지 않는다. 기준값 "
                            f"{ratio_limit:.0%}를 넘는다. 함수로 인식되지 않은 코드는 검토 단위가 "
                            "되지 않아 읽히지 않는다."
                        ),
                        todo=(
                            f"`{OPTION_PROCEED}`을 고르면 이대로 진행하고 종합 보고서의 한계에 "
                            "크기를 밝힌다. 줄이려면 함수의 시작 주소를 심볼 파일"
                            "(`symbols/<대상 이름>.names.json`)에 더해 추출을 다시 실행한다. "
                            "기준값은 설정의 extract.unrecognized_code_ratio이다."
                        ),
                        options=[OPTION_PROCEED],
                        dedupe_key=key,
                    )
                )
        if language in POOR_LANGUAGES:
            key = f"{LANGUAGE_PREFIX}{sha[:16]}"
            choice = decisions.get(key)
            if choice not in (OPTION_PROCEED, LANGUAGE_SKIP):
                summary.requests.append(
                    RequestDraft(
                        type=RequestType.DECISION,
                        reason=(
                            f"{binary.name}({binary.id})는 {language}로 작성된 것으로 보인다 "
                            f"({language_basis}). SAT는 C와 C++를 지원한다. {language}의 "
                            "디컴파일 결과는 품질이 크게 떨어져 검토의 누락과 오판이 늘 수 있다."
                        ),
                        todo=(
                            f"`{OPTION_PROCEED}`을 고르면 이대로 검토하고 보고서의 한계에 밝힌다. "
                            f"`{LANGUAGE_SKIP}`를 고르면 이 대상의 단위를 `검토하지 않기로 한 "
                            "범위`로 빼고 추출을 다시 실행할 때 반영한다."
                        ),
                        options=[OPTION_PROCEED, LANGUAGE_SKIP],
                        dedupe_key=key,
                    )
                )
            summary.notes.append(f"{binary.name}: 작성 언어가 {language}로 보인다")

    bin_map = {
        "targets": store.get_meta("targets", []),
        "attack_surfaces": list(project.config.scope.attack_surfaces),
        "binaries": listing,
    }
    data = json.dumps(bin_map, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    write_artifact(evidence / BIN_MAP_JSON, data.encode())
    digest = hashlib.sha256(data.encode()).hexdigest()
    store.record_artifact(BIN_MAP_JSON, digest, "sat", "bin-map")
    summary.binaries = len(listing)
    return summary


def skipped_binaries(project: Project, decisions: dict[str, str]) -> set[str]:
    """사용자가 언어를 이유로 검토에서 빼기로 한 대상 바이너리의 해시."""
    return {
        binary.sha256
        for binary in project.store.list_binaries()
        if decisions.get(f"{LANGUAGE_PREFIX}{binary.sha256[:16]}") == LANGUAGE_SKIP
    }
