"""서드파티 판별 데이터 (SCP-01, SCP-13).

기본 목록은 패키지에 들어 있는 텍스트 파일이고, 프로젝트 설정으로 항목을 더하거나
덮어쓸 수 있다. 목록에 없는 것은 자체 코드로 본다 (SCP-02).
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from importlib import resources


@dataclass(frozen=True)
class Match:
    label: str
    evidence: str


def _load(name: str) -> list[tuple[str, str]]:
    text = resources.files("sat.resources.third_party").joinpath(name).read_text(encoding="utf-8")
    entries = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, _, label = line.partition(" ")
        key, _, rest = key.partition("\t")
        entries.append((key, (rest + " " + label).strip() or key))
    return entries


def native_patterns() -> list[tuple[str, str]]:
    return _load("native_libs.txt")


def objc_class_patterns() -> list[tuple[str, str]]:
    return _load("objc_classes.txt")


def match_objc_class(name: str, patterns: list[tuple[str, str]]) -> Match | None:
    for pattern, label in patterns:
        if fnmatch.fnmatchcase(name, pattern):
            return Match(label, f"Objective-C 클래스 이름이 `{pattern}`에 해당한다")
    return None


def package_prefixes() -> list[tuple[str, str]]:
    return _load("packages.txt")


def match_native_name(name: str, patterns: list[tuple[str, str]]) -> Match | None:
    for pattern, label in patterns:
        if fnmatch.fnmatchcase(name, pattern):
            return Match(label, f"파일 이름이 `{pattern}`에 해당한다")
    return None


def match_package(class_name: str, prefixes: list[tuple[str, str]]) -> Match | None:
    """가장 긴 접두사를 고른다."""
    best: tuple[str, str] | None = None
    for prefix, label in prefixes:
        if class_name.startswith(prefix) and (best is None or len(prefix) > len(best[0])):
            best = (prefix, label)
    if best is None:
        return None
    return Match(best[1], f"패키지가 `{best[0]}`로 시작한다")
