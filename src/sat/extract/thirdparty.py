"""파일 이름으로 알아보는 오픈소스 라이브러리의 목록 (SCP-01, SCP-13).

기본 목록은 패키지에 들어 있는 텍스트 파일이고, 프로젝트 설정으로 항목을 더할 수 있다.
목록에 없는 것은 자체 코드로 본다 (SCP-02).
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


def match_native_name(name: str, patterns: list[tuple[str, str]]) -> Match | None:
    for pattern, label in patterns:
        if fnmatch.fnmatchcase(name, pattern):
            return Match(label, f"파일 이름이 `{pattern}`에 해당한다")
    return None
