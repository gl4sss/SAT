"""사람이나 워커가 적은 함수 이름을 검토 단위로 푼다 (CTX-05, CTX-06).

저장된 식별자는 `이름@0x주소` 꼴이고, C++ 함수의 이름은 맹글링된 기호이다. 워커는 의사코드에
보이는 풀어 쓴 이름(`android::MPEG4Extractor::countTracks`)으로 호출자 가정을 적고, 사용자도 통제
인자 명세에 그렇게 적는다. 글자 그대로 견주면 하나도 맞지 않는다. 이 모듈은 함수마다 부를 수 있는
이름을 모아 두고, 적힌 이름을 그 가운데 하나로 푼다.

함수 하나의 이름:
- 저장된 식별자와, 거기서 주소 꼬리표(`@0x…`)를 뗀 것, 복제본 꼬리표(`.cfi`)까지 뗀 것
- 보조 인덱스(`functions.jsonl`)의 풀어 쓴 이름에서 인자 목록을 뗀 것

적힌 이름을 푸는 순서:
1. `0x…`이면 주소로 찾는다.
2. 이름이 통째로 같은 함수를 찾는다.
3. 없으면 풀어 쓴 이름의 뒤쪽이 `::` 경계에서 같은 함수를 찾는다
   (`IprpBox::onChunkData` → `android::heif::IprpBox::onChunkData`).
여럿이 걸리면 연결용 함수를 뺀다(가리키는 함수와 이름이 같다). 그래도 여럿이면 가리지 않고
모호하다고 알린다. 인자만 다른 함수(오버로드)는 이름으로 가릴 수 없으므로 주소로 적어야 한다.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass

from sat.models.records import FLAG_THUNK, UnitKind
from sat.project import EVIDENCE_DIR, Project

_ADDRESS_TAG = re.compile(r"@0x[0-9a-fA-F]+$")
# 컴파일러가 만든 복제본의 꼬리표. 제어 흐름 무결성(CFI)이 본체를 `.cfi`로 옮기고 원래 이름에는
# 건너뛰는 함수를 둔다. 닷넷 이름의 `.ctor`처럼 이름의 일부인 것은 떼지 않는다.
_CLONE_TAGS = (".cfi",)
_CLONE_NOTE = re.compile(r"\s*\[clone[^\]]*\]\s*$")


def normalize_function(name: str) -> str:
    """함수 이름을 견줄 수 있는 꼴로 맞춘다. 주소 꼬리표, 인자 목록, 앞의 밑줄과 빈칸을 뗀다."""
    name = _ADDRESS_TAG.sub("", name.strip().strip("`").strip())
    name = _CLONE_NOTE.sub("", name)
    name = _strip_arguments(name)
    return re.sub(r"\s+", "", name).lstrip("_.")


def _strip_arguments(name: str) -> str:
    """끝에 붙은 인자 목록을 뗀다. 템플릿 인자 안이나 `operator()`의 괄호는 건드리지 않는다."""
    depth = 0
    for at, char in enumerate(name):
        if char == "<":
            depth += 1
        elif char == ">":
            depth = max(depth - 1, 0)
        elif char == "(" and depth == 0:
            if name[:at].rstrip().endswith("operator"):
                continue
            return name[:at]
    return name


@dataclass(frozen=True)
class Function:
    unit_id: str
    symbol: str
    address: int | None
    binary_sha256: str | None
    thunk: bool
    # 풀어 쓴 이름(인자 목록 없이). 맹글링되지 않은 함수에는 없다.
    demangled: str | None = None

    @property
    def display(self) -> str:
        """사람에게 보일 이름. 풀어 쓴 이름이 있으면 그것이다."""
        return self.demangled or _ADDRESS_TAG.sub("", self.symbol)


class FunctionNames:
    """대상의 함수를 이름이나 주소로 찾는다. 상태 저장소와 보조 인덱스를 읽기만 한다."""

    def __init__(self, project: Project) -> None:
        rows = project.store.query(
            "SELECT unit_id, json_extract(data, '$.symbol') AS symbol, "
            "json_extract(data, '$.flags') AS flags, "
            "json_extract(data, '$.native.binary_sha256') AS sha, "
            "json_extract(data, '$.native.virtual_address') AS va FROM units "
            "WHERE json_extract(data, '$.kind') = ? ORDER BY unit_id",
            [UnitKind.NATIVE_FUNCTION],
        )
        demangled = _demangled_names(project)
        self.functions: dict[str, Function] = {}
        self._exact: dict[str, list[str]] = defaultdict(list)
        self._tails: dict[str, list[str]] = defaultdict(list)
        self._addresses: dict[int, list[str]] = defaultdict(list)
        for row in rows:
            full = demangled.get((row["sha"], row["symbol"]))
            function = Function(
                unit_id=row["unit_id"],
                symbol=row["symbol"],
                address=row["va"],
                binary_sha256=row["sha"],
                thunk=FLAG_THUNK in json.loads(row["flags"] or "[]"),
                demangled=full,
            )
            self.functions[function.unit_id] = function
            if function.address is not None:
                self._addresses[function.address].append(function.unit_id)
            for name in _names(function):
                self._exact[name].append(function.unit_id)
            if full:
                parts = normalize_function(full).split("::")
                for start in range(1, len(parts)):
                    self._tails["::".join(parts[start:])].append(function.unit_id)

    def candidates(self, wanted: str, binary_sha256: str | None = None) -> list[Function]:
        """적힌 이름이나 주소에 맞는 함수. 주소를 읽을 수 없으면 `ValueError`이다."""
        wanted = wanted.strip().strip("`").strip()
        if wanted.lower().startswith("0x"):
            found = self._addresses.get(int(wanted, 16), [])
        else:
            name = normalize_function(wanted)
            found = self._exact.get(name) or self._tails.get(name) or []
        functions = [self.functions[unit_id] for unit_id in dict.fromkeys(found)]
        if binary_sha256 is not None:
            functions = [f for f in functions if f.binary_sha256 == binary_sha256]
        if len(functions) > 1:
            # 연결용 함수는 가리키는 함수와 이름이 같다. 가리키는 함수가 있으면 그쪽이다.
            real = [f for f in functions if not f.thunk]
            functions = real or functions
        if len(functions) > 1:
            # 본체를 복제본으로 옮긴 함수는 원래 이름에 건너뛰는 함수가 남는다. 본체를 고른다.
            clones = [f for f in functions if _is_clone(f)]
            if len(clones) == 1:
                functions = clones
        return functions

    def names_of(self, unit_id: str) -> list[str]:
        """그 함수 하나만 가리키는 이름들 (견줄 수 있는 꼴). 다른 함수와 겹치는 이름은 뺀다.

        통제 인자 명세의 항목에 실어 두고, 호출자 가정에 적힌 이름과 견준다.
        """
        function = self.functions[unit_id]
        wanted = set(_names(function))
        if function.demangled:
            parts = normalize_function(function.demangled).split("::")
            wanted |= {"::".join(parts[start:]) for start in range(1, len(parts))}
        unique = []
        for name in sorted(wanted):
            found = self.candidates(name, function.binary_sha256)
            if len(found) == 1 and found[0].unit_id == unit_id:
                unique.append(name)
        return unique

    def find(self, wanted: str, binary_sha256: str | None = None) -> tuple[Function | None, str]:
        """(함수, 찾지 못한 사유). 찾았으면 사유는 빈 글이다."""
        try:
            found = self.candidates(wanted, binary_sha256)
        except ValueError:
            return None, f"함수의 주소를 읽을 수 없다: {wanted}"
        if not found:
            return None, f"그런 함수가 없다: {wanted}"
        if len(found) > 1:
            shown = ", ".join(
                f"{f.address:#x}" if f.address is not None else f.unit_id for f in found[:6]
            )
            more = " 등" if len(found) > 6 else ""
            return None, (
                f"이름이 `{wanted}`인 함수가 {len(found)}개 있다 ({shown}{more}). "
                "주소로 적어야 가린다"
            )
        return found[0], ""


def _is_clone(function: Function) -> bool:
    return _ADDRESS_TAG.sub("", function.symbol).endswith(_CLONE_TAGS)


def _names(function: Function) -> set[str]:
    """그 함수를 통째로 가리키는 이름들 (견줄 수 있는 꼴)."""
    base = _ADDRESS_TAG.sub("", function.symbol)
    names = {normalize_function(function.symbol), normalize_function(base)}
    # 주소 꼬리표까지 적은 이름은 그 함수 하나만 가리킨다.
    names.add(re.sub(r"\s+", "", function.symbol.strip()).lstrip("_."))
    for tag in _CLONE_TAGS:
        if base.endswith(tag):
            names.add(normalize_function(base[: -len(tag)]))
    if function.demangled:
        names.add(normalize_function(function.demangled))
    return {name for name in names if name}


def _demangled_names(project: Project) -> dict[tuple[str, str], str]:
    """(대상의 해시, 저장된 식별자) → 풀어 쓴 이름. 보조 인덱스가 없으면 비어 있다."""
    from sat.extract.native import FUNCTIONS_INDEX, LIBRARIES_JSON

    evidence = project.directory / EVIDENCE_DIR
    path = evidence / LIBRARIES_JSON
    try:
        libraries = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []
    except (OSError, ValueError):
        return {}
    names: dict[tuple[str, str], str] = {}
    for lib in libraries:
        listing = evidence / lib["directory"] / "index" / FUNCTIONS_INDEX
        if not listing.is_file():
            continue
        with listing.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                # 풀어 쓴 이름이 없는 줄이 대부분이다. 그런 줄은 풀어 읽지 않는다.
                if '"demangled": null' in line or '"demangled"' not in line:
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                full = record.get("demangled") if isinstance(record, dict) else None
                symbol = record.get("symbol") if isinstance(record, dict) else None
                if isinstance(full, str) and isinstance(symbol, str):
                    names[(lib["sha256"], symbol)] = _strip_arguments(
                        _CLONE_NOTE.sub("", full)
                    ).strip()
    return names
