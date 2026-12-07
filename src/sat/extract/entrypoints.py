"""진입점 후보 (SRF-01, SRF-02, CTX-10).

외부의 값이 대상 바이너리로 들어올 수 있는 지점을 기계적으로 뽑는다. 후보는 보조 인덱스이다.
조사의 순서와 표시에만 쓰며 검토 범위와 분류를 바꾸지 않는다. 후보인 함수를 검토하는 워커에는
후보의 종류를 참고 자료로 알리고, 워커는 후보마다 진입점 발견을 적거나 그렇게 보지 않는 사유를
적는다 (REV-29).

후보마다 종류, 무리, 경로를 적는다. 무리는 값을 정하는 쪽이 대상 바이너리 안에서 드러나는지에
따라 종류에서 기계적으로 정해진다. 무리는 값을 정하는 쪽에 대한 판정이 아니다.

정적으로 읽지 못하는 것이 있다. 실행 중에 만드는 JNI 등록 표, 실행 중에 채우는 함수 포인터가
그렇다. 이런 것은 대상 바이너리의 `정적으로 확인 못 함`에 적는다.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

from sat.attack_surface import EntrySurface
from sat.extract.callgraph import called_imports, read_functions, thunk_resolver
from sat.extract.elf import read_data_pointers, read_elf
from sat.models.records import EntryCandidate, UnitKind
from sat.project import EVIDENCE_DIR, Project

# 무리 (SRF-01). 앞에 있는 것이 앞선다.
GROUP_DIRECT = "직접 입력"
GROUP_CALLER = "호출자 의존"
GROUP_NONE = "입력 없음"
GROUPS = (GROUP_DIRECT, GROUP_CALLER, GROUP_NONE)

# 종류.
KIND_INPUT = "외부의 값을 읽는 함수"
KIND_MAIN = "실행 파일의 시작 함수"
KIND_JNI = "JNI 함수"
KIND_JNI_TABLE = "JNI 등록 표의 함수"
KIND_EXPORT = "내보낸 함수"
KIND_CALLBACK = "콜백"
KIND_INIT = "초기화·종료 함수"
KIND_GROUP = {
    KIND_INPUT: GROUP_DIRECT,
    KIND_MAIN: GROUP_DIRECT,
    KIND_JNI: GROUP_CALLER,
    KIND_JNI_TABLE: GROUP_CALLER,
    KIND_EXPORT: GROUP_CALLER,
    KIND_CALLBACK: GROUP_CALLER,
    KIND_INIT: GROUP_NONE,
}
# 가상 머신이 라이브러리를 올리고 내릴 때 부른다. 인자를 호출자가 정하지 않는다.
_JNI_LIFECYCLE = ("JNI_OnLoad", "JNI_OnUnload")
_FORTIFY = ("__", "_chk")

UNKNOWN_JNI_TABLE = (
    "JNI 등록 표를 정적으로 찾지 못했다. `JNI_OnLoad`가 있으므로 실행 중에 함수를 등록할 수 "
    "있다. 등록되는 함수는 진입점 후보에 없다"
)
UNKNOWN_CALLBACKS = (
    "실행 중에 채워지는 함수 포인터는 보이지 않는다. 콜백 후보는 파일에 적힌 주소에서만 뽑았다"
)


def input_sources() -> dict[str, str]:
    """외부의 값을 읽는 가져온 함수 → 경로 (SCP-13). 로컬 데이터 파일이다."""
    text = (
        resources.files("sat.resources.native")
        .joinpath("input_sources.txt")
        .read_text(encoding="utf-8")
    )
    found = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            name, route = line.split()
            found[name] = EntrySurface(route).value
    return found


def plain_import(name: str) -> str:
    """`__recv_chk` → `recv`. FORTIFY가 바꾼 이름과 판본 꼬리(`@GLIBC_2.17`)를 걷는다."""
    name = name.split("@", 1)[0].lstrip(".")
    if name.startswith(_FORTIFY[0]) and name.endswith(_FORTIFY[1]):
        return name[len(_FORTIFY[0]) : -len(_FORTIFY[1])]
    return name


@dataclass
class _Draft:
    kinds: list[str] = field(default_factory=list)
    routes: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)

    def add(self, kind: str, evidence: str, route: str | None = None) -> None:
        if kind not in self.kinds:
            self.kinds.append(kind)
        if route and route not in self.routes:
            self.routes.append(route)
        if evidence not in self.evidence:
            self.evidence.append(evidence)


@dataclass
class EntrySummary:
    candidates: int = 0
    by_group: Counter = field(default_factory=Counter)
    by_kind: Counter = field(default_factory=Counter)
    # 칸이 너무 많아 콜백의 근거로 쓰지 않은 표의 수와 칸의 수.
    skipped_tables: int = 0
    skipped_slots: int = 0
    unknowns: dict[str, list[str]] = field(default_factory=dict)  # 대상 바이너리 ID → 사유


def _tsv(path: Path) -> list[list]:
    """보조 인덱스의 표를 읽는다. 주소는 16진수, 글은 JSON 문자열이다."""
    if not path.is_file():
        return []
    rows = []
    # 줄은 "\n"으로만 나눈다. 문자열 안의 U+2028, U+0085 따위는 JSON으로 적어도 그대로 남는데,
    # `splitlines`는 그것도 줄의 끝으로 보아 칸이 깨진다.
    for line in path.read_text(encoding="utf-8").split("\n")[1:]:
        if not line:
            continue
        cells = []
        for cell in line.split("\t"):
            if cell == "":
                cells.append(None)
            elif cell.startswith('"'):
                cells.append(json.loads(cell))
            else:
                cells.append(int(cell, 16))
        rows.append(cells)
    return rows


def _jni_table(info, data_pointers: dict[int, int], strings: dict[int, str], width: int):
    """JNI 등록 표를 찾는다. 함수의 주소 → `이름 시그니처`.

    표의 항목은 (이름 문자열, 시그니처 문자열, 함수)의 포인터 셋이다. 함수 칸의 바로 앞 두 칸이
    문자열을 가리키고 둘째가 `(`로 시작하면 등록 표의 항목으로 본다. 포인터 칸은 재배치에서
    읽는다. 재배치가 없는 파일(위치가 고정된 실행 파일)에서는 찾지 못한다.
    """
    by_slot = data_pointers
    found: dict[int, str] = {}
    for reloc in info.code_pointers:
        if reloc.target is None:
            continue
        name = strings.get(by_slot.get(reloc.offset - 2 * width))
        signature = strings.get(by_slot.get(reloc.offset - width))
        if name and signature and signature.startswith("("):
            found[reloc.target] = f"{name}{signature}"
    return found


def find_entry_candidates(project: Project) -> EntrySummary:
    """모든 대상 바이너리의 진입점 후보를 다시 뽑아 저장한다. 결정적이다."""
    from sat.extract.native import DATA_UNITS_FILE, FUNCTIONS_INDEX, LIBRARIES_JSON

    store = project.store
    evidence = project.directory / EVIDENCE_DIR
    sources = input_sources()
    limit = project.config.extract.callback_table_max_slots
    summary = EntrySummary()
    rows = store.query(
        "SELECT unit_id, json_extract(data, '$.symbol') AS symbol, "
        "json_extract(data, '$.native.binary_sha256') AS sha, "
        "json_extract(data, '$.native.virtual_address') AS va FROM units "
        "WHERE json_extract(data, '$.kind') = ? ORDER BY unit_id",
        [UnitKind.NATIVE_FUNCTION],
    )
    unit_at = {(row["sha"], row["va"]): (row["unit_id"], row["symbol"]) for row in rows}
    path = evidence / LIBRARIES_JSON
    libraries = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []
    candidates: list[EntryCandidate] = []

    for lib in sorted(libraries, key=lambda item: item["container_path"]):
        sha, binary_id = lib["sha256"], lib["binary_id"]
        index = evidence / lib["directory"] / "index"
        if not (index / FUNCTIONS_INDEX).is_file():
            continue
        drafts: dict[int, _Draft] = defaultdict(_Draft)
        unknowns = [UNKNOWN_CALLBACKS]
        functions = read_functions(index / FUNCTIONS_INDEX)
        by_va = {row["va"]: row for row in functions}
        resolve = thunk_resolver(by_va)

        # 직접 입력: 외부의 값을 읽는 가져온 함수를 부르는 함수.
        for row in functions:
            if row["thunk"]:
                continue
            for name in sorted(called_imports(row, resolve)):
                route = sources.get(plain_import(name))
                if route:
                    drafts[row["va"]].add(KIND_INPUT, f"`{name}`을 부른다", route)

        # 호출자 의존: 내보낸 함수와 JNI 함수.
        for address, name in _tsv(index / "exports.tsv"):
            target = resolve(address)[0]
            if target is None:
                continue
            if name in _JNI_LIFECYCLE:
                drafts[target].add(
                    KIND_INIT, f"`{name}`은 가상 머신이 라이브러리를 올리고 내릴 때 부른다"
                )
            elif name.startswith("Java_"):
                drafts[target].add(
                    KIND_JNI, f"이름 규칙으로 내보낸 JNI 함수 `{name}`", EntrySurface.JNI
                )
            elif name == "main":
                drafts[target].add(
                    KIND_MAIN, "실행 파일의 `main`. 명령줄 인자를 받는다", EntrySurface.CLI_ENV
                )
            else:
                drafts[target].add(KIND_EXPORT, f"내보낸 심볼 `{name}`", EntrySurface.EXPORTED_API)

        # JNI 등록 표.
        binary = evidence / lib_bundle_path(store, lib["container_path"])
        elf = read_elf(binary)
        header = json.loads((index / "header.json").read_text(encoding="utf-8"))
        registered: dict[int, str] = {}
        if elf is not None:
            strings = {va: text for va, _length, text in _tsv(index / "strings.tsv")}
            pointers = read_data_pointers(binary) if strings else {}
            registered = _jni_table(elf, pointers, strings, header["ptr_size"])
            for address, method in sorted(registered.items()):
                target = resolve(address)[0]
                if target is not None:
                    drafts[target].add(
                        KIND_JNI_TABLE, f"JNI 등록 표의 항목 `{method}`", EntrySurface.JNI
                    )
            if elf.registers_natives_dynamically and not registered:
                unknowns.append(UNKNOWN_JNI_TABLE)

        # 입력 없음: 초기화·종료 배열. 호출자 의존: 표에 주소가 실린 콜백.
        path = index / DATA_UNITS_FILE
        tables = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []
        in_table: dict[int, str] = {}
        for table in tables:
            starts = [target for _slot, target, state, _owner in table["slots"] if state == "start"]
            if table["kind"] != "table":
                for target in starts:
                    drafts[target].add(KIND_INIT, f"{table['symbol']}에 실린 함수")
            elif len(table["slots"]) > limit:
                summary.skipped_tables += 1
                summary.skipped_slots += len(table["slots"])
            else:
                for target in starts:
                    if target not in registered:
                        in_table.setdefault(target, table["symbol"])
        for target, symbol in sorted(in_table.items()):
            drafts[target].add(KIND_CALLBACK, f"함수 포인터 표 {symbol}에 주소가 실려 있다")
        # 코드에서 주소가 쓰인 함수. 다른 함수의 인자로 넘겨지거나 전역에 저장된다.
        slot_addresses = {slot for table in tables for slot, *_ in table["slots"]}
        for address, _name, sources_text in _tsv(index / "address_taken.tsv"):
            taken = [int(source, 16) for source in (sources_text or "").split()]
            from_code = [source for source in taken if source not in slot_addresses]
            if from_code:
                drafts[address].add(KIND_CALLBACK, f"주소가 {from_code[0]:#x}에서 값으로 쓰인다")

        for address, draft in sorted(drafts.items()):
            unit = unit_at.get((sha, address))
            if unit is None:
                continue  # 단위가 아닌 곳(본문이 없는 함수)이다
            kinds = sorted(draft.kinds, key=list(KIND_GROUP).index)
            group = min((KIND_GROUP[kind] for kind in kinds), key=GROUPS.index)
            candidates.append(
                EntryCandidate(
                    binary_id=binary_id,
                    unit_id=unit[0],
                    symbol=unit[1],
                    kinds=kinds,
                    group=group,
                    routes=sorted(draft.routes),
                    evidence=draft.evidence,
                )
            )
            summary.by_group[group] += 1
            for kind in kinds:
                summary.by_kind[kind] += 1
        summary.unknowns[binary_id] = unknowns

    summary.candidates = store.replace_entry_candidates(candidates)
    store.log_event(
        "entry_candidates_found",
        {
            "candidates": summary.candidates,
            "by_group": dict(sorted(summary.by_group.items())),
            "skipped_tables": summary.skipped_tables,
        },
    )
    return summary


def lib_bundle_path(store, container_path: str) -> str:
    return store.scalar("SELECT bundle_path FROM files WHERE container_path = ?", [container_path])


def describe(summary: EntrySummary) -> list[str]:
    """추출 요약에 싣는 줄들 (CTX-10). 무리별로 나누어 보인다."""
    if not summary.candidates:
        return ["진입점 후보가 없다"]
    groups = ", ".join(f"{group} {summary.by_group[group]:,}개" for group in GROUPS)
    kinds = ", ".join(f"{kind} {count:,}개" for kind, count in sorted(summary.by_kind.items()))
    lines = [
        f"진입점 후보 {summary.candidates:,}개 ({groups}). 종류별: {kinds}",
        "후보는 조사의 순서와 표시에만 쓰며 검토 범위를 줄이지 않는다",
    ]
    if summary.by_group[GROUP_CALLER]:
        lines.append(
            f"`{GROUP_CALLER}` 무리의 후보는 인자를 누가 정하는지가 대상 안에서 드러나지 않는다. "
            "아는 것이 있으면 공격자 통제 인자 명세(`control-spec.toml`)에 적는다. 적지 않아도 "
            "진행되며, 그때에는 호출자 가정으로 남는다"
        )
    if summary.skipped_tables:
        lines.append(
            f"칸이 많은 표 {summary.skipped_tables:,}개(칸 {summary.skipped_slots:,}개)는 "
            "콜백 후보의 근거로 쓰지 않았다 (설정 extract.callback_table_max_slots)"
        )
    return lines
