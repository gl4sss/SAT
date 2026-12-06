"""DEX 디컴파일과 검토 단위 분할 (EXT-04, EXT-12, COV-01).

jadx의 명령줄 프로그램은 메서드의 원래 식별자와 줄 범위를 내주지 않는다. 그래서
jadx API를 쓰는 작은 보조 프로그램(resources/jadx/JadxExport.java)으로 디컴파일한다.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

from sat.extract.base import (
    CONTAINER_SEP,
    EXTRACTED_DIR,
    Artifact,
    ExtractContext,
    ExtractionError,
    ExtractionResult,
    FileEntry,
    RequestDraft,
    UnitDraft,
    make_read_only,
)
from sat.extract.filetypes import FileType
from sat.models.records import CodeKind, RequestType, Scope, UnitKind
from sat.userreq.requests import OPTION_EXEMPT, OPTION_RETRY

JAVA_DIR = f"{EXTRACTED_DIR}/java"
SMALI_DIR = f"{EXTRACTED_DIR}/smali"
HELPER_CLASS = "JadxExport"
DONE_MARKER = ".sat-done"
# 디컴파일이 도는 동안 진행률을 알리는 간격(초).
PROGRESS_SECONDS = 30.0
# 이만큼의 알림 동안 끝난 클래스가 없으면 멈춘 것일 수 있다고 알린다.
STALLED_TICKS = 6
# DEX 머리말의 크기와, 그 안에서 클래스 정의 수가 적힌 자리.
DEX_HEADER_SIZE = 0x70
DEX_CLASS_DEFS_OFFSET = 0x60

# 디컴파일에 실패한 메서드의 본문에 jadx가 남기는 표지.
FAILED_MARKER = "Method not decompiled:"

_LEADING = ("@", "/*", "*", "//")


@dataclass
class ClassIndex:
    """보조 프로그램이 클래스 하나에 대해 낸 색인."""

    raw_name: str
    file: str | None = None
    input: str | None = None
    lines: int = 0
    members: list[dict] = field(default_factory=list)
    error: str | None = None


def parse_index(text: str) -> list[ClassIndex]:
    entries = []
    for line in text.splitlines():
        if not line.strip():
            continue
        data = json.loads(line)
        entries.append(
            ClassIndex(
                raw_name=data["class"],
                file=data.get("file"),
                input=data.get("input"),
                lines=data.get("lines", 0),
                members=data.get("members", []),
                error=data.get("error"),
            )
        )
    return entries


def _widen_start(lines: list[str], def_line: int, floor: int) -> int:
    """선언 줄 위의 어노테이션과 주석을 단위에 포함한다. `floor` 위로는 올라가지 않는다."""
    start = def_line
    while start - 1 >= floor and lines[start - 2].lstrip().startswith(_LEADING):
        start -= 1
    return start


@dataclass
class ClassUnits:
    units: list[UnitDraft]
    # 디컴파일에 실패한 메서드. 값은 smali를 얻지 못했을 때 대신 쓸 Java 단위이다.
    failed: dict[str, UnitDraft]

    @property
    def failed_methods(self) -> list[str]:
        return list(self.failed)


def build_class_units(
    index: ClassIndex, source: str, bundle_path: str, container_path: str
) -> ClassUnits:
    """클래스 하나의 색인과 소스에서 검토 단위를 만든다.

    - 본문이 있는 메서드마다 단위 하나.
    - 클래스마다 "필드·초기화 블록" 단위 하나. 메서드에 속하지 않는 줄을 맡는다.
      이렇게 해서 파일의 모든 줄이 어느 단위엔가 속한다.
    - 디컴파일에 실패한 메서드는 단위로 만들지 않고 이름을 돌려준다. 호출한 쪽이 smali로 대체한다.
    """
    lines = source.splitlines()
    total = len(lines)
    claimed = [False] * (total + 2)
    units: list[UnitDraft] = []
    failed: dict[str, UnitDraft] = {}

    methods = sorted(
        (m for m in index.members if m["t"] == "m" and not m.get("nocode")),
        key=lambda m: (m["def"], m["end"]),
    )
    previous_end = 0
    for member in methods:
        end = min(member["end"], total)
        start = _widen_start(lines, min(member["def"], end), previous_end + 1)
        previous_end = max(previous_end, end)
        body = "\n".join(lines[start - 1 : end])
        for n in range(start, end + 1):
            claimed[n] = True
        draft = UnitDraft(
            kind=UnitKind.METHOD,
            code_kind=CodeKind.JAVA,
            bundle_path=bundle_path,
            line_start=start,
            line_end=end,
            symbol=member["id"],
            container_path=container_path,
            line_count=end - start + 1,
        )
        if FAILED_MARKER in body:
            failed[member["id"]] = draft
        else:
            units.append(draft)

    classes = sorted((m for m in index.members if m["t"] == "c"), key=lambda m: m["end"] - m["def"])
    if not classes:
        # 색인에 클래스의 범위가 없으면 파일 전체를 그 클래스의 범위로 본다.
        # 단위 없는 줄을 남기지 않기 위함이다.
        classes = [{"t": "c", "id": index.raw_name, "def": 1, "end": total}]
    outermost = max(classes, key=lambda m: m["end"] - m["def"], default=None)
    for member in classes:
        # 가장 바깥 클래스는 파일 전체(패키지 선언과 import 포함)를 맡는다.
        start = 1 if member is outermost else member["def"]
        end = total if member is outermost else min(member["end"], total)
        own = [n for n in range(start, end + 1) if not claimed[n]]
        for n in own:
            claimed[n] = True
        units.append(
            UnitDraft(
                kind=UnitKind.CLASS_MEMBERS,
                code_kind=CodeKind.JAVA,
                bundle_path=bundle_path,
                line_start=start,
                line_end=max(end, start),
                symbol=member["id"],
                container_path=container_path,
                line_count=max(len(own), 1),
            )
        )
    return ClassUnits(units, failed)


_METHOD_START = re.compile(r"^\.method\b.*?(\S+)\s*$")


def find_smali_methods(smali: str) -> dict[str, tuple[int, int]]:
    """smali 파일에서 메서드별 줄 범위를 찾는다. 키는 `이름(디스크립터)반환형`이다."""
    found: dict[str, tuple[int, int]] = {}
    current: tuple[str, int] | None = None
    for number, line in enumerate(smali.splitlines(), start=1):
        stripped = line.strip()
        if current is None:
            match = _METHOD_START.match(stripped)
            if match:
                current = (match.group(1), number)
        elif stripped == ".end method":
            found[current[0]] = (current[1], number)
            current = None
    return found


def method_signature(raw_full_id: str, raw_class: str) -> str:
    """`com.a.B.run(I)V`에서 `run(I)V`를 꺼낸다."""
    prefix = raw_class + "."
    return raw_full_id[len(prefix) :] if raw_full_id.startswith(prefix) else raw_full_id


# ---------------------------------------------------------------- 도구 실행


def find_jadx_jar() -> Path | None:
    launcher = shutil.which("jadx")
    if launcher is None:
        return None
    home = Path(os.path.realpath(launcher)).parent.parent
    for lib in (home / "libexec" / "lib", home / "lib"):
        jars = sorted(lib.glob("jadx-*-all.jar"))
        if jars:
            return jars[-1]
    return None


def jadx_version(jar: Path) -> str:
    match = re.search(r"jadx-(.+)-all\.jar$", jar.name)
    return match.group(1) if match else "unknown"


def _helper_source() -> str:
    return (
        resources.files("sat.resources.jadx")
        .joinpath(f"{HELPER_CLASS}.java")
        .read_text(encoding="utf-8")
    )


def compile_helper(ctx: ExtractContext, jar: Path) -> Path:
    """보조 프로그램을 컴파일한다. 소스와 jadx 판본이 같으면 다시 컴파일하지 않는다."""
    source = _helper_source()
    key = hashlib.sha256((source + jar.name).encode()).hexdigest()[:16]
    out = ctx.cache_dir / "jadx-export" / key
    if (out / f"{HELPER_CLASS}.class").is_file():
        return out
    out.mkdir(parents=True, exist_ok=True)
    src = out / f"{HELPER_CLASS}.java"
    src.write_text(source, encoding="utf-8")
    proc = subprocess.run(
        ["javac", "-nowarn", "-cp", str(jar), "-d", str(out), str(src)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ExtractionError(f"보조 프로그램을 컴파일하지 못했다:\n{proc.stderr.strip()}")
    return out


def _run_helper(
    classes: Path,
    jar: Path,
    heap: str,
    args: list[str],
    *,
    tick: Callable[[], None] | None = None,
    interval: float = PROGRESS_SECONDS,
) -> str:
    """보조 프로그램을 실행한다. `tick`을 주면 도는 동안 일정한 간격으로 부른다."""
    command = ["java", f"-Xmx{heap}", "-cp", f"{classes}{os.pathsep}{jar}", HELPER_CLASS, *args]
    with subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    ) as proc:
        while True:
            try:
                stdout, stderr = proc.communicate(timeout=interval)
                break
            except subprocess.TimeoutExpired:
                if tick is not None:
                    tick()
    if proc.returncode != 0:
        tail = "\n".join((stdout + stderr).strip().splitlines()[-15:])
        hint = ""
        if "OutOfMemoryError" in stdout + stderr:
            hint = (
                f"\n메모리가 모자랐다. 설정의 tools.jadx_max_heap(지금 {heap})을 올려 "
                "다시 실행한다."
            )
        raise ExtractionError(
            f"jadx 보조 프로그램이 실패했다 (종료 코드 {proc.returncode}):\n{tail}{hint}"
        )
    return stdout


def dex_class_count(paths: list[str]) -> int:
    """DEX 머리말에 적힌 클래스 정의 수의 합. 진행률의 분모로만 쓴다."""
    total = 0
    for path in paths:
        try:
            with open(path, "rb") as handle:
                head = handle.read(DEX_HEADER_SIZE)
        except OSError:
            continue
        if len(head) >= DEX_HEADER_SIZE and head.startswith(b"dex\n"):
            total += struct.unpack_from("<I", head, DEX_CLASS_DEFS_OFFSET)[0]
    return total


def _count_files(folder: Path) -> int:
    return sum(len(files) for _, _, files in os.walk(folder))


def _reset_dir(path: Path) -> None:
    if path.exists():
        for root, dirs, files in os.walk(path):
            for name in dirs + files:
                os.chmod(os.path.join(root, name), 0o755)
        shutil.rmtree(path)
    path.mkdir(parents=True)


def _inputs_key(files: list[FileEntry], jar: Path) -> str:
    text = "\n".join(f"{f.container_path}:{f.sha256}" for f in files) + jar.name + _helper_source()
    return hashlib.sha256(text.encode()).hexdigest()


# ---------------------------------------------------------------- 추출기


class DexExtractor:
    name = "dex"

    def select(self, files: list[FileEntry]) -> list[FileEntry]:
        return [f for f in files if f.file_type is FileType.DEX]

    def run(self, ctx: ExtractContext, files: list[FileEntry]) -> ExtractionResult:
        result = ExtractionResult()
        jar = find_jadx_jar()
        missing = [tool for tool in ("java", "javac") if shutil.which(tool) is None]
        if jar is None or missing:
            what = "jadx" if jar is None else ", ".join(missing)
            result.requests.append(
                RequestDraft(
                    type=RequestType.TOOL,
                    reason=(
                        f"DEX 디컴파일에 {what}가 필요한데 찾을 수 없다. "
                        f"DEX 파일 {len(files)}개가 막혀 있다."
                    ),
                    todo=f"{what}를 설치한 뒤 `{OPTION_RETRY}`를 고른다.",
                    options=[OPTION_RETRY, OPTION_EXEMPT],
                    dedupe_key="tool:jadx",
                )
            )
            return result

        helper = compile_helper(ctx, jar)
        version = jadx_version(jar)
        by_target: dict[str, list[FileEntry]] = defaultdict(list)
        for entry in files:
            by_target[entry.target].append(entry)
        for target, entries in sorted(by_target.items()):
            entries.sort(key=lambda f: f.container_path)
            self._extract_target(ctx, target, entries, helper, jar, version, result)
        return result

    def _extract_target(
        self,
        ctx: ExtractContext,
        target: str,
        entries: list[FileEntry],
        helper: Path,
        jar: Path,
        version: str,
        result: ExtractionResult,
    ) -> None:
        heap = ctx.config.tools.jadx_max_heap
        java_bundle = f"{JAVA_DIR}/{target}"
        smali_bundle = f"{SMALI_DIR}/{target}"
        java_dir = ctx.local(java_bundle)
        index_file = java_dir / "index.jsonl"
        marker = java_dir / DONE_MARKER
        key = _inputs_key(entries, jar)
        strip = str(ctx.evidence_dir.resolve()) + os.sep
        dex_paths = [str(ctx.local(e.bundle_path).resolve()) for e in entries]

        if not (marker.is_file() and marker.read_text() == key):
            _reset_dir(java_dir)
            threads = str(os.cpu_count() or 2)
            total = dex_class_count(dex_paths)

            seen = {"done": -1, "ticks": 0}

            def tick() -> None:
                # 보조 프로그램은 클래스를 하나 끝낼 때마다 파일 하나를 쓴다.
                done = _count_files(java_dir)
                share = f" ({done * 100 // total}%)" if total else ""
                ctx.progress(f"DEX 디컴파일 중: 클래스 {done:,} / {total:,}{share}")
                seen["ticks"] = seen["ticks"] + 1 if done == seen["done"] else 0
                seen["done"] = done
                if seen["ticks"] and seen["ticks"] % STALLED_TICKS == 0:
                    minutes = int(seen["ticks"] * PROGRESS_SECONDS // 60)
                    ctx.progress(
                        f"  {minutes}분 동안 새로 끝난 클래스가 없다. 아주 큰 메서드를 처리하는 "
                        "중이거나 메모리가 모자란 것이다. 계속 멈춰 있으면 중단하고 설정의 "
                        f"tools.jadx_max_heap(지금 {heap})을 올려 다시 실행한다"
                    )

            ctx.progress(f"DEX {len(dex_paths)}개를 디컴파일한다 (클래스 {total:,}개)")
            _run_helper(
                helper,
                jar,
                heap,
                ["export", str(java_dir), str(index_file), threads, strip, *dex_paths],
                tick=tick,
            )
            marker.write_text(key)

        by_input = {e.bundle_path: e for e in entries}
        fallback = entries[0]
        index = parse_index(index_file.read_text(encoding="utf-8"))
        failed_by_class: dict[str, dict[str, UnitDraft]] = {}
        whole_class_failures: list[ClassIndex] = []
        counts = {"classes": 0, "methods": 0}
        per_dex: dict[str, int] = defaultdict(int)

        for cls in index:
            source_entry = by_input.get(cls.input or "", fallback)
            per_dex[source_entry.container_path] += 1
            if cls.error or cls.file is None:
                whole_class_failures.append(cls)
                continue
            bundle_path = f"{java_bundle}/{cls.file}"
            path = ctx.local(bundle_path)
            source = path.read_text(encoding="utf-8")
            make_read_only(path)
            if not source.strip():
                # jadx가 내용을 내지 않은 클래스. 숨은 코드가 없도록 smali로 대체한다.
                whole_class_failures.append(cls)
                continue
            built = build_class_units(cls, source, bundle_path, source_entry.container_path)
            result.units += built.units
            result.artifacts.append(Artifact(bundle_path, "jadx", version))
            counts["classes"] += 1
            counts["methods"] += sum(1 for u in built.units if u.kind is UnitKind.METHOD)
            if built.failed:
                failed_by_class[cls.raw_name] = built.failed

        smali_units = self._smali_fallback(
            ctx,
            entries,
            index,
            failed_by_class,
            whole_class_failures,
            helper,
            jar,
            heap,
            smali_bundle,
            by_input,
            fallback,
            version,
            result,
        )
        for entry in entries:
            result.file_scopes[entry.container_path] = (
                Scope.IN_SCOPE,
                f"jadx {version}로 디컴파일함 (클래스 {per_dex[entry.container_path]}개)",
            )
        failed_methods = sum(len(v) for v in failed_by_class.values())
        result.notes.append(
            f"{target}: 클래스 {counts['classes']}개, 메서드 단위 {counts['methods']}개, "
            f"디컴파일 실패 메서드 {failed_methods}개, 통째로 실패한 클래스 "
            f"{len(whole_class_failures)}개, smali 단위 {smali_units}개"
        )

    def _smali_fallback(
        self,
        ctx: ExtractContext,
        entries: list[FileEntry],
        index: list[ClassIndex],
        failed_by_class: dict[str, dict[str, UnitDraft]],
        whole_class_failures: list[ClassIndex],
        helper: Path,
        jar: Path,
        heap: str,
        smali_bundle: str,
        by_input: dict[str, FileEntry],
        fallback: FileEntry,
        version: str,
        result: ExtractionResult,
    ) -> int:
        """EXT-04: 디컴파일에 실패한 메서드와 클래스를 smali로 대체해 검토 단위로 유지한다."""
        wanted = sorted(set(failed_by_class) | {c.raw_name for c in whole_class_failures})
        if not wanted:
            return 0
        smali_dir = ctx.local(smali_bundle)
        _reset_dir(smali_dir)
        class_list = ctx.cache_dir / "smali-classes.txt"
        class_list.write_text("\n".join(wanted) + "\n", encoding="utf-8")
        dex_paths = [str(ctx.local(e.bundle_path).resolve()) for e in entries]
        smali_index = smali_dir / "index.jsonl"
        _run_helper(
            helper,
            jar,
            heap,
            ["smali", str(smali_dir), str(class_list), str(smali_index), *dex_paths],
        )
        file_of = {
            entry["class"]: entry["file"]
            for entry in map(json.loads, smali_index.read_text(encoding="utf-8").splitlines())
        }

        input_of = {c.raw_name: by_input.get(c.input or "", fallback) for c in index}
        made = 0
        for raw_name in wanted:
            rel = file_of.get(raw_name)
            if rel is None or not (smali_dir / rel).is_file():
                # smali를 얻지 못하면 실패한 Java 본문이라도 단위로 남긴다. 빠지는 코드가 없게 한다.
                result.notes.append(f"smali를 얻지 못해 Java 본문을 단위로 남긴다: {raw_name}")
                result.units += list(failed_by_class.get(raw_name, {}).values())
                continue
            path = smali_dir / rel
            bundle_path = f"{smali_bundle}/{rel}"
            text = path.read_text(encoding="utf-8")
            make_read_only(path)
            result.artifacts.append(Artifact(bundle_path, "jadx", version))
            container_path = input_of.get(raw_name, fallback).container_path
            if raw_name in failed_by_class:
                ranges = find_smali_methods(text)
                for method_id, java_draft in failed_by_class[raw_name].items():
                    span = ranges.get(method_signature(method_id, raw_name))
                    if span is None:
                        result.notes.append(
                            f"smali에서 메서드를 찾지 못해 Java 본문을 단위로 남긴다: {method_id}"
                        )
                        result.units.append(java_draft)
                        continue
                    result.units.append(
                        UnitDraft(
                            kind=UnitKind.METHOD,
                            code_kind=CodeKind.SMALI,
                            bundle_path=bundle_path,
                            line_start=span[0],
                            line_end=span[1],
                            symbol=method_id,
                            container_path=container_path,
                            line_count=span[1] - span[0] + 1,
                        )
                    )
                    made += 1
            else:
                total = max(len(text.splitlines()), 1)
                result.units.append(
                    UnitDraft(
                        kind=UnitKind.CLASS_MEMBERS,
                        code_kind=CodeKind.SMALI,
                        bundle_path=bundle_path,
                        line_start=1,
                        line_end=total,
                        symbol=raw_name,
                        container_path=container_path,
                        line_count=total,
                    )
                )
                made += 1
        return made


def dex_entry_name(entry: FileEntry) -> str:
    return entry.container_path.split(CONTAINER_SEP)[-1]
