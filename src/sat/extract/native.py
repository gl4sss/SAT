"""대상 바이너리의 추출 (EXT-05, EXT-27, EVD-03).

IDA를 화면 없이(idalib) 네트워크가 차단된 상태로 실행해, 함수마다 의사코드와 가상 주소,
파일 오프셋, 크기를 얻는다. 대상은 `targets.py`가 정한 대상 바이너리뿐이다. 디컴파일에는
시간이 오래 걸리므로 시작하기 전에 목록을 보이고 사용자의 진행 확인을 받으며, 바이너리
단위로 결과를 보관해 이어서 처리한다.
"""

from __future__ import annotations

import bisect
import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from sat.extract.base import (
    EXTRACTED_DIR,
    Artifact,
    ExtractContext,
    ExtractionResult,
    FileEntry,
    RequestDraft,
    UnitDraft,
    write_artifact,
)
from sat.extract.elf import ElfInfo, read_elf
from sat.extract.sandbox import network_block_available, no_network
from sat.extract.targets import describe
from sat.models.records import (
    CodeKind,
    NativeLocation,
    RequestType,
    Scope,
    UnitKind,
)
from sat.userreq.requests import OPTION_EXEMPT, OPTION_PROCEED, OPTION_RETRY, OPTION_STOP

NATIVE_DIR = f"{EXTRACTED_DIR}/native"
LIBRARIES_JSON = f"{NATIVE_DIR}/libraries.json"

# 의사코드 파일 하나의 최대 줄 수. 함수 경계에서만 나눈다.
SHARD_MAX_LINES = 5000

# 바이너리 목록(`libraries.json`)의 분류. 구성요소의 식별은 뒤의 단계가 한다 (SCP-01).
CLASS_OWN = "자체 코드"
CLASS_THIRD_PARTY = "서드파티"


@dataclass
class Library:
    """대상 바이너리 하나."""

    entry: FileEntry
    name: str
    info: ElfInfo | None = None

    @property
    def abi(self) -> str:
        return self.info.machine if self.info is not None else ""

    @property
    def summary(self) -> str:
        return describe(self.info) if self.info is not None else "ELF를 읽지 못함"


def scope_digest(libraries: list[Library]) -> str:
    text = "\n".join(f"{lib.entry.container_path}:{lib.entry.sha256}" for lib in libraries)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


# ---------------------------------------------------------------- 단위 만들기


@dataclass
class NativeBuild:
    files: dict[str, str]
    units: list[UnitDraft]
    functions: int = 0
    imports: int = 0
    failed: int = 0


def build_native_units(
    records: list[dict], bundle_dir: str, container_path: str, library_path: str
) -> NativeBuild:
    """IDA가 낸 함수 기록을 의사코드 파일과 검토 단위로 바꾼다.

    함수마다 머리 주석 한 줄을 붙여 한 파일에 이어 쓰고, 파일이 너무 길어지면 함수 경계에서
    다음 파일로 넘어간다. 파일에 본문이 없는 함수(가져오기 항목)는 단위로 만들지 않는다.
    """
    build = NativeBuild(files={}, units=[])
    lines: list[str] = []
    part = 1

    def path_of(number: int) -> str:
        return f"{bundle_dir}/part-{number:04d}.c"

    def flush() -> None:
        nonlocal lines, part
        if lines:
            build.files[path_of(part)] = "\n".join(lines) + "\n"
            part += 1
            lines = []

    for record in records:
        if record["file_offset"] < 0:
            build.imports += 1
            continue
        body = (record.get("code") or "").rstrip("\n").split("\n")
        # 이름표가 준 원래 이름이 있으면 그것을 식별자로 쓴다. IDA가 고쳐 쓴 이름보다 안정적이다.
        name = record.get("full_name") or record["name"]
        block = [
            f"// ==== {name} | va {record['va']:#x} | "
            f"file offset {record['file_offset']:#x} | size {record['size']} ===="
        ]
        if record.get("signature"):
            block.append(f"// 시그니처: {record['signature']}")
        if record.get("error"):
            build.failed += 1
            block.append(f"// 디컴파일 실패: {record['error']}. 아래는 디스어셈블리이다.")
        block += body
        if lines and len(lines) + len(block) > SHARD_MAX_LINES:
            flush()
        start = len(lines) + 1
        lines += block
        build.units.append(
            UnitDraft(
                kind=UnitKind.NATIVE_FUNCTION,
                code_kind=CodeKind.NATIVE,
                bundle_path=path_of(part),
                line_start=start,
                line_end=len(lines),
                symbol=f"{name}@{record['va']:#x}",
                container_path=container_path,
                line_count=len(block),
                native=NativeLocation(
                    library=library_path,
                    virtual_address=record["va"],
                    file_offset=record["file_offset"],
                ),
            )
        )
        lines.append("")
        build.functions += 1
    flush()
    return build


def read_export(path: Path) -> tuple[dict, list[dict]]:
    with open(path, encoding="utf-8") as handle:
        header = json.loads(handle.readline())
        return header, [json.loads(line) for line in handle if line.strip()]


def section_coverage(info: ElfInfo | None, records: list[dict]) -> list[str]:
    """실행 섹션마다 내보낸 함수가 덮은 범위를 한 줄씩 적는다.

    이름표에 있는 함수만 내보낸 기록에서, 어느 섹션이 검토 단위에 없는지 보이는 데 쓴다.
    """
    if info is None:
        return []
    sections = sorted(
        (s for s in info.sections if s.executable and s.size > 0), key=lambda s: s.addr
    )
    counts = [0] * len(sections)
    covered = [0] * len(sections)
    starts = [s.addr for s in sections]
    for record in records:
        if record["file_offset"] < 0:
            continue
        index = bisect.bisect_right(starts, record["va"]) - 1
        if index < 0 or record["va"] >= sections[index].addr + sections[index].size:
            continue
        counts[index] += 1
        covered[index] += max(0, int(record.get("size") or 0))
    return [
        f"{s.name or '(이름 없음)'} {s.size / 1_048_576:.1f}MB: 함수 {counts[i]:,}개, "
        f"덮은 바이트 {min(100.0, covered[i] * 100 / s.size):.0f}%"
        for i, s in enumerate(sections)
    ]


# ---------------------------------------------------------------- IDA 실행


def find_ida_dir(configured: str | None) -> Path | None:
    candidates = (
        [configured]
        if configured
        else sorted(glob.glob("/Applications/IDA*.app/Contents/MacOS"), reverse=True)
    )
    for candidate in candidates:
        if candidate and (Path(candidate) / "libidalib.dylib").is_file():
            return Path(candidate)
    return None


# 디컴파일이 도는 동안 진행을 알리는 간격(초).
PROGRESS_SECONDS = 60.0


class _LineCounter:
    """커지는 파일의 줄 수. 앞서 센 곳 뒤만 읽어, 큰 파일도 거듭 세는 데 부담이 없다."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.offset = 0
        self.lines = 0

    def count(self) -> int:
        try:
            with open(self.path, "rb") as handle:
                handle.seek(self.offset)
                while chunk := handle.read(1 << 20):
                    self.lines += chunk.count(b"\n")
                    self.offset += len(chunk)
        except OSError:
            pass
        return self.lines


def run_ida_export(
    ctx: ExtractContext,
    ida_dir: Path,
    lib: Library,
    output: Path,
    names_file: Path | None = None,
    source: Path | None = None,
) -> None:
    """라이브러리 하나를 IDA로 분석해 함수 기록을 쓴다. 네트워크는 막고 실행한다.

    `names_file`을 주면 그 이름표를 함수에 붙이고, 이름표가 지정한 함수만 내보낸다.
    `source`를 주면 증적 묶음의 파일 대신 그 파일을 분석한다. Mach-O에서 아키텍처 하나의
    조각만 떼어 줄 때 쓴다.
    """
    work = ctx.cache_dir / "native-work" / lib.entry.sha256[:16]
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    try:
        copy = work / lib.name
        shutil.copyfile(source or ctx.local(lib.entry.bundle_path), copy)
        partial = work / "export.jsonl"
        script = resources.files("sat.resources.ida").joinpath("export_functions.py")
        with resources.as_file(script) as script_path:
            arguments = [sys.executable, str(script_path), str(copy), str(partial)]
            if names_file is not None:
                arguments.append(str(names_file))
            command = no_network(arguments)
            started = time.monotonic()
            counter = _LineCounter(partial)
            with subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env={**os.environ, "IDADIR": str(ida_dir)},
            ) as proc:
                while True:
                    try:
                        stdout, stderr = proc.communicate(timeout=PROGRESS_SECONDS)
                        break
                    except subprocess.TimeoutExpired:
                        # 큰 라이브러리는 몇 시간이 걸린다. 멈춘 것처럼 보이지 않게 알린다.
                        minutes = int((time.monotonic() - started) // 60)
                        functions = counter.count() - 1  # 첫 줄은 머리말이다.
                        if functions > 0:
                            state = f"함수 {functions:,}개를 내보냈다"
                        else:
                            state = "IDA가 분석하는 중이다"
                        ctx.progress(f"네이티브 디컴파일 중: {lib.name} {state} ({minutes}분 경과)")
        if proc.returncode != 0 or not partial.is_file():
            tail = "\n".join((stdout + stderr).strip().splitlines()[-12:])
            raise RuntimeError(
                f"IDA가 {lib.name}을 처리하지 못했다 (종료 코드 {proc.returncode}):\n{tail}"
            )
        output.parent.mkdir(parents=True, exist_ok=True)
        os.replace(partial, output)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------- 추출기


class NativeExtractor:
    name = "native"

    def select(self, files: list[FileEntry]) -> list[FileEntry]:
        return [f for f in files if f.binary_id is not None]

    def run(self, ctx: ExtractContext, files: list[FileEntry]) -> ExtractionResult:
        result = ExtractionResult()
        libraries = []
        for entry in sorted(files, key=lambda f: f.container_path):
            name = entry.container_path.rsplit("/", 1)[-1]
            info = read_elf(ctx.local(entry.bundle_path))
            libraries.append(Library(entry=entry, name=name, info=info))
        self._write_library_list(ctx, libraries, result)
        if not libraries:
            return result

        key = f"native-scope:{scope_digest(libraries)}"
        if ctx.decisions.get(key) != OPTION_PROCEED:
            result.requests.append(self._scope_request(key, libraries))
            return result

        ida_dir = find_ida_dir(ctx.config.tools.ida_dir)
        if ida_dir is None or not network_block_available():
            problem = (
                "IDA의 설치 폴더(libidalib.dylib)를 찾을 수 없다"
                if ida_dir is None
                else "외부 도구의 네트워크를 막을 방법이 없다"
            )
            result.requests.append(
                RequestDraft(
                    type=RequestType.TOOL,
                    reason=(
                        f"대상 바이너리를 추출할 수 없다. {problem}. "
                        f"대상 바이너리 {len(libraries)}개가 막혀 있다."
                    ),
                    todo=f"설정의 tools.ida_dir을 확인한 뒤 `{OPTION_RETRY}`를 고른다.",
                    options=[OPTION_RETRY, OPTION_EXEMPT],
                    dedupe_key="tool:ida",
                )
            )
            return result

        ordered = sorted(libraries, key=lambda lib: lib.entry.size)
        for number, lib in enumerate(ordered, start=1):
            ctx.progress(f"디컴파일 {number}/{len(ordered)}: {lib.name} ({lib.entry.size:,}바이트)")
            self._extract_library(ctx, ida_dir, lib, result)
        return result

    def _write_library_list(
        self, ctx: ExtractContext, libraries: list[Library], result: ExtractionResult
    ) -> None:
        """대상 바이너리의 목록을 증적 묶음에 남긴다."""
        listing = [
            {
                "name": lib.name,
                "binary_id": lib.entry.binary_id,
                "container_path": lib.entry.container_path,
                "abi": lib.abi,
                "size": lib.entry.size,
                "sha256": lib.entry.sha256,
                "class": CLASS_OWN,
                "evidence": "사용자가 직접 등록한 대상이다",
                "exported_functions": len(lib.info.exported_functions) if lib.info else None,
                "jni_classes": list(lib.info.jni_classes) if lib.info else [],
                "registers_natives_dynamically": (
                    lib.info.registers_natives_dynamically if lib.info else None
                ),
            }
            for lib in libraries
        ]
        data = json.dumps(listing, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        write_artifact(ctx.local(LIBRARIES_JSON), data.encode())
        result.artifacts.append(Artifact(LIBRARIES_JSON, "sat", "native-classifier"))

    def _scope_request(self, key: str, libraries: list[Library]) -> RequestDraft:
        """EXT-27: 디컴파일하기 전에 대상의 목록과 크기를 보이고 진행 확인을 받는다."""

        def row(lib: Library) -> str:
            return (
                f"  {lib.entry.binary_id} {lib.name} "
                f"({lib.entry.size / 1_048_576:.1f}MB): {lib.summary}"
            )

        total_mb = sum(lib.entry.size for lib in libraries) / 1_048_576
        table = "\n".join(row(lib) for lib in libraries)
        return RequestDraft(
            type=RequestType.DECISION,
            reason=(
                f"대상 바이너리 {len(libraries)}개(합계 {total_mb:.1f}MB)를 IDA로 디컴파일하려 "
                "한다. 크기와 난독화 정도에 따라 몇 시간이 걸릴 수 있다.\n" + table
            ),
            todo=(
                f"목록이 맞으면 `{OPTION_PROCEED}`을 고르고 추출을 다시 실행한다. "
                f"지금 하지 않으려면 `{OPTION_STOP}`을 고른다."
            ),
            options=[OPTION_PROCEED, OPTION_STOP],
            dedupe_key=key,
        )

    def _extract_library(
        self, ctx: ExtractContext, ida_dir: Path, lib: Library, result: ExtractionResult
    ) -> None:
        export = ctx.cache_dir / "native-export" / f"{lib.entry.sha256}.jsonl"
        if not export.is_file():
            started = time.monotonic()
            print(f"[native] {lib.name} 디컴파일을 시작한다", file=sys.stderr, flush=True)
            try:
                run_ida_export(ctx, ida_dir, lib, export)
            except RuntimeError as exc:
                result.requests.append(
                    RequestDraft(
                        type=RequestType.TOOL,
                        reason=f"{lib.name}의 네이티브 추출에 실패했다.",
                        todo=f"오류 내용을 확인한 뒤 `{OPTION_RETRY}`를 고른다.",
                        options=[OPTION_RETRY, OPTION_EXEMPT],
                        dedupe_key=f"tool:ida:{lib.entry.sha256[:16]}",
                        error_text=str(exc),
                    )
                )
                return
            elapsed = time.monotonic() - started
            print(f"[native] {lib.name} 완료 ({elapsed:.0f}초)", file=sys.stderr, flush=True)

        header, records = read_export(export)
        recorded = header.get("input_sha256")
        if recorded and recorded != lib.entry.sha256:
            # 다른 곳에서 가져다 둔 기록이 이 파일의 것이 아니면 쓰지 않는다.
            result.requests.append(
                RequestDraft(
                    type=RequestType.TOOL,
                    reason=(
                        f"{lib.name}의 내보내기 기록이 다른 파일의 것이다 "
                        f"(기록 {recorded[:16]}, 대상 {lib.entry.sha256[:16]})."
                    ),
                    todo=(
                        f"`.cache/native-export/{export.name}`을 지운 뒤 `{OPTION_RETRY}`를 고른다."
                    ),
                    options=[OPTION_RETRY, OPTION_EXEMPT],
                    dedupe_key=f"tool:ida:{lib.entry.sha256[:16]}",
                )
            )
            return
        bundle_dir = f"{NATIVE_DIR}/{lib.entry.target}/{lib.name}"
        build = build_native_units(
            records, bundle_dir, lib.entry.container_path, lib.entry.inner_path
        )
        version = str(header.get("backend_version", "unknown"))
        for bundle_path, text in build.files.items():
            write_artifact(ctx.local(bundle_path), text.encode("utf-8"))
            result.artifacts.append(Artifact(bundle_path, "ida", version))
        result.units += build.units
        reason = (
            f"IDA {version}로 의사코드를 추출함 (함수 {build.functions}개, "
            f"디컴파일 실패 {build.failed}개는 디스어셈블리로 대체)"
        )
        result.notes.append(
            f"{lib.name}: 함수 단위 {build.functions}개, 디컴파일 실패 {build.failed}개, "
            f"가져오기 항목 {build.imports}개(단위 아님), 파일 {len(build.files)}개"
        )
        if header.get("only_named"):
            # 읽는 범위가 줄어든 것이므로 수와 사유를 남긴다.
            coverage = section_coverage(lib.info, records)
            reason += ". 이름표에 있는 함수만 내보낸 기록이라 그 밖의 함수는 검토 단위에 없음"
            result.notes.append(
                f"{lib.name}: 이름표에 있는 함수만 내보낸 기록을 썼다. 이름표에 없는 함수는 "
                "검토 단위에 없다. 실행 섹션별 범위: " + "; ".join(coverage)
            )
        result.file_scopes[lib.entry.container_path] = (Scope.IN_SCOPE, reason)
