"""입력 수용과 파일 인벤토리 (TGT-01, EXT-02, EXT-03, EXT-10, EXT-11, NFR-03).

대상 파일은 신뢰하지 않는 데이터로 다룬다. 풀기만 하고 실행하지 않으며,
네트워크에 접근하지 않는다.

입력은 사용자가 하나씩 등록한 파일이다. ELF는 대상 후보로 남기고(대상을 정하는 일은
`targets.py`가 한다), 나머지는 `대상이 아닌 파일`로 분류한다. 압축 파일은 풀어서 안의 파일을
하나씩 분류한다. 폴더 입력(TGT-03)은 아직 받지 않는다.
"""

from __future__ import annotations

import shutil
import unicodedata
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from sat.extract.base import (
    CONTAINER_SEP,
    RAW_DIR,
    ExtractionError,
    FileEntry,
    make_read_only,
    sha256_file,
)
from sat.extract.filetypes import TARGET_TYPES, FileType, detect
from sat.models.records import Scope
from sat.project import EVIDENCE_DIR, INPUT_DIR, META_TARGETS, Project

HEAD_BYTES = 8192

# 압축 폭탄과 지나친 중첩을 막는 상한.
MAX_DEPTH = 4
MAX_ENTRIES = 200_000
MAX_TOTAL_BYTES = 8 * 1024**3
MAX_RATIO = 2000

_SIGNATURE_SUFFIXES = (".RSA", ".DSA", ".EC", ".SF", ".MF")
REASON_NOT_A_TARGET = "대상이 아닌 파일"


@dataclass(frozen=True)
class InventorySummary:
    files: int
    new_or_changed: int
    by_type: dict[str, int]
    # 이름이 다른 항목과 겹쳐, 압축 파일 안의 이름과 다른 이름으로 풀어 둔 파일의 수.
    renamed: int = 0


# ---------------------------------------------------------------- 입력 수용 (EXT-01)


def add_target(project: Project, source: Path) -> dict:
    """대상 파일을 프로젝트의 input 폴더로 복사하고 해시를 기록한다."""
    source = Path(source)
    if source.is_dir():
        raise ExtractionError(
            f"폴더는 아직 입력으로 받지 않는다: {source}. 검토할 파일을 하나씩 등록한다."
        )
    if not source.is_file():
        raise ExtractionError(f"파일을 찾을 수 없다: {source}")
    name = source.name
    digest = sha256_file(source)
    targets = project.store.get_meta(META_TARGETS, [])
    for target in targets:
        if target["name"] == name:
            if target["sha256"] == digest:
                return target
            raise ExtractionError(
                f"같은 이름의 다른 파일이 이미 등록되어 있다: {name}. "
                "새 버전의 대상은 새 프로젝트로 만들고, 다른 파일이면 이름을 바꾸어 등록한다."
            )
    destination = project.directory / INPUT_DIR / name
    shutil.copyfile(source, destination)
    make_read_only(destination)
    record = {"name": name, "sha256": digest, "size": destination.stat().st_size}
    with project.store.transaction():
        project.store.set_meta(META_TARGETS, [*targets, record])
        project.store.log_event("target_added", record)
    return record


# ---------------------------------------------------------------- 풀기


class _Budget:
    def __init__(self) -> None:
        self.entries = 0
        self.total = 0
        # 압축 파일 안의 이름과 다른 이름으로 풀어 둔 파일의 수.
        self.renamed = 0
        # 풀지 못한 압축 파일 → 사유. 안을 보지 못했으므로 `대상이 아닌 파일`로 적지 않는다.
        self.unopened: dict[str, str] = {}

    def take(self, size: int) -> None:
        self.entries += 1
        self.total += size
        if self.entries > MAX_ENTRIES:
            raise ExtractionError(f"파일 수가 상한({MAX_ENTRIES})을 넘는다")
        if self.total > MAX_TOTAL_BYTES:
            raise ExtractionError(f"풀린 크기가 상한({MAX_TOTAL_BYTES}바이트)을 넘는다")


def _safe_member_path(name: str) -> PurePosixPath | None:
    """압축 파일 안의 이름을 안전한 상대 경로로 바꾼다. 밖으로 나가는 이름은 버린다."""
    name = name.replace("\\", "/")
    parts = [p for p in PurePosixPath(name).parts if p not in ("", ".")]
    if not parts or name.startswith("/") or ".." in parts:
        return None
    if any(":" in part for part in parts[:1]):
        return None
    return PurePosixPath(*parts)


def _fold(name: str) -> str:
    """대소문자와 유니코드 정규화를 가리지 않는 파일 시스템에서 같은 이름이 되는 꼴."""
    return unicodedata.normalize("NFC", name).casefold()


def _numbered(name: str, number: int) -> str:
    """확장자를 그대로 둔 채 번호를 붙인 이름. `ho.xml` → `ho~2.xml`, `io` → `io~2`."""
    stem, dot, suffix = name.rpartition(".")
    if not dot or not stem:
        return f"{name}~{number}"
    return f"{stem}~{number}.{suffix}"


def disk_paths(members: list[PurePosixPath]) -> dict[PurePosixPath, PurePosixPath]:
    """압축 파일 안의 이름 → 풀어 둘 상대 경로.

    압축 파일은 한 폴더에 대소문자만 다른 이름(`hO.xml`, `ho.xml`)을 둘 수 있고, 파일과 폴더가
    같은 이름(`io`, `io/…`)을 쓸 수도 있다. 리소스 이름을 줄인 앱에서 흔하다. 대소문자를 가리지
    않는 파일 시스템에 그대로 풀면 한쪽이 다른 쪽을 덮어쓰거나 풀리지 않는다. 그래서 폴더마다
    겹치는 이름에 번호를 붙여 서로 다른 경로로 푼다. 폴더가 먼저, 그다음 이름순으로 원래 이름을
    갖는다. 같은 입력에서는 항상 같은 결과가 나온다.
    """
    # 폴더(압축 파일 안의 경로) → 그 바로 아래의 (이름, 폴더인지).
    children: dict[tuple[str, ...], set[tuple[str, bool]]] = {}
    for member in members:
        parts = member.parts
        for depth, name in enumerate(parts):
            children.setdefault(parts[:depth], set()).add((name, depth < len(parts) - 1))
    chosen: dict[tuple[tuple[str, ...], str, bool], str] = {}
    for parent, entries in children.items():
        taken: set[str] = set()
        for name, is_dir in sorted(entries, key=lambda entry: (not entry[1], entry[0])):
            disk = name
            number = 1
            while _fold(disk) in taken:
                number += 1
                disk = _numbered(name, number)
            taken.add(_fold(disk))
            chosen[(parent, name, is_dir)] = disk
    result = {}
    for member in members:
        parts = member.parts
        last = len(parts) - 1
        result[member] = PurePosixPath(
            *(chosen[(parts[:depth], name, depth < last)] for depth, name in enumerate(parts))
        )
    return result


def _remove(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        for inner in path.rglob("*"):
            if inner.is_dir() and not inner.is_symlink():
                inner.chmod(0o755)
        path.chmod(0o755)
        shutil.rmtree(path)
    else:
        path.parent.chmod(0o755)
        path.unlink()


def _make_room(out_dir: Path, target: Path) -> None:
    """풀 자리를 막는 앞선 실행의 흔적을 치운다.

    폴더가 될 자리에 파일이 있거나 파일이 될 자리에 폴더가 있으면 지운다. 같은 자리의 파일도
    지우고 새로 쓴다. 대소문자를 가리지 않는 파일 시스템에서는 덮어쓰면 앞선 이름의 대소문자가
    그대로 남기 때문이다.
    """
    current = out_dir
    for part in target.relative_to(out_dir).parts[:-1]:
        current = current / part
        if current.is_symlink() or current.is_file():
            _remove(current)
    if target.is_symlink() or target.exists():
        _remove(target)


def _prune(out_dir: Path, keep: set[str]) -> int:
    """이번에 풀지 않은 파일을 지운다. 풀어 두는 이름의 규칙이 바뀌면 앞선 파일이 남는다."""
    removed = 0
    if not out_dir.is_dir():
        return removed
    for path in sorted(out_dir.rglob("*")):
        if path.is_dir() and not path.is_symlink():
            continue
        if _fold(path.relative_to(out_dir).as_posix()) not in keep:
            _remove(path)
            removed += 1
    return removed


def _unpack(
    archive: Path,
    container_path: str,
    out_dir: Path,
    bundle_prefix: str,
    depth: int,
    budget: _Budget,
    found: list[FileEntry],
    skipped: list[str],
) -> None:
    try:
        zf = zipfile.ZipFile(archive)
    except zipfile.BadZipFile as exc:
        skipped.append(f"{container_path}: 압축을 풀 수 없다 ({exc})")
        budget.unopened[container_path] = "압축을 풀 수 없어 안을 보지 못했다"
        return
    with zf:
        infos = sorted((i for i in zf.infolist() if not i.is_dir()), key=lambda i: i.filename)
        safe = {info.filename: _safe_member_path(info.filename) for info in infos}
        placed = disk_paths(sorted({m for m in safe.values() if m is not None}))
        written: set[PurePosixPath] = set()
        for info in infos:
            member = safe[info.filename]
            if member is None:
                skipped.append(f"{container_path}{CONTAINER_SEP}{info.filename}: 위험한 경로")
                continue
            if member in written:
                # 이름이 완전히 같은 항목이 또 있다. 앞의 것을 덮어쓰지 않는다.
                skipped.append(
                    f"{container_path}{CONTAINER_SEP}{info.filename}: 같은 이름의 항목이 "
                    "앞에 있어 풀지 않았다"
                )
                continue
            if info.compress_size and info.file_size / info.compress_size > MAX_RATIO:
                skipped.append(
                    f"{container_path}{CONTAINER_SEP}{info.filename}: 압축률이 비정상적이다"
                )
                continue
            budget.take(info.file_size)
            written.add(member)
            budget.renamed += int(placed[member] != member)
            # 기록의 이름은 압축 파일 안의 이름 그대로 두고, 풀어 둔 경로만 달라진다.
            target = out_dir / placed[member]
            _make_room(out_dir, target)
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
            inner_container = f"{container_path}{CONTAINER_SEP}{member.as_posix()}"
            inner_bundle = f"{bundle_prefix}/{placed[member].as_posix()}"
            _record(
                target, inner_container, inner_bundle, depth, budget, found, skipped, member.name
            )


def _record(
    path: Path,
    container_path: str,
    bundle_path: str,
    depth: int,
    budget: _Budget,
    found: list[FileEntry],
    skipped: list[str],
    name: str | None = None,
) -> None:
    with open(path, "rb") as handle:
        head = handle.read(HEAD_BYTES)
    # 형식은 압축 파일 안의 이름으로 가린다. 풀어 둔 이름은 번호가 붙었을 수 있다.
    file_type = detect(head, name or path.name)
    make_read_only(path)
    found.append(
        FileEntry(
            container_path=container_path,
            bundle_path=bundle_path,
            sha256=sha256_file(path),
            file_type=file_type,
            size=path.stat().st_size,
        )
    )
    if file_type is FileType.ZIP:
        if depth >= MAX_DEPTH:
            skipped.append(f"{container_path}: 중첩이 상한({MAX_DEPTH})을 넘어 풀지 않았다")
            budget.unopened[container_path] = f"중첩이 상한({MAX_DEPTH})을 넘어 풀지 않았다"
            return
        # 중첩된 압축 파일은 옆의 `<이름>.d` 폴더에 푼다.
        nested_dir = path.with_name(path.name + ".d")
        _unpack(
            path,
            container_path,
            nested_dir,
            bundle_path + ".d",
            depth + 1,
            budget,
            found,
            skipped,
        )


# ---------------------------------------------------------------- 인벤토리


def _baseline_scope(entry: FileEntry, unopened: dict[str, str]) -> tuple[Scope, str] | None:
    """대상 후보가 아닌 파일의 분류 (EXT-03). ELF와 아카이브는 대상을 정할 때 분류한다."""
    if entry.file_type in TARGET_TYPES:
        return None
    if entry.container_path in unopened:
        return Scope.UNREVIEWABLE, unopened[entry.container_path]
    if entry.file_type is FileType.ZIP:
        return Scope.EXCLUDED, "압축 파일. 안의 파일을 따로 분류함"
    inner = entry.inner_path
    if inner.startswith("META-INF/") and inner.upper().endswith(_SIGNATURE_SUFFIXES):
        return Scope.EXCLUDED, f"{REASON_NOT_A_TARGET} (서명 파일)"
    if entry.file_type is FileType.DEX:
        return Scope.EXCLUDED, f"{REASON_NOT_A_TARGET} (dex). 호출자 문맥으로만 쓴다"
    return Scope.EXCLUDED, f"{REASON_NOT_A_TARGET} ({entry.file_type})"


def run_inventory(project: Project) -> tuple[InventorySummary, list[str]]:
    """등록된 대상을 모두 풀어 인벤토리를 만든다. 여러 번 실행해도 결과가 같다."""
    targets = project.store.get_meta(META_TARGETS, [])
    if not targets:
        raise ExtractionError("등록된 대상이 없다. 먼저 대상 파일을 추가한다.")
    evidence = project.directory / EVIDENCE_DIR
    found: list[FileEntry] = []
    skipped: list[str] = []
    budget = _Budget()
    for target in sorted(targets, key=lambda t: t["name"]):
        source = project.directory / INPUT_DIR / target["name"]
        if sha256_file(source) != target["sha256"]:
            raise ExtractionError(f"대상 파일이 등록한 뒤에 바뀌었다: {target['name']}")
        with open(source, "rb") as handle:
            file_type = detect(handle.read(HEAD_BYTES), source.name)
        bundle_prefix = f"{RAW_DIR}/{target['name']}"
        if file_type is FileType.ZIP:
            _unpack(
                source,
                target["name"],
                evidence / bundle_prefix,
                bundle_prefix,
                1,
                budget,
                found,
                skipped,
            )
            prefix = bundle_prefix + "/"
            _prune(
                evidence / bundle_prefix,
                {
                    _fold(e.bundle_path[len(prefix) :])
                    for e in found
                    if e.bundle_path.startswith(prefix)
                },
            )
        else:
            # 압축 파일이 아닌 입력(직접 등록한 ELF 따위)은 그대로 한 파일로 다룬다.
            destination = evidence / bundle_prefix / target["name"]
            destination.parent.mkdir(parents=True, exist_ok=True)
            if destination.exists():
                destination.chmod(0o644)
            shutil.copyfile(source, destination)
            _record(
                destination,
                f"{target['name']}{CONTAINER_SEP}{target['name']}",
                f"{bundle_prefix}/{target['name']}",
                1,
                budget,
                found,
                skipped,
            )

    changed = 0
    by_type: dict[str, int] = {}
    renamed = budget.renamed
    with project.store.transaction():
        for entry in found:
            by_type[entry.file_type] = by_type.get(entry.file_type, 0) + 1
            is_new = project.store.record_file(
                entry.container_path,
                entry.sha256,
                entry.file_type,
                entry.bundle_path,
                entry.size,
            )
            changed += int(is_new)
            baseline = _baseline_scope(entry, budget.unopened)
            if baseline is not None and (is_new or _unclassified(project, entry)):
                project.store.set_file_scope(entry.container_path, *baseline)
        project.store.log_event(
            "inventory",
            {
                "files": len(found),
                "new_or_changed": changed,
                "skipped": len(skipped),
                "renamed": renamed,
            },
        )
    return InventorySummary(len(found), changed, dict(sorted(by_type.items())), renamed), skipped


def _unclassified(project: Project, entry: FileEntry) -> bool:
    scope = project.store.scalar(
        "SELECT scope FROM files WHERE container_path = ?", [entry.container_path]
    )
    return scope is None


def load_entries(project: Project) -> list[FileEntry]:
    binaries = {b.container_path: b.id for b in project.store.list_binaries()}
    return [
        FileEntry(
            container_path=row["container_path"],
            bundle_path=row["bundle_path"],
            sha256=row["sha256"],
            file_type=FileType(row["file_type"]),
            size=row["size"],
            scope=row["scope"],
            binary_id=binaries.get(row["container_path"]),
        )
        for row in project.store.list_files()
    ]
