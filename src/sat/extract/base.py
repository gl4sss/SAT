"""추출기의 공통 형식 (NFR-05).

추출기는 유형별로 끼워 넣는다. 추출기는 파일을 읽고 산출물과 검토 단위 초안을 낼 뿐,
ID를 정하거나 상태 저장소를 직접 고치지 않는다. 그것은 파이프라인이 한다.
"""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from pydantic import Field, field_validator, model_validator

from sat.config import Config
from sat.extract.filetypes import FileType
from sat.models.records import (
    CodeKind,
    NativeLocation,
    Record,
    RequestType,
    Scope,
    UnitKind,
    check_relative_path,
)

RAW_DIR = "raw"
EXTRACTED_DIR = "extracted"
CACHE_DIR = ".cache"

# 입력 안의 경로에서 컨테이너 경계를 나타내는 구분자. 직접 등록한 파일은 `이름!/이름`이고,
# 압축 파일 안의 파일은 `base.apk!/lib/arm64-v8a/libfoo.so`의 꼴이다.
CONTAINER_SEP = "!/"


@dataclass(frozen=True)
class FileEntry:
    """인벤토리의 파일 하나."""

    container_path: str
    bundle_path: str
    sha256: str
    file_type: FileType
    size: int
    scope: str | None = None
    # 대상 바이너리로 정해진 파일이면 그 ID이다 (TGT-04).
    binary_id: str | None = None

    @property
    def target(self) -> str:
        return self.container_path.split(CONTAINER_SEP, 1)[0]

    @property
    def inner_path(self) -> str:
        parts = self.container_path.split(CONTAINER_SEP, 1)
        return parts[1] if len(parts) > 1 else ""


class UnitDraft(Record):
    """추출기가 내는 검토 단위 초안. ID와 분류 상태는 파이프라인이 정한다."""

    kind: UnitKind
    code_kind: CodeKind
    bundle_path: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    symbol: str = Field(min_length=1)
    container_path: str = Field(min_length=1)
    line_count: int = Field(ge=1)
    native: NativeLocation | None = None
    byte_offset: int | None = Field(default=None, ge=0)
    # 원문을 얻지 못한 단위는 추출기가 `검토 불가`로 낸다 (EXT-21). 근거를 함께 적는다.
    scope: Scope = Scope.IN_SCOPE
    scope_evidence: str | None = None
    flags: list[str] = Field(default_factory=list)
    indirect_calls: int = Field(default=0, ge=0)

    _relative = field_validator("bundle_path", "container_path")(check_relative_path)

    @model_validator(mode="after")
    def _ordered(self) -> UnitDraft:
        if self.line_end < self.line_start:
            raise ValueError("line_end는 line_start보다 작을 수 없다")
        if self.native is not None and not self.native.complete:
            raise ValueError("네이티브 단위의 위치에 빠진 것이 있다 (부록 A.3)")
        if self.scope not in (Scope.IN_SCOPE, Scope.UNREVIEWABLE):
            raise ValueError("추출기는 검토 대상이나 검토 불가로만 단위를 낸다")
        if self.scope is Scope.UNREVIEWABLE and not self.scope_evidence:
            raise ValueError("검토 불가인 단위에는 근거가 있어야 한다")
        return self


@dataclass(frozen=True)
class Artifact:
    """추출 산출물 하나 (EXT-10)."""

    bundle_path: str
    tool: str
    tool_version: str


@dataclass(frozen=True)
class RequestDraft:
    """추출기가 필요하다고 판단한 사용자 요청."""

    type: RequestType
    reason: str
    todo: str
    options: list[str]
    dedupe_key: str
    error_text: str | None = None
    # 응답이 `해당 항목 면제`일 때 면제되는 검토 단위 (COV-07).
    affected_units: tuple[str, ...] = ()


@dataclass
class ExtractionResult:
    units: list[UnitDraft] = field(default_factory=list)
    # 대상 안 경로 → (분류 상태, 근거). 이 추출기가 분류를 확정한 파일만 담는다.
    file_scopes: dict[str, tuple[Scope, str]] = field(default_factory=dict)
    artifacts: list[Artifact] = field(default_factory=list)
    requests: list[RequestDraft] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ExtractContext:
    project_dir: Path
    evidence_dir: Path
    config: Config
    # 사용자 요청의 중복 방지 키 → 가장 최근의 응답. 추출기가 사용자 확인 여부를 볼 때 쓴다.
    decisions: dict[str, str] = field(default_factory=dict)
    # 오래 걸리는 추출기가 지금 하는 일을 한 줄씩 알리는 곳.
    progress: Callable[[str], None] = lambda _: None

    def local(self, bundle_path: str) -> Path:
        """증적 묶음 기준 상대 경로를 실제 경로로 바꾼다."""
        return self.evidence_dir / check_relative_path(bundle_path)

    @property
    def cache_dir(self) -> Path:
        path = self.project_dir / CACHE_DIR
        path.mkdir(exist_ok=True)
        return path


class Extractor(Protocol):
    name: str

    def select(self, files: list[FileEntry]) -> list[FileEntry]:
        """이 추출기가 맡을 파일을 고른다."""

    def run(self, ctx: ExtractContext, files: list[FileEntry]) -> ExtractionResult:
        """산출물을 만들고 검토 단위 초안을 돌려준다."""


class ExtractionError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def make_read_only(path: Path) -> None:
    """EXT-10: 추출 산출물은 생성 후 변경하지 않는다."""
    mode = stat.S_IMODE(os.stat(path).st_mode)
    os.chmod(path, mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def write_artifact(path: Path, data: bytes) -> None:
    """산출물을 쓰고 읽기 전용으로 만든다. 같은 내용이 이미 있으면 그대로 둔다."""
    if path.exists():
        if path.read_bytes() == data:
            return
        os.chmod(path, 0o644)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    make_read_only(path)


def count_lines(text: str) -> int:
    if not text:
        return 0
    return text.count("\n") + (0 if text.endswith("\n") else 1)
