"""내용으로 파일 유형을 판별한다 (EXT-02).

확장자는 믿지 않는다. 이진 형식은 앞머리의 표지로 판별하고, 텍스트일 때만
이름을 참고해 텍스트 안에서의 종류(스크립트, 설정 등)를 가린다.
"""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import PurePosixPath


class FileType(StrEnum):
    DEX = "dex"
    ELF = "elf"
    MACHO = "macho"
    ZIP = "zip"
    BINARY_XML = "binary_xml"
    BINARY_PLIST = "binary_plist"
    RESOURCE_TABLE = "resource_table"
    HERMES = "hermes_bytecode"
    IL2CPP_METADATA = "il2cpp_metadata"
    IL2CPP_SYMBOLS = "il2cpp_symbols"
    UNITY_BUNDLE = "unity_bundle"
    DOTNET_ASSEMBLY = "dotnet_assembly"
    JAVA_CLASS = "java_class"
    SQLITE = "sqlite"
    GZIP = "gzip"
    PNG = "png"
    JPEG = "jpeg"
    GIF = "gif"
    WEBP = "webp"
    FONT = "font"
    AUDIO = "audio"
    VIDEO = "video"
    PDF = "pdf"
    XML = "xml"
    JSON = "json"
    HTML = "html"
    JAVASCRIPT = "javascript"
    PROPERTIES = "properties"
    TEXT = "text"
    EMPTY = "empty"
    UNKNOWN = "unknown"


# 코드도 설정도 아닌 것이 형식에서 분명한 유형. 인벤토리 단계에서 바로 제외한다.
NON_CODE_TYPES = frozenset(
    {
        FileType.PNG,
        FileType.JPEG,
        FileType.GIF,
        FileType.WEBP,
        FileType.FONT,
        FileType.AUDIO,
        FileType.VIDEO,
        FileType.PDF,
        FileType.EMPTY,
    }
)

_MAGIC: list[tuple[bytes, FileType]] = [
    (b"dex\n", FileType.DEX),
    (b"\x7fELF", FileType.ELF),
    (b"\xcf\xfa\xed\xfe", FileType.MACHO),
    (b"\xce\xfa\xed\xfe", FileType.MACHO),
    (b"\xfe\xed\xfa\xcf", FileType.MACHO),
    (b"\xfe\xed\xfa\xce", FileType.MACHO),
    (b"PK\x03\x04", FileType.ZIP),
    (b"PK\x05\x06", FileType.ZIP),
    (b"\x03\x00\x08\x00", FileType.BINARY_XML),
    (b"bplist0", FileType.BINARY_PLIST),
    (b"\x02\x00\x0c\x00", FileType.RESOURCE_TABLE),
    (b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f", FileType.HERMES),
    (b"\xaf\x1b\xb1\xfa", FileType.IL2CPP_METADATA),
    (b"UnityFS", FileType.UNITY_BUNDLE),
    (b"UnityWeb", FileType.UNITY_BUNDLE),
    (b"UnityRaw", FileType.UNITY_BUNDLE),
    (b"SQLite format 3\x00", FileType.SQLITE),
    (b"\x1f\x8b", FileType.GZIP),
    (b"\x89PNG\r\n\x1a\n", FileType.PNG),
    (b"\xff\xd8\xff", FileType.JPEG),
    (b"GIF87a", FileType.GIF),
    (b"GIF89a", FileType.GIF),
    (b"OTTO", FileType.FONT),
    (b"\x00\x01\x00\x00\x00", FileType.FONT),
    (b"wOFF", FileType.FONT),
    (b"wOF2", FileType.FONT),
    (b"OggS", FileType.AUDIO),
    (b"ID3", FileType.AUDIO),
    (b"fLaC", FileType.AUDIO),
    (b"%PDF-", FileType.PDF),
]

_SCRIPT_SUFFIXES = {".js", ".mjs", ".cjs", ".jsx", ".bundle", ".jsbundle"}
_PROPERTIES_SUFFIXES = {".properties", ".ini", ".cfg", ".conf", ".yml", ".yaml", ".toml"}


def _looks_like_text(head: bytes) -> bool:
    if b"\x00" in head:
        return False
    try:
        head.decode("utf-8")
    except UnicodeDecodeError as exc:
        # 잘린 다중 바이트 문자 때문에 끝에서만 실패한 것은 텍스트로 본다.
        if exc.start < len(head) - 4:
            return False
    control = sum(1 for b in head if b < 9 or 13 < b < 32)
    return control <= len(head) // 100


def _text_type(head: bytes, name: str) -> FileType:
    text = head.decode("utf-8", errors="replace").lstrip("﻿ \t\r\n")
    lowered = text[:200].lower()
    if text[:1] == "{" and '"ScriptMethod"' in text:
        # 사용자가 공급한 IL2CPP 심볼 표 (함수 주소와 이름의 목록).
        return FileType.IL2CPP_SYMBOLS
    suffix = PurePosixPath(name).suffix.lower()
    if lowered.startswith("<!doctype html") or lowered.startswith("<html"):
        return FileType.HTML
    if text.startswith("<?xml") or (text.startswith("<") and suffix != ".html"):
        return FileType.HTML if suffix in {".html", ".htm"} else FileType.XML
    if suffix in _SCRIPT_SUFFIXES:
        return FileType.JAVASCRIPT
    if text[:1] in "{[":
        try:
            json.loads(text)
            return FileType.JSON
        except ValueError:
            if suffix == ".json":
                return FileType.JSON
    if suffix in _PROPERTIES_SUFFIXES:
        return FileType.PROPERTIES
    return FileType.TEXT


def detect(head: bytes, name: str = "") -> FileType:
    """파일의 앞부분(수 KB)과 이름으로 유형을 판별한다."""
    if not head:
        return FileType.EMPTY
    for magic, file_type in _MAGIC:
        if head.startswith(magic):
            return file_type
    if head[:4] == b"RIFF" and len(head) >= 12:
        kind = head[8:12]
        if kind == b"WEBP":
            return FileType.WEBP
        if kind == b"WAVE":
            return FileType.AUDIO
        if kind == b"AVI ":
            return FileType.VIDEO
    if head[4:8] == b"ftyp":
        return FileType.VIDEO
    if head[:4] == b"\xca\xfe\xba\xbe":
        # Java 클래스와 Mach-O 범용 바이너리가 같은 표지를 쓴다. 뒤의 수로 가린다.
        count = int.from_bytes(head[4:8], "big")
        return FileType.MACHO if 0 < count < 20 else FileType.JAVA_CLASS
    if head[:2] == b"MZ" and b"PE\x00\x00" in head[:1024]:
        return FileType.DOTNET_ASSEMBLY
    if _looks_like_text(head):
        return _text_type(head, name)
    return FileType.UNKNOWN
