"""T1-02, T1-03, T1-04의 단위 분할 (EXT-04, EXT-12, EXT-15, COV-01)."""

from __future__ import annotations

import pytest

from sat.extract.android_config import effective_exported, read_sdk_versions
from sat.extract.dex import (
    ClassIndex,
    build_class_units,
    find_smali_methods,
    jadx_version,
    method_signature,
    parse_index,
)
from sat.models.records import CodeKind, UnitKind

# ---------------------------------------------------------------- DEX (T1-03)

JAVA_SOURCE = """\
package a;

/* JADX INFO: loaded from: classes.dex */
public class Box {
    private int size;

    @Override // java.lang.Object
    public String toString() {
        return "Box" + this.size;
    }

    public int grow(int by) {
        throw new UnsupportedOperationException("Method not decompiled: a.Box.grow(I)I");
    }

    public native int peek();
}
"""

BOX_INDEX = ClassIndex(
    raw_name="a.Box",
    file="a/Box.java",
    input="raw/app.apk/classes.dex",
    lines=17,
    members=[
        {"t": "f", "id": "a.Box.size:I", "line": 5},
        {"t": "m", "id": "a.Box.toString()Ljava/lang/String;", "def": 8, "end": 10},
        {"t": "m", "id": "a.Box.grow(I)I", "def": 12, "end": 14},
        {"t": "m", "id": "a.Box.peek()I", "def": 16, "end": 16, "nocode": True},
        {"t": "c", "id": "a.Box", "def": 4, "end": 17},
    ],
)


def build():
    return build_class_units(
        BOX_INDEX, JAVA_SOURCE, "extracted/java/app.apk/a/Box.java", "app.apk!/classes.dex"
    )


def test_method_unit_keeps_its_original_identifier_and_annotations():
    """EXT-12: 안정 식별자는 원래의 클래스·메서드 이름과 디스크립터이다."""
    built = build()
    (method,) = [u for u in built.units if u.kind is UnitKind.METHOD]
    assert method.symbol == "a.Box.toString()Ljava/lang/String;"
    assert (method.line_start, method.line_end) == (7, 10)  # 선언 위의 @Override를 포함한다
    assert method.code_kind is CodeKind.JAVA
    assert method.container_path == "app.apk!/classes.dex"


def test_failed_method_is_reported_instead_of_reviewed_as_java():
    """EXT-04: 디컴파일에 실패한 메서드는 저수준 표현으로 대체할 대상이다."""
    built = build()
    assert built.failed_methods == ["a.Box.grow(I)I"]
    assert "a.Box.grow(I)I" not in [u.symbol for u in built.units]
    # smali를 얻지 못했을 때 대신 쓸 Java 단위가 준비되어 있다. 코드가 빠지지 않게 한다.
    fallback = built.failed["a.Box.grow(I)I"]
    assert (fallback.line_start, fallback.line_end) == (12, 14)


def test_class_unit_takes_every_line_no_method_took():
    """COV-01: 필드와 초기화 블록은 별도 단위이고, 파일의 모든 줄이 어느 단위엔가 속한다."""
    built = build()
    (cls,) = [u for u in built.units if u.kind is UnitKind.CLASS_MEMBERS]
    assert cls.symbol == "a.Box"
    assert (cls.line_start, cls.line_end) == (1, 17)
    failed_lines = 3  # grow의 12 ~ 14행은 smali 단위가 맡는다
    total = sum(u.line_count for u in built.units) + failed_lines
    assert total == 17
    assert cls.line_count == 17 - 4 - failed_lines


def test_bodyless_methods_are_not_units_of_their_own():
    assert "a.Box.peek()I" not in [u.symbol for u in build().units]


def test_class_without_a_span_in_the_index_still_gets_a_unit():
    """색인에 클래스의 범위가 빠져도 파일의 줄이 단위 없이 남지 않는다."""
    index = ClassIndex(
        raw_name="a.Box",
        file="a/Box.java",
        lines=17,
        members=[m for m in BOX_INDEX.members if m["t"] != "c"],
    )
    built = build_class_units(index, JAVA_SOURCE, "extracted/java/x/a/Box.java", "x!/classes.dex")
    (cls,) = [u for u in built.units if u.kind is UnitKind.CLASS_MEMBERS]
    assert (cls.symbol, cls.line_start, cls.line_end) == ("a.Box", 1, 17)


def test_index_lines_are_parsed_including_whole_class_failures():
    text = (
        '{"class":"a.Box","file":"a/Box.java","input":"raw/x/classes.dex","lines":3,'
        '"unclosed":0,"members":[]}\n'
        '{"class":"a.Bad","error":"java.lang.RuntimeException: boom"}\n'
    )
    ok, bad = parse_index(text)
    assert (ok.raw_name, ok.file, ok.error) == ("a.Box", "a/Box.java", None)
    assert (bad.raw_name, bad.file) == ("a.Bad", None)
    assert bad.error == "java.lang.RuntimeException: boom"


SMALI = """\
.class public La/Box;
.super Ljava/lang/Object;

.method public constructor <init>()V
    return-void
.end method

.method public grow(I)I
    .registers 3
    add-int/lit8 v0, p1, 0x1
    return v0
.end method
"""


def test_smali_method_is_located_by_name_and_descriptor():
    ranges = find_smali_methods(SMALI)
    assert ranges == {"<init>()V": (4, 6), "grow(I)I": (8, 12)}
    assert method_signature("a.Box.grow(I)I", "a.Box") == "grow(I)I"


def test_jadx_version_comes_from_the_jar_name(tmp_path):
    assert jadx_version(tmp_path / "jadx-1.5.6-all.jar") == "1.5.6"


# ---------------------------------------------------------------- 매니페스트 (T1-02)


@pytest.mark.parametrize(
    ("kind", "explicit", "has_filter", "target_sdk", "expected"),
    [
        ("activity", True, False, 34, True),
        ("activity", False, True, 34, False),  # 명시된 값이 먼저이다
        ("activity", None, True, 30, True),  # 값이 없으면 인텐트 필터가 있을 때 공개
        ("service", None, False, 30, False),
        ("provider", None, False, 34, False),
        ("provider", None, False, 16, True),  # 오래된 대상 버전의 기본값
        ("provider", True, False, 34, True),
    ],
)
def test_effective_exported(kind, explicit, has_filter, target_sdk, expected):
    assert effective_exported(kind, explicit, has_filter, target_sdk) is expected


def test_sdk_versions_are_read_from_the_apktool_file():
    text = "sdkInfo:\n  minSdkVersion: 24\n  targetSdkVersion: '36'\nversion: 3.0.3\n"
    assert read_sdk_versions(text) == (24, 36)
    assert read_sdk_versions("version: 3.0.3\n") == (None, None)


def test_dex_class_count_reads_the_headers(tmp_path):
    """진행률의 분모. 머리말이 DEX가 아니거나 짧은 파일은 세지 않는다."""
    import struct

    from sat.extract.dex import DEX_CLASS_DEFS_OFFSET, DEX_HEADER_SIZE, dex_class_count

    def dex(classes: int) -> bytes:
        head = bytearray(b"dex\n035\x00" + b"\x00" * (DEX_HEADER_SIZE - 8))
        struct.pack_into("<I", head, DEX_CLASS_DEFS_OFFSET, classes)
        return bytes(head)

    (tmp_path / "a.dex").write_bytes(dex(1200))
    (tmp_path / "b.dex").write_bytes(dex(34))
    (tmp_path / "short.dex").write_bytes(b"dex\n035")
    (tmp_path / "other.bin").write_bytes(b"\x00" * DEX_HEADER_SIZE)
    paths = [str(tmp_path / name) for name in ("a.dex", "b.dex", "short.dex", "other.bin", "no")]
    assert dex_class_count(paths) == 1234


def test_helper_reports_while_it_runs(tmp_path, monkeypatch):
    """보조 프로그램이 도는 동안 일정한 간격으로 진행을 알린다."""
    import sys

    from sat.extract import dex as dex_module

    script = tmp_path / "slow.py"
    script.write_text("import time\ntime.sleep(0.5)\nprint('classes=1 failed=0')\n")
    real = dex_module.subprocess.Popen
    monkeypatch.setattr(
        dex_module.subprocess,
        "Popen",
        lambda command, **kwargs: real([sys.executable, str(script)], **kwargs),
    )
    ticks: list[int] = []
    out = dex_module._run_helper(
        tmp_path, tmp_path / "jadx.jar", "1g", [], tick=lambda: ticks.append(1), interval=0.1
    )
    assert out.strip() == "classes=1 failed=0" and len(ticks) >= 2
