"""`ar` 아카이브 읽기 (T1-01: TGT-07의 구성원 목록까지)."""

from __future__ import annotations

import pytest

from elfbuild import ar_member
from helpers import make_elf
from sat.extract.archive import (
    MAGIC,
    THIN_MAGIC,
    member_bytes,
    parse_archive,
    read_archive,
    write_member,
)
from sat.extract.elf import parse_elf

OBJECT = make_elf(["run"])
# 크기 칸(48 ~ 57번째 바이트)에 숫자가 아닌 것이 든 구성원.
BAD_SIZE = ar_member(b"b.o/", OBJECT)[:48] + b"zz".ljust(10) + b"`\n" + OBJECT
ODD = b"odd"  # 길이가 홀수인 내용. 뒤에 채움 바이트가 붙는다


def labels(info) -> list[str]:
    return [member.label for member in info.members]


def test_non_archive_is_not_read(tmp_path):
    assert parse_archive(b"") is None
    assert parse_archive(OBJECT) is None
    path = tmp_path / "x.a"
    path.write_bytes(b"!<arch>")
    assert read_archive(path) is None


def test_empty_archive_has_no_members():
    info = parse_archive(MAGIC)
    assert info.members == ()
    assert not info.thin
    assert info.problems == ()


def test_gnu_members_with_short_and_long_names(tmp_path):
    names = b"a_very_long_member_name.o/\nanother_quite_long_name.o/\n"
    data = (
        MAGIC
        + ar_member(b"/", b"\x00\x00\x00\x00")
        + ar_member(b"//", names)
        + ar_member(b"short.o/", OBJECT)
        + ar_member(b"/0", ODD)
        + ar_member(b"/27", OBJECT)
    )
    info = parse_archive(data)
    assert info.problems == ()
    assert info.has_symbol_index
    assert labels(info) == ["short.o", "a_very_long_member_name.o", "another_quite_long_name.o"]
    assert [m.index for m in info.members] == [0, 1, 2]
    path = tmp_path / "lib.a"
    path.write_bytes(data)
    assert member_bytes(path, info.members[0]) == OBJECT
    assert member_bytes(path, info.members[1]) == ODD  # 채움 바이트는 내용이 아니다
    assert parse_elf(member_bytes(path, info.members[2])).exported_functions == ("run",)


def test_bsd_members_carry_their_names_in_the_content(tmp_path):
    name = b"long name with spaces.o\x00"
    data = (
        MAGIC
        + ar_member(b"__.SYMDEF SORTED", b"\x00" * 8)
        + ar_member(b"#1/%d" % len(name), name + OBJECT)
        + ar_member(b"plain.o", ODD)
    )
    info = parse_archive(data)
    assert info.problems == ()
    assert info.has_symbol_index
    assert labels(info) == ["long name with spaces.o", "plain.o"]
    path = tmp_path / "lib.a"
    path.write_bytes(data)
    assert member_bytes(path, info.members[0]) == OBJECT


def test_members_with_the_same_name_are_told_apart_by_order(tmp_path):
    data = MAGIC + ar_member(b"a.o/", b"11") + ar_member(b"b.o/", b"22") + ar_member(b"a.o/", b"33")
    info = parse_archive(data)
    assert labels(info) == ["a.o#1", "b.o", "a.o#2"]
    assert [m.name for m in info.members] == ["a.o", "b.o", "a.o"]
    path = tmp_path / "lib.a"
    path.write_bytes(data)
    assert [member_bytes(path, m) for m in info.members] == [b"11", b"22", b"33"]


def test_thin_archive_lists_members_but_holds_no_content(tmp_path):
    names = b"../build/obj/first_object.o/\nsecond_object_name.o/\n"
    data = (
        THIN_MAGIC
        + ar_member(b"//", names)
        + ar_member(b"/0", b"", size=4096)  # 크기는 밖에 있는 파일의 것이다. 내용은 없다
        + ar_member(b"/29", b"", size=123)
    )
    info = parse_archive(data)
    assert info.thin
    assert info.problems == ()
    assert labels(info) == ["../build/obj/first_object.o", "second_object_name.o"]
    assert [m.stored for m in info.members] == [False, False]
    path = tmp_path / "thin.a"
    path.write_bytes(data)
    with pytest.raises(ValueError, match="아카이브 안에 없다"):
        member_bytes(path, info.members[0])


def test_write_member_uses_the_name_the_caller_gives(tmp_path):
    data = (
        MAGIC
        + ar_member(b"/", b"")
        + ar_member(b"//", b"../../etc/evil.o/\n")
        + ar_member(b"/0", OBJECT)
    )
    info = parse_archive(data)
    assert labels(info) == ["../../etc/evil.o"]  # 이름은 대상이 정한 글자이다. 경로로 쓰지 않는다
    path = tmp_path / "lib.a"
    path.write_bytes(data)
    out = write_member(path, info.members[0], tmp_path / "out" / "member-0000.o")
    assert out == tmp_path / "out" / "member-0000.o"
    assert out.read_bytes() == OBJECT
    assert sorted(p.name for p in tmp_path.rglob("*") if p.is_file()) == ["lib.a", "member-0000.o"]


@pytest.mark.parametrize(
    ("tail", "problem"),
    [
        (ar_member(b"b.o/", OBJECT)[:30], "머리가 잘려"),
        (ar_member(b"b.o/", OBJECT)[:100], "내용이 잘려"),
        (b"x" * 60, "머리가 아니다"),
        (BAD_SIZE, "크기를 읽을 수 없다"),
        (ar_member(b"/999", OBJECT), "긴 이름 표에"),
    ],
)
def test_broken_archive_keeps_what_was_read(tail, problem):
    info = parse_archive(MAGIC + ar_member(b"a.o/", OBJECT) + tail)
    assert labels(info)[0] == "a.o"
    assert any(problem in text for text in info.problems), info.problems


def test_every_truncation_is_read_without_an_exception():
    data = (
        MAGIC
        + ar_member(b"//", b"a_very_long_member_name.o/\n")
        + ar_member(b"/0", ODD)
        + ar_member(b"#1/4", b"n.o\x00" + OBJECT)
    )
    assert len(parse_archive(data).members) == 2
    for length in range(len(data)):
        info = parse_archive(data[:length])
        assert info is None or len(info.members) <= 2
