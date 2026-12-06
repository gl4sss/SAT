"""`ar` 아카이브(정적 라이브러리)의 구성원을 도구 없이 읽는다 (TGT-07).

디컴파일러(IDA)는 아카이브를 주면 묻지 않고 첫 구성원만 연다. 그래서 구성원의 목록을 여기서
만들고, 하나씩 파일로 꺼내 디컴파일러에 준다.

GNU 형식(이름 뒤의 `/`, 긴 이름 표 `//`), BSD 형식(`#1/길이`), 내용 없이 경로만 담은
thin archive를 읽는다. 분석 대상에서 나온 바이트이므로 깨져 있어도 예외로 죽지 않고, 읽은
데까지와 막힌 사유를 돌려준다. 구성원의 이름은 대상이 정한 글자이다. 꺼낼 때의 파일 이름은
부르는 쪽이 정하고, 이 이름을 경로로 쓰지 않는다.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path

MAGIC = b"!<arch>\n"
THIN_MAGIC = b"!<thin>\n"
_HEADER_SIZE = 60
_HEADER_END = b"`\n"
# 구성원이 아닌 것: 심볼 색인. 긴 이름 표(`//`)는 따로 다룬다.
_INDEX_NAMES = {"/", "/SYM64/", "__.SYMDEF", "__.SYMDEF SORTED", "__.SYMDEF_64"}
_MAX_MEMBERS = 1_000_000


@dataclass(frozen=True, slots=True)
class Member:
    index: int  # 구성원의 순서. 0부터이고 색인과 이름 표는 세지 않는다
    name: str
    label: str  # 이름이 겹치면 `이름#순번`. 겹치지 않으면 이름 그대로이다
    offset: int  # 내용이 시작하는 파일 오프셋
    size: int
    stored: bool  # 내용이 아카이브 안에 들어 있는지. thin archive는 False이다


@dataclass(frozen=True)
class ArchiveInfo:
    thin: bool
    members: tuple[Member, ...] = ()
    has_symbol_index: bool = False
    problems: tuple[str, ...] = ()


def _field(header: bytes, start: int, end: int) -> str:
    return header[start:end].decode("utf-8", errors="replace").rstrip(" ")


def parse_archive(data: bytes) -> ArchiveInfo | None:
    """`ar` 아카이브가 아니면 None을 돌려준다."""
    if data[:8] not in (MAGIC, THIN_MAGIC):
        return None
    thin = data[:8] == THIN_MAGIC
    problems: list[str] = []
    found: list[tuple[str, int, int, bool]] = []
    long_names = b""
    has_index = False
    offset = 8
    while offset < len(data):
        if len(found) >= _MAX_MEMBERS:
            problems.append(f"구성원이 {_MAX_MEMBERS:,}개를 넘어 그 뒤는 읽지 않았다")
            break
        header = data[offset : offset + _HEADER_SIZE]
        if len(header) < _HEADER_SIZE:
            if header.strip(b"\n"):
                problems.append(f"오프셋 {offset}: 구성원의 머리가 잘려 있다")
            break
        if header[58:60] != _HEADER_END:
            problems.append(f"오프셋 {offset}: 구성원의 머리가 아니다. 그 뒤는 읽지 않았다")
            break
        try:
            size = int(_field(header, 48, 58))
            if size < 0:
                raise ValueError
        except ValueError:
            problems.append(f"오프셋 {offset}: 구성원의 크기를 읽을 수 없다. 그 뒤는 읽지 않았다")
            break
        raw_name = _field(header, 0, 16)
        body = offset + _HEADER_SIZE
        special = raw_name == "//" or raw_name in _INDEX_NAMES
        stored = special or not thin
        if stored and body + size > len(data):
            problems.append(f"오프셋 {offset}: 구성원 `{raw_name}`의 내용이 잘려 있다")
            size = max(len(data) - body, 0)
        content_at, content_size = body, size
        if raw_name == "//":
            long_names = data[body : body + size]
        elif raw_name in _INDEX_NAMES:
            has_index = True
        else:
            name = raw_name
            if raw_name.startswith("#1/"):  # BSD: 이름이 내용의 앞에 들어 있다
                try:
                    length = int(raw_name[3:])
                except ValueError:
                    length = -1
                if 0 <= length <= size:
                    name = data[body : body + length].rstrip(b"\x00").decode("utf-8", "replace")
                    content_at, content_size = body + length, size - length
                else:
                    problems.append(f"오프셋 {offset}: 이름의 길이를 읽을 수 없다")
            elif raw_name.startswith("/") and raw_name[1:].isdigit():  # GNU: 긴 이름 표의 위치
                at = int(raw_name[1:])
                end = long_names.find(b"\n", at)
                entry = long_names[at : end if end >= 0 else len(long_names)]
                if at >= len(long_names) or not entry:
                    problems.append(f"오프셋 {offset}: 긴 이름 표에 `{raw_name}`이 없다")
                else:
                    name = entry.rstrip(b"\x00").decode("utf-8", "replace").removesuffix("/")
            elif raw_name.endswith("/"):
                name = raw_name[:-1]
            if name in _INDEX_NAMES:
                has_index = True
            else:
                found.append((name, content_at, content_size, stored))
        offset = body + (size if stored else 0)
        offset += offset & 1  # 구성원은 짝수 오프셋에서 시작한다
    seen = Counter(name for name, *_ in found)
    order: Counter[str] = Counter()
    members = []
    for index, (name, at, size, stored) in enumerate(found):
        order[name] += 1
        label = f"{name}#{order[name]}" if seen[name] > 1 else name
        members.append(Member(index, name, label, at, size, stored))
    return ArchiveInfo(thin, tuple(members), has_index, tuple(problems))


def read_archive(path: Path) -> ArchiveInfo | None:
    """`ar` 아카이브가 아니면 None을 돌려준다."""
    return parse_archive(Path(path).read_bytes())


def member_bytes(path: Path, member: Member) -> bytes:
    """구성원의 내용. 내용이 아카이브 안에 없으면(thin archive) 오류이다."""
    if not member.stored:
        raise ValueError(f"구성원 `{member.label}`의 내용이 아카이브 안에 없다")
    with Path(path).open("rb") as handle:
        handle.seek(member.offset)
        data = handle.read(member.size)
    if len(data) != member.size:
        raise ValueError(f"구성원 `{member.label}`의 내용이 잘려 있다")
    return data


def write_member(path: Path, member: Member, destination: Path) -> Path:
    """구성원을 `destination`에 쓴다. 파일 이름은 부르는 쪽이 정한다."""
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(member_bytes(path, member))
    return destination
