"""ELF 파일에서 분류에 쓸 정보만 읽는다. 도구 없이 순수 파이썬으로 처리한다."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

_MACHINES = {0x03: "x86", 0x28: "armeabi-v7a", 0x3E: "x86_64", 0xB7: "arm64-v8a"}
_SHT_DYNSYM = 11
_STT_FUNC = 2


@dataclass(frozen=True)
class ElfInfo:
    machine: str
    is_64bit: bool
    exported_functions: tuple[str, ...] = field(default=())

    @property
    def jni_classes(self) -> tuple[str, ...]:
        """`Java_` 내보내기 이름에서 뽑은 Java 클래스 이름들."""
        return tuple(sorted({c for c in map(jni_class, self.exported_functions) if c}))

    @property
    def registers_natives_dynamically(self) -> bool:
        return "JNI_OnLoad" in self.exported_functions


def jni_class(symbol: str) -> str | None:
    """`Java_com_a_B_run` → `com.a.B`. JNI 규칙의 이스케이프(`_1` 등)를 푼다."""
    if not symbol.startswith("Java_"):
        return None
    body = symbol[len("Java_") :].split("__", 1)[0]
    marker = "\x00"
    body = body.replace("_1", marker)
    parts = [part.replace(marker, "_") for part in body.split("_")]
    if len(parts) < 2:
        return None
    return ".".join(parts[:-1])


def read_elf(path: Path) -> ElfInfo | None:
    """ELF가 아니거나 읽을 수 없으면 None을 돌려준다."""
    data = Path(path).read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[5] != 1:  # 리틀 엔디언만 다룬다
        return None
    is_64 = data[4] == 2
    try:
        machine = struct.unpack_from("<H", data, 18)[0]
        if is_64:
            shoff = struct.unpack_from("<Q", data, 0x28)[0]
            shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
        else:
            shoff = struct.unpack_from("<I", data, 0x20)[0]
            shentsize, shnum = struct.unpack_from("<HH", data, 0x2E)
        names: list[str] = []
        for index in range(shnum):
            base = shoff + index * shentsize
            if is_64:
                sh_type = struct.unpack_from("<I", data, base + 4)[0]
                offset, size = struct.unpack_from("<QQ", data, base + 0x18)
                link = struct.unpack_from("<I", data, base + 0x28)[0]
                entsize = struct.unpack_from("<Q", data, base + 0x38)[0]
            else:
                sh_type = struct.unpack_from("<I", data, base + 4)[0]
                offset, size = struct.unpack_from("<II", data, base + 0x10)
                link = struct.unpack_from("<I", data, base + 0x18)[0]
                entsize = struct.unpack_from("<I", data, base + 0x24)[0]
            if sh_type != _SHT_DYNSYM or not entsize:
                continue
            str_base = shoff + link * shentsize
            if is_64:
                str_off, str_size = struct.unpack_from("<QQ", data, str_base + 0x18)
            else:
                str_off, str_size = struct.unpack_from("<II", data, str_base + 0x10)
            strtab = data[str_off : str_off + str_size]
            for pos in range(offset, offset + size, entsize):
                if is_64:
                    name_index, info, _other, shndx = struct.unpack_from("<IBBH", data, pos)
                else:
                    name_index = struct.unpack_from("<I", data, pos)[0]
                    info, _other, shndx = struct.unpack_from("<BBH", data, pos + 12)
                if shndx == 0 or info & 0xF != _STT_FUNC:
                    continue
                end = strtab.find(b"\x00", name_index)
                names.append(strtab[name_index:end].decode("utf-8", errors="replace"))
    except struct.error:
        return ElfInfo(_MACHINES.get(0, "unknown"), is_64)
    return ElfInfo(_MACHINES.get(machine, f"machine-{machine}"), is_64, tuple(sorted(set(names))))
