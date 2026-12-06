"""대상 바이너리를 정한다 (TGT-04 ~ TGT-06, TGT-08, TGT-10 ~ TGT-12, EXT-09, EXT-20).

사용자가 하나씩 직접 등록한 ELF 파일은 묻지 않고 대상 바이너리로 삼는다. ELF 머리와 보호
기법을 기계적으로 읽어 대상 바이너리 레코드에 적는다. 지원하지 않는 아키텍처, 내용이 같은
파일, 패킹의 징후가 있는 파일은 사유와 함께 뺀다.

**아직 만들지 않은 것이다.** 압축 파일(APK)과 폴더 안에서 후보를 골라 대상으로 삼는 것
(TGT-02 ~ TGT-04), 같은 이름의 다른 아키텍처를 가리는 것(TGT-08의 `ABI 중복`), 정적
라이브러리의 구성원을 대상으로 삼는 것(TGT-07)이다. 그런 파일은 조용히 넘기지 않고 사유를
적어 빼며 그 수를 요약에 남긴다.
"""

from __future__ import annotations

import fnmatch
import math
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from sat.extract.base import CONTAINER_SEP, FileEntry, RequestDraft
from sat.extract.elf import ElfInfo, ElfKind, read_elf
from sat.extract.filetypes import FileType
from sat.extract.protections import read_protections
from sat.models.records import (
    Binary,
    ExclusionReason,
    ProtectionRecord,
    RequestType,
    Scope,
)
from sat.project import EVIDENCE_DIR, Project
from sat.userreq.requests import OPTION_EXEMPT, OPTION_PROCEED, OPTION_SUPPLIED

META_TARGET_COUNTS = "target_counts"

# 후보 하나의 결과. 요약과 보고서에서 수를 센다.
STATE_TARGET = "대상"
STATE_DUPLICATE = "중복"
STATE_UNSUPPORTED = "검토 불가: 지원하지 않는 아키텍처"
STATE_UNREADABLE = "검토 불가: ELF를 읽을 수 없음"
STATE_PACKED = "미확보: 패킹의 징후"
STATE_NOT_SELECTED = "대상으로 고르지 않음"
STATE_ARCHIVE = "검토 불가: 정적 라이브러리 (미구현)"

REASON_NOT_SELECTED = (
    f"{STATE_NOT_SELECTED}: 압축 파일 안의 후보를 골라 대상으로 삼는 기능을 아직 만들지 않았다. "
    "검토하려면 파일을 꺼내 직접 등록한다"
)
REASON_ARCHIVE = (
    "정적 라이브러리(`ar` 아카이브)의 구성원을 대상으로 삼는 기능을 아직 만들지 않았다. "
    "검토하려면 구성원 오브젝트를 꺼내 직접 등록한다"
)

# 알려진 패커가 넣는 네이티브 라이브러리의 이름 (EXT-09). 완전한 목록이 아니다.
PACKER_LIBRARIES: tuple[tuple[str, str], ...] = (
    ("libjiagu*.so", "Qihoo 360 Jiagu"),
    ("libprotectClass*.so", "Qihoo 360 Jiagu"),
    ("libDexHelper*.so", "SecNeo (Bangcle)"),
    ("libsecexe.so", "SecNeo (Bangcle)"),
    ("libsecmain.so", "SecNeo (Bangcle)"),
    ("libshell*.so", "Tencent Legu"),
    ("libtup.so", "Tencent Legu"),
    ("libexec.so", "iJiami"),
    ("libexecmain.so", "iJiami"),
    ("libbaiduprotect*.so", "Baidu Protect"),
    ("libnesec.so", "NetEase Yidun"),
    ("libmobisec.so", "Alibaba"),
    ("libchaosvmp.so", "Nagain"),
    ("libdexprotector*.so", "DexProtector"),
    ("libcovault*.so", "AppSealing"),
)

_PT_LOAD, _PF_X, _PF_W = 1, 1, 2
_PAGE = 4096
ENTROPY_SAMPLE_BYTES = 256 * 1024
# 실행 세그먼트의 바이트가 이보다 고르게 퍼져 있으면 압축되었거나 암호화된 것으로 본다. 보통의
# 기계어는 5 ~ 7 사이이고, 압축되거나 암호화된 내용은 8에 가깝다.
PACKED_ENTROPY = 7.5
_UPX_MARK = b"UPX!"


def entropy(data: bytes) -> float:
    """바이트 분포의 엔트로피(0 ~ 8). 암호화되거나 압축된 내용은 8에 가깝다."""
    if not data:
        return 0.0
    total = len(data)
    return -sum(n / total * math.log2(n / total) for n in Counter(data).values())


def packer_library(name: str) -> str | None:
    """파일 이름이 알려진 패커의 라이브러리이면 그 패커의 이름을 돌려준다."""
    for pattern, label in PACKER_LIBRARIES:
        if fnmatch.fnmatchcase(name, pattern):
            return label
    return None


def packer_signs(info: ElfInfo, path: Path, name: str) -> list[str]:
    """패킹되었거나 암호화된 바이너리의 징후 (TGT-12). 없으면 빈 목록이다.

    징후일 뿐이다. 잘못 짚었으면 사용자가 요청에서 `진행`을 골라 대상으로 되돌린다.
    """
    signs = []
    label = packer_library(name)
    if label is not None:
        signs.append(f"알려진 패커의 라이브러리 이름이다 ({label})")
    size = path.stat().st_size
    with open(path, "rb") as handle:
        head = handle.read(_PAGE)
        handle.seek(max(size - _PAGE, 0))
        tail = handle.read(_PAGE)
        if _UPX_MARK in head or _UPX_MARK in tail:
            signs.append("UPX의 표지(`UPX!`)가 있다")
        if info.kind in (ElfKind.RELOCATABLE, ElfKind.KERNEL_MODULE):
            return signs
        for segment in info.segments:
            if segment.type != _PT_LOAD or not segment.flags & _PF_X:
                continue
            where = f"{segment.vaddr:#x} ~ {segment.vaddr + segment.memsz:#x}"
            missing = segment.memsz - segment.filesz
            if (
                segment.memsz
                and (segment.filesz == 0 or missing >= _PAGE)
                and (segment.filesz == 0 or not segment.flags & _PF_W)
            ):
                signs.append(
                    f"실행 세그먼트({where})의 본문이 파일에 없다 "
                    f"(메모리 {segment.memsz:,}바이트, 파일 {segment.filesz:,}바이트)"
                )
            if segment.filesz >= _PAGE:
                handle.seek(segment.offset)
                value = entropy(handle.read(min(segment.filesz, ENTROPY_SAMPLE_BYTES)))
                if value >= PACKED_ENTROPY:
                    signs.append(
                        f"실행 세그먼트({where})의 내용이 압축되었거나 암호화된 것으로 보인다 "
                        f"(엔트로피 {value:.2f})"
                    )
    return signs


def describe(info: ElfInfo) -> str:
    """후보 하나를 한 줄로: 형식, 아키텍처, 워드 크기, 바이트 순서, 심볼 유무."""
    order = "빅 엔디언" if info.big_endian else "리틀 엔디언"
    symbols = "심볼 지워짐" if info.stripped else "심볼 있음"
    return f"{info.kind.value}, {info.machine} {info.bits}비트 {order}, {symbols}"


def _symbol_source(info: ElfInfo) -> str:
    if info.static_symbols:
        return "정적 심볼 표" + (", 디버그 정보" if info.has_debug_info else "")
    if info.dynamic_symbols:
        return "동적 심볼 표만 (정적 심볼은 지워졌다)"
    return "없음"


def _module_info(info: ElfInfo) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = {}
    for key, value in info.modinfo or ():
        grouped.setdefault(key, []).append(value)
    return grouped


def build_binary(binary_id: str, entry: FileEntry, info: ElfInfo, problems: list[str]) -> Binary:
    return Binary(
        id=binary_id,
        container_path=entry.container_path,
        name=entry.container_path.rsplit("/", 1)[-1],
        sha256=entry.sha256,
        size=entry.size,
        format=info.kind.value,
        format_basis=info.kind_basis,
        machine=info.machine,
        bits=info.bits,
        big_endian=info.big_endian,
        build_id=info.build_id,
        soname=info.soname,
        needed=list(info.needed),
        search_paths=list(info.search_paths),
        stripped=info.stripped,
        has_debug_info=info.has_debug_info,
        symbol_source=_symbol_source(info),
        exported_functions=len(info.exported_functions),
        imported_symbols=len(info.imported_symbols),
        protections=[
            ProtectionRecord(key=p.key, label=p.label, state=p.state.value, detail=p.detail)
            for p in read_protections(info)
        ],
        module_info=_module_info(info),
        problems=[*info.problems, *problems],
    )


@dataclass
class TargetSummary:
    binaries: int = 0
    added: int = 0
    # 후보의 결과별 수. 대상이 된 것과 빠진 것을 모두 센다.
    counts: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    requests: list[RequestDraft] = field(default_factory=list)


def _is_direct(entry: FileEntry) -> bool:
    """사용자가 하나씩 직접 등록한 파일인지. 압축 파일 안에서 나온 것은 아니다."""
    return entry.container_path == f"{entry.target}{CONTAINER_SEP}{entry.target}"


def _packed_request(entry: FileEntry, signs: list[str], key: str) -> RequestDraft:
    listing = "\n".join(f"  - {sign}" for sign in signs)
    return RequestDraft(
        type=RequestType.MATERIAL,
        reason=(
            f"`{entry.target}`에 패킹되었거나 암호화된 바이너리의 징후가 있다. 그대로 "
            f"디컴파일하면 실제 코드가 아니라 푸는 코드만 보게 된다.\n{listing}"
        ),
        todo=(
            f"풀린 원본을 `sat add <프로젝트> <파일>`로 넣은 뒤 `{OPTION_SUPPLIED}`을 고른다. "
            f"징후를 잘못 짚은 것이면 `{OPTION_PROCEED}`을 골라 이 파일을 그대로 대상으로 삼는다. "
            f"검토하지 않으려면 `{OPTION_EXEMPT}`를 고른다. 고른 뒤 추출을 다시 실행한다."
        ),
        options=[OPTION_SUPPLIED, OPTION_PROCEED, OPTION_EXEMPT],
        dedupe_key=key,
    )


def _unsupported_request(entry: FileEntry, info: ElfInfo, key: str) -> RequestDraft:
    return RequestDraft(
        type=RequestType.TOOL,
        reason=(
            f"`{entry.target}`의 아키텍처({info.machine}, ELF 기계 번호 {info.e_machine})를 "
            "지원하지 않는다. 지원하는 것은 ARM64, ARM32, x86, x86-64, MIPS이다. 이 파일은 "
            "`검토 불가`로 등록했다."
        ),
        todo=f"이 파일을 검토하지 않는 것을 확인하려면 `{OPTION_EXEMPT}`를 고른다.",
        options=[OPTION_EXEMPT],
        dedupe_key=key,
    )


def select_targets(project: Project, decisions: dict[str, str]) -> TargetSummary:
    """인벤토리의 ELF 가운데 대상 바이너리를 정하고 레코드를 만든다.

    다시 실행해도 결과가 같다. 이미 있는 대상의 ID는 바뀌지 않는다.
    """
    # 순환 가져오기를 피한다. 인벤토리가 이 모듈의 레코드를 읽어 파일에 ID를 붙인다.
    from sat.extract.inventory import load_entries

    store = project.store
    evidence = project.directory / EVIDENCE_DIR
    summary = TargetSummary()
    counts: Counter[str] = Counter()
    scopes: dict[str, tuple[Scope, str]] = {}
    chosen: list[tuple[FileEntry, ElfInfo, list[str]]] = []
    seen: dict[str, str] = {}  # 내용의 해시 → 먼저 대상이 된 파일

    entries = sorted(load_entries(project), key=lambda e: e.container_path)
    for entry in entries:
        if entry.file_type is FileType.AR:
            scopes[entry.container_path] = (Scope.UNREVIEWABLE, REASON_ARCHIVE)
            counts[STATE_ARCHIVE] += 1
            continue
        if entry.file_type is not FileType.ELF:
            continue
        if not _is_direct(entry):
            scopes[entry.container_path] = (Scope.EXCLUDED, REASON_NOT_SELECTED)
            counts[STATE_NOT_SELECTED] += 1
            continue
        path = evidence / entry.bundle_path
        info = read_elf(path)
        if info is None:
            scopes[entry.container_path] = (Scope.UNREVIEWABLE, "ELF 머리를 읽을 수 없다")
            counts[STATE_UNREADABLE] += 1
            continue
        if not info.supported:
            key = f"unsupported:{entry.sha256[:16]}"
            reason = f"지원하지 않는 아키텍처 ({info.machine})"
            if decisions.get(key) == OPTION_EXEMPT:
                reason = f"{ExclusionReason.EXEMPTED}: {reason}"
            else:
                summary.requests.append(_unsupported_request(entry, info, key))
            scopes[entry.container_path] = (Scope.UNREVIEWABLE, reason)
            counts[STATE_UNSUPPORTED] += 1
            continue
        if entry.sha256 in seen:
            scopes[entry.container_path] = (
                Scope.EXCLUDED,
                f"{STATE_DUPLICATE} (같은 내용: {seen[entry.sha256]})",
            )
            counts[STATE_DUPLICATE] += 1
            continue
        problems = []
        signs = packer_signs(info, path, entry.target)
        if signs:
            key = f"packer:{entry.sha256[:16]}"
            answer = decisions.get(key)
            found = "; ".join(signs)
            if answer == OPTION_PROCEED:
                problems.append(f"패킹의 징후가 있으나 사용자가 진행을 골랐다: {found}")
            else:
                if answer == OPTION_EXEMPT:
                    scope = (Scope.EXCLUDED, f"{ExclusionReason.EXEMPTED}: 패킹의 징후 ({found})")
                elif answer == OPTION_SUPPLIED:
                    scope = (
                        Scope.EXCLUDED,
                        f"패킹의 징후 ({found}). 사용자가 풀린 원본을 따로 공급함",
                    )
                else:
                    scope = (Scope.UNOBTAINED, f"패킹의 징후: {found}")
                    summary.requests.append(_packed_request(entry, signs, key))
                scopes[entry.container_path] = scope
                counts[STATE_PACKED] += 1
                continue
        seen[entry.sha256] = entry.container_path
        chosen.append((entry, info, problems))
        counts[STATE_TARGET] += 1

    existing = {binary.container_path: binary for binary in store.list_binaries()}
    fresh = [entry for entry, _, _ in chosen if entry.container_path not in existing]
    with store.transaction():
        new_ids = dict(
            zip(
                (entry.container_path for entry in fresh),
                store.next_ids("B", len(fresh)),
                strict=True,
            )
        )
        kept = set()
        for entry, info, problems in chosen:
            old = existing.get(entry.container_path)
            binary_id = old.id if old is not None else new_ids[entry.container_path]
            binary = build_binary(binary_id, entry, info, problems)
            kept.add(binary_id)
            if binary != old:
                store.save_binary(binary)
            # 앞선 실행에서 빼 두었던 파일이 대상이 되었으면 분류를 비워 추출기가 정하게 한다.
            if entry.scope not in (None, Scope.IN_SCOPE):
                store.clear_file_scope(entry.container_path)
        for binary in existing.values():
            if binary.id not in kept:
                store.delete_binary(binary.id)
                summary.notes.append(
                    f"{binary.id} `{binary.name}`은 이제 대상이 아니어서 레코드를 지웠다"
                )
        for container_path, (scope, reason) in sorted(scopes.items()):
            store.set_file_scope(container_path, scope, reason)
        summary.counts = dict(sorted(counts.items()))
        store.set_meta(META_TARGET_COUNTS, summary.counts)
        store.log_event("targets_selected", {"counts": summary.counts, "added": len(fresh)})

    summary.binaries = len(chosen)
    summary.added = len(fresh)
    if counts:
        left_out = ", ".join(
            f"{state} {count}개" for state, count in summary.counts.items() if state != STATE_TARGET
        )
        summary.notes.insert(
            0,
            f"대상 바이너리 {len(chosen)}개 (새로 {len(fresh)}개)"
            + (f". 대상이 되지 않은 후보: {left_out}" if left_out else ""),
        )
    for entry, info, _ in chosen:
        summary.notes.append(f"{entry.target}: {describe(info)}")
    return summary
