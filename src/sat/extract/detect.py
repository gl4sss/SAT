"""남은 파일의 처리: 복원이 필요한 형식, 패커, 자료 파일 (EXT-03, EXT-06, EXT-09, EXT-14).

다른 추출기가 맡지 않은 파일을 다룬다. 시스템이 스스로 읽을 수 있는 형태로 만들지 못하는
것은 사용자에게 자료를 요청하고, 코드가 아닌 것으로 보이는 파일은 한 번의 판단 요청으로
제외 여부를 묻는다. 어느 쪽이든 사용자가 정하기 전에는 분류하지 않은 채로 둔다.
"""

from __future__ import annotations

import fnmatch
import hashlib
import math
from collections import Counter

from sat.extract.base import ExtractContext, ExtractionResult, FileEntry, RequestDraft
from sat.extract.filetypes import FileType
from sat.models.records import ExclusionReason, RequestType, Scope
from sat.userreq.requests import OPTION_EXEMPT, OPTION_SUPPLIED

OPTION_EXCLUDE_DATA = "자료로 보고 제외"
OPTION_REVIEW_MYSELF = "직접 검토하겠음"

# 코드가 들어 있는 형식. 묶어서 제외하는 대상에 절대 넣지 않는다.
CODE_TYPES = frozenset(
    {
        FileType.DEX,
        FileType.ELF,
        FileType.MACHO,
        FileType.HERMES,
        FileType.DOTNET_ASSEMBLY,
        FileType.JAVA_CLASS,
        FileType.JAVASCRIPT,
        FileType.IL2CPP_METADATA,
        FileType.IL2CPP_SYMBOLS,
        FileType.ZIP,
    }
)

# 사용자가 읽을 수 있는 형태로 복원해 공급해야 하는 형식.
RESTORABLE = {
    FileType.HERMES: (
        "Hermes 바이트코드",
        "Hermes 디컴파일 도구로 JavaScript로 복원한 파일",
    ),
    FileType.DOTNET_ASSEMBLY: (
        ".NET 어셈블리",
        "디컴파일 도구로 복원한 C# 소스",
    ),
    FileType.JAVA_CLASS: (
        "Java 클래스",
        "DEX로 변환했거나 디컴파일한 소스",
    ),
}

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

# 라이브러리가 패키지에 넣는 것으로 알려진 파일. 이름으로 서드파티로 분류한다.
KNOWN_LIBRARY_FILES = {"DebugProbesKt.bin": "kotlinx.coroutines의 디버그 보조 클래스"}

ENTROPY_SAMPLE_BYTES = 256 * 1024
HIGH_ENTROPY = 7.9


def entropy(data: bytes) -> float:
    """바이트 분포의 엔트로피(0 ~ 8). 암호화되거나 압축된 내용은 8에 가깝다."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum(n / total * math.log2(n / total) for n in counts.values())


def find_packers(files: list[FileEntry]) -> list[tuple[FileEntry, str]]:
    found = []
    for entry in files:
        name = entry.inner_path.rsplit("/", 1)[-1]
        for pattern, label in PACKER_LIBRARIES:
            if fnmatch.fnmatchcase(name, pattern):
                found.append((entry, label))
                break
    return found


def _digest(entries: list[FileEntry]) -> str:
    text = "\n".join(f"{e.container_path}:{e.sha256}" for e in entries)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


class LeftoverExtractor:
    """다른 추출기가 모두 끝난 뒤에 돈다."""

    name = "leftover"

    def select(self, files: list[FileEntry]) -> list[FileEntry]:
        return [f for f in files if f.scope is None]

    def run(self, ctx: ExtractContext, files: list[FileEntry]) -> ExtractionResult:
        result = ExtractionResult()
        remaining = []
        for entry in sorted(files, key=lambda f: f.container_path):
            label = KNOWN_LIBRARY_FILES.get(entry.inner_path.rsplit("/", 1)[-1])
            if label is None:
                remaining.append(entry)
            else:
                result.file_scopes[entry.container_path] = (Scope.EXCLUDED, f"서드파티: {label}")
        remaining = self._restorable(ctx, remaining, result)
        remaining = self._packed(ctx, remaining, result)
        self._data_files(ctx, remaining, result)
        return result

    # ------------------------------------------------------------ 복원이 필요한 형식

    def _restorable(
        self, ctx: ExtractContext, files: list[FileEntry], result: ExtractionResult
    ) -> list[FileEntry]:
        rest = []
        by_type: dict[FileType, list[FileEntry]] = {}
        for entry in files:
            if entry.file_type in RESTORABLE:
                by_type.setdefault(entry.file_type, []).append(entry)
            else:
                rest.append(entry)
        for file_type, entries in sorted(by_type.items()):
            label, wanted = RESTORABLE[file_type]
            key = f"restore:{file_type}:{_digest(entries)}"
            if ctx.decisions.get(key) == OPTION_EXEMPT:
                for entry in entries:
                    result.file_scopes[entry.container_path] = (
                        Scope.EXCLUDED,
                        f"{ExclusionReason.EXEMPTED}: {label}를 복원하지 않고 두기로 사용자가 정함",
                    )
                continue
            if ctx.decisions.get(key) == OPTION_SUPPLIED:
                for entry in entries:
                    result.file_scopes[entry.container_path] = (
                        Scope.EXCLUDED,
                        f"{label}. 사용자가 복원한 자료를 따로 공급함",
                    )
                continue
            total_mb = sum(e.size for e in entries) / 1_048_576
            examples = ", ".join(e.inner_path for e in entries[:5])
            result.requests.append(
                RequestDraft(
                    type=RequestType.MATERIAL,
                    reason=(
                        f"{label} 파일이 {len(entries)}개({total_mb:.1f}MB) 있다. SAT는 이 형식을 "
                        f"읽을 수 있는 코드로 바꾸지 못한다. 예: {examples}"
                    ),
                    todo=(
                        f"{wanted}을 `sat add <프로젝트> <파일>`로 넣은 뒤 `{OPTION_SUPPLIED}`을 "
                        "고르고 추출을 다시 실행한다. "
                        f"검토하지 않으려면 `{OPTION_EXEMPT}`를 고른다."
                    ),
                    options=[OPTION_SUPPLIED, OPTION_EXEMPT],
                    dedupe_key=key,
                )
            )
        return rest

    # ------------------------------------------------------------ 패커 (EXT-09)

    def _packed(
        self, ctx: ExtractContext, files: list[FileEntry], result: ExtractionResult
    ) -> list[FileEntry]:
        packers = find_packers(files)
        if not packers:
            return files
        labels = sorted({label for _, label in packers})
        packer_paths = {entry.container_path for entry, _ in packers}
        rest = []
        hidden = []
        for entry in files:
            if entry.container_path in packer_paths:
                result.file_scopes[entry.container_path] = (
                    Scope.EXCLUDED,
                    f"서드파티: 패커의 라이브러리 ({', '.join(labels)})",
                )
            elif entry.file_type is FileType.UNKNOWN and self._high_entropy(ctx, entry):
                hidden.append(entry)
                result.file_scopes[entry.container_path] = (
                    Scope.UNOBTAINED,
                    f"패커({', '.join(labels)})로 암호화된 본체로 보인다",
                )
            else:
                rest.append(entry)
        result.requests.append(
            RequestDraft(
                type=RequestType.MATERIAL,
                reason=(
                    f"패커({', '.join(labels)})의 흔적이 있다. "
                    "실제 코드가 암호화되어 있을 수 있고, "
                    f"암호화된 것으로 보이는 파일이 {len(hidden)}개 있다. 정적으로는 풀 수 없다."
                ),
                todo=(
                    "앱을 직접 실행해 메모리에서 얻은 DEX 등을 "
                    "`sat add <프로젝트> <파일>`로 넣은 뒤 "
                    f"`{OPTION_SUPPLIED}`을 고르고 추출을 다시 실행한다."
                ),
                options=[OPTION_SUPPLIED, OPTION_EXEMPT],
                dedupe_key=f"packer:{_digest([entry for entry, _ in packers])}",
            )
        )
        return rest

    def _high_entropy(self, ctx: ExtractContext, entry: FileEntry) -> bool:
        if entry.size < 4096:
            return False
        with open(ctx.local(entry.bundle_path), "rb") as handle:
            return entropy(handle.read(ENTROPY_SAMPLE_BYTES)) >= HIGH_ENTROPY

    # ------------------------------------------------------------ 자료 파일 (EXT-03)

    def _data_files(
        self, ctx: ExtractContext, files: list[FileEntry], result: ExtractionResult
    ) -> None:
        candidates = [f for f in files if f.file_type not in CODE_TYPES]
        if not candidates:
            return
        key = f"data-files:{_digest(candidates)}"
        answer = ctx.decisions.get(key)
        if answer == OPTION_EXCLUDE_DATA:
            for entry in candidates:
                result.file_scopes[entry.container_path] = (
                    Scope.EXCLUDED,
                    "코드가 아닌 자료로 보고 제외함 (사용자 확인)",
                )
            return
        groups: Counter = Counter()
        sizes: Counter = Counter()
        for entry in candidates:
            parts = entry.inner_path.split("/")
            if len(parts) > 2:
                folder = "/".join(parts[:2])
            else:
                folder = parts[0] if len(parts) > 1 else "."
            group = f"{folder} ({entry.file_type})"
            groups[group] += 1
            sizes[group] += entry.size
        table = "\n".join(
            f"  {group}: {count}개, {sizes[group] / 1_048_576:.1f}MB"
            for group, count in groups.most_common(20)
        )
        more = f"\n  (그 밖의 묶음 {len(groups) - 20}개)" if len(groups) > 20 else ""
        total_mb = sum(e.size for e in candidates) / 1_048_576
        result.requests.append(
            RequestDraft(
                type=RequestType.DECISION,
                reason=(
                    f"유형으로는 코드인지 알 수 없는 파일이 {len(candidates)}개({total_mb:.1f}MB) "
                    f"남아 있다. 폴더와 유형별로 묶으면 다음과 같다.\n{table}{more}"
                ),
                todo=(
                    f"코드가 아닌 자료로 보고 모두 제외하려면 `{OPTION_EXCLUDE_DATA}`를 고른다. "
                    f"일부를 따로 다루려면 `{OPTION_REVIEW_MYSELF}`을 고른다."
                ),
                options=[OPTION_EXCLUDE_DATA, OPTION_REVIEW_MYSELF],
                dedupe_key=key,
            )
        )
        result.notes.append(f"유형을 알 수 없는 파일 {len(candidates)}개에 대해 판단을 요청함")
