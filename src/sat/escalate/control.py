"""공격자 통제 인자 명세와 호출자 가정의 해소 (CTX-05, CTX-06, CTX-08, SRF-08, SRF-18).

사용자가 프로젝트 폴더의 `control-spec.toml`에 "이 함수의 이 자리의 값은 이 공격자가 정한다"를
적는다. 명세에 적힌 것은 가정이 아니라 주어진 전제이다. 오케스트레이터는 명세로 풀리는 호출자
가정을 기계적으로 풀고, 그 결과로 체인의 상태(6.3절)와 공격자 구분(6.4절)을 다시 정한다.

    [[control]]
    binary = "libfoo.so"          # 대상 바이너리의 이름, ID(B-000001), 또는 해시의 앞부분
    function = "Java_com_x_Y_parse"   # 함수 이름 또는 주소(0x1234)
    position = "인자 3"           # `인자 N`, `인자 N이 가리키는 메모리`, `전역 변수 이름`,
                                  # `읽어 들인 외부 데이터`
    attacker = "원격 입력 제공자"  # SRF-03의 공격자 전제
    constraint = "길이 0~65535"   # 값의 제약 (없어도 된다)
    note = "앱이 서버 응답의 본문을 그대로 넘긴다"   # 근거 메모

없는 대상 바이너리, 함수, 자리를 가리키는 항목은 거부하고 사유를 알린다. 거부한 항목은 어느
가정도 풀지 않는다.
"""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
from dataclasses import asdict, dataclass

from sat.config import ATTACKER_MODELS
from sat.escalate import status as status_rules
from sat.models.records import CallerAssumption, Chain, ChainStatus, ResolutionKind
from sat.project import EVIDENCE_DIR, Project

SPEC_FILE = "control-spec.toml"
META_SPEC = "control_spec"
CONTEXT_DIR = "context"
META_CONTEXT = "context_digest"
REASON_SPEC_CHANGED = "통제 인자 명세가 바뀌어 호출자 가정을 다시 맞추었다"
REASON_CONTEXT_CHANGED = "호출자 문맥이 바뀌어 호출자 가정을 다시 평가해야 한다"

_ARGUMENT = re.compile(r"^인자\s*(\d+)(?:\s*(?:이|가)\s*가리키는\s*메모리)?$")
_GLOBAL = re.compile(r"^전역\s*변수\s+(\S.*)$")
_EXTERNAL = "읽어 들인 외부 데이터"
_SPACES = re.compile(r"\s+")


@dataclass(frozen=True)
class ControlEntry:
    binary_id: str
    binary: str
    function: str
    unit_id: str
    address: int
    position: str
    attacker: str
    constraint: str | None = None
    note: str | None = None

    def describe(self) -> str:
        text = f"{self.binary} {self.function}의 {self.position}: {self.attacker}"
        if self.constraint:
            text += f" (제약: {self.constraint})"
        return text


def normalize_position(text: str) -> str | None:
    """값의 자리를 견줄 수 있는 꼴로 맞춘다. 읽을 수 없으면 None."""
    text = _SPACES.sub(" ", text.strip())
    match = _ARGUMENT.match(text)
    if match:
        pointed = "가리키는" in text
        return f"인자 {int(match.group(1))}" + ("이 가리키는 메모리" if pointed else "")
    match = _GLOBAL.match(text)
    if match:
        return f"전역 변수 {match.group(1).strip().strip('`')}"
    if text == _EXTERNAL:
        return _EXTERNAL
    return None


def normalize_function(name: str) -> str:
    """함수 이름을 견줄 수 있는 꼴로 맞춘다. 인자 목록과 앞의 밑줄을 뗀다."""
    name = name.strip().strip("`").split("(", 1)[0].strip()
    return name.lstrip("_.")


def parameter_count(prototype: str) -> int | None:
    """의사코드의 원형에서 인자의 수를 센다. 알 수 없거나 가변 인자이면 None."""
    start = prototype.find("(")
    end = prototype.rfind(")")
    if start < 0 or end < start:
        return None
    inside = prototype[start + 1 : end].strip()
    if "..." in inside:
        return None
    if not inside or inside == "void":
        return 0
    depth = 0
    count = 1
    for char in inside:
        if char in "(<[":
            depth += 1
        elif char in ")>]":
            depth -= 1
        elif char == "," and depth == 0:
            count += 1
    return count


def _prototype(project: Project, unit) -> str | None:
    path = project.directory / EVIDENCE_DIR / unit.bundle_path
    if not path.is_file():
        return None
    lines = path.read_text(encoding="utf-8", errors="replace").split("\n")
    for text in lines[unit.line_start - 1 : unit.line_end][:12]:
        stripped = text.strip()
        if stripped and not stripped.startswith("//") and "(" in stripped:
            return stripped
    return None


def _find_binary(binaries, wanted: str):
    wanted = wanted.strip()
    for binary in binaries:
        if wanted in (binary.id, binary.name, binary.container_path, binary.soname):
            return binary
    matches = [b for b in binaries if len(wanted) >= 8 and b.sha256.startswith(wanted.lower())]
    return matches[0] if len(matches) == 1 else None


def _find_function(project: Project, binary, wanted: str) -> tuple[str, str, int] | str:
    """(단위 ID, 이름, 주소) 또는 거부 사유."""
    store = project.store
    wanted = wanted.strip()
    rows = store.query(
        "SELECT unit_id, json_extract(data, '$.symbol') AS symbol, "
        "json_extract(data, '$.native.virtual_address') AS va FROM units "
        "WHERE json_extract(data, '$.native.binary_sha256') = ? "
        "AND json_extract(data, '$.native.source_kind') != '데이터' ORDER BY unit_id",
        [binary.sha256],
    )
    if wanted.lower().startswith("0x"):
        try:
            address = int(wanted, 16)
        except ValueError:
            return f"함수의 주소를 읽을 수 없다: {wanted}"
        found = [row for row in rows if row["va"] == address]
    else:
        name = normalize_function(wanted)
        found = [row for row in rows if normalize_function(row["symbol"]) == name]
    if not found:
        return f"`{binary.name}`에 그런 함수가 없다: {wanted}"
    if len(found) > 1:
        return f"`{binary.name}`에 이름이 `{wanted}`인 함수가 {len(found)}개 있다. 주소로 적는다"
    row = found[0]
    return row["unit_id"], row["symbol"], row["va"]


def load_spec(project: Project) -> tuple[list[ControlEntry], list[str]]:
    """명세 파일을 읽는다. (받아들인 항목, 거부한 항목의 사유). 파일이 없으면 둘 다 비어 있다."""
    path = project.directory / SPEC_FILE
    if not path.is_file():
        return [], []
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        return [], [f"`{SPEC_FILE}`을 읽을 수 없다: {exc}"]
    items = raw.get("control", [])
    if not isinstance(items, list):
        return [], [f"`{SPEC_FILE}`의 `control`은 표의 배열(`[[control]]`)이어야 한다"]
    binaries = project.store.list_binaries()
    entries: list[ControlEntry] = []
    problems: list[str] = []
    for number, item in enumerate(items, start=1):
        where = f"{number}번째 항목"
        if not isinstance(item, dict):
            problems.append(f"{where}: 표가 아니다")
            continue
        missing = [
            key for key in ("binary", "function", "position", "attacker") if not item.get(key)
        ]
        if missing:
            problems.append(f"{where}: 빠진 항목이 있다 ({', '.join(missing)})")
            continue
        binary = _find_binary(binaries, str(item["binary"]))
        if binary is None:
            problems.append(f"{where}: 그런 대상 바이너리가 없다: {item['binary']}")
            continue
        found = _find_function(project, binary, str(item["function"]))
        if isinstance(found, str):
            problems.append(f"{where}: {found}")
            continue
        unit_id, symbol, address = found
        position = normalize_position(str(item["position"]))
        if position is None:
            problems.append(
                f"{where}: 값의 자리를 읽을 수 없다: {item['position']} (`인자 N`, "
                "`인자 N이 가리키는 메모리`, `전역 변수 이름`, `읽어 들인 외부 데이터`로 적는다)"
            )
            continue
        argument = _ARGUMENT.match(position)
        if argument:
            index = int(argument.group(1))
            unit = project.store.get_unit(unit_id)
            prototype = _prototype(project, unit) if unit is not None else None
            count = parameter_count(prototype) if prototype else None
            if index < 1 or (count is not None and index > count):
                problems.append(
                    f"{where}: `{symbol}`에는 인자 {index}가 없다 (원형의 인자는 {count}개이다)"
                )
                continue
        attacker = str(item["attacker"]).strip()
        if attacker not in ATTACKER_MODELS:
            problems.append(f"{where}: 공격자 전제가 목록에 없다: {attacker}")
            continue
        entries.append(
            ControlEntry(
                binary_id=binary.id,
                binary=binary.name,
                function=symbol,
                unit_id=unit_id,
                address=address,
                position=position,
                attacker=attacker,
                constraint=str(item["constraint"]).strip() if item.get("constraint") else None,
                note=str(item["note"]).strip() if item.get("note") else None,
            )
        )
    return entries, problems


def spec_digest(entries: list[ControlEntry]) -> str:
    text = json.dumps([asdict(entry) for entry in entries], ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def match(assumption: CallerAssumption, entries: list[ControlEntry]) -> ControlEntry | None:
    """이 가정을 푸는 명세 항목. 함수와 값의 자리가 모두 같아야 한다."""
    position = normalize_position(assumption.position)
    if position is None:
        return None
    wanted = assumption.function.strip()
    name = normalize_function(wanted)
    address = None
    if wanted.lower().startswith("0x"):
        try:
            address = int(wanted, 16)
        except ValueError:
            address = None
    for entry in entries:
        same = (
            entry.address == address
            if address is not None
            else (normalize_function(entry.function) == name)
        )
        if same and entry.position == position:
            return entry
    return None


def resolve(
    assumptions: list[CallerAssumption], entries: list[ControlEntry]
) -> tuple[list[CallerAssumption], int]:
    """명세로 풀리는 가정을 푼다. (고친 목록, 이번에 상태가 바뀐 가정의 수).

    앞서 명세로 풀었는데 그 항목이 사라진 가정은 풀리지 않은 것으로 되돌린다. 워커가 확인된
    호출자로 푼 가정은 건드리지 않는다.
    """
    result: list[CallerAssumption] = []
    changed = 0
    for assumption in assumptions:
        given = assumption.resolved and assumption.resolution is ResolutionKind.GIVEN_PREMISE
        if assumption.resolved and not given:
            result.append(assumption)
            continue
        entry = match(assumption, entries)
        if entry is None:
            if given:
                changed += 1
                assumption = assumption.model_copy(
                    update={"resolved": False, "resolution": None, "resolution_note": None}
                )
            result.append(assumption)
            continue
        note = f"통제 인자 명세: {entry.describe()}"
        if entry.note:
            note += f" | 근거 메모: {entry.note}"
        if not given or assumption.resolution_note != note:
            changed += 1
        result.append(
            assumption.model_copy(
                update={
                    "resolved": True,
                    "resolution": ResolutionKind.GIVEN_PREMISE,
                    "resolution_evidence": None,
                    "resolution_note": note,
                }
            )
        )
    return result, changed


def rejudge(project: Project, chain: Chain, entries: list[ControlEntry]) -> Chain | None:
    """체인의 가정을 명세에 다시 맞추고 상태와 공격자 구분을 다시 정한다. 바뀌었으면 새 체인."""
    assumptions, _ = resolve(chain.caller_assumptions, entries)
    updated = chain.model_copy(update={"caller_assumptions": assumptions})
    state, reason, standing = status_rules.judge(updated, project.config)
    updated = updated.model_copy(
        update={"status": state, "status_reason": reason, "attacker_standing": standing}
    )
    return None if updated == chain else updated


def _context_digest(project: Project) -> str | None:
    folder = project.directory / EVIDENCE_DIR / CONTEXT_DIR
    if not folder.is_dir():
        return None
    digest = hashlib.sha256()
    for path in sorted(folder.rglob("*")):
        if path.is_file():
            digest.update(path.relative_to(folder).as_posix().encode())
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()[:16]


@dataclass
class ControlSummary:
    entries: int = 0
    problems: list[str] | None = None
    changed_chains: list[str] | None = None
    reevaluate: list[str] | None = None
    promoted: list[str] | None = None


def sync(project: Project) -> ControlSummary:
    """명세와 문맥의 변화를 체인에 반영한다. 취약점 키우기를 실행할 때마다 먼저 부른다.

    - 명세로 풀리는 가정을 풀고(없어진 항목으로 푼 것은 되돌리고) 상태와 공격자 구분을 다시 정한다.
      보고할 만한 공격자의 목록이 바뀐 것도 여기서 반영된다 (SRF-18).
    - 호출자 문맥(`context/`)이 바뀌었으면 가정이 남은 체인만 `재평가 필요`로 돌린다 (CTX-08).
    분모와 검토 기록은 건드리지 않는다.
    """
    store = project.store
    entries, problems = load_spec(project)
    summary = ControlSummary(len(entries), problems, [], [], [])
    previous = store.get_meta(META_SPEC, {})
    digest = spec_digest(entries)
    context = _context_digest(project)
    context_changed = context != store.get_meta(META_CONTEXT) and (
        context is not None or store.get_meta(META_CONTEXT) is not None
    )
    with store.transaction():
        for chain in store.list_chains():
            if chain.status is ChainStatus.NEEDS_REEVALUATION:
                continue
            updated = rejudge(project, chain, entries)
            current = updated or chain
            if updated is not None:
                was_other = (
                    chain.attacker_standing is not None
                    and chain.attacker_standing is not updated.attacker_standing
                    and updated.attacker_standing.value == "보고할 만한 공격자"
                )
                if was_other:
                    summary.promoted.append(chain.id)
                current = updated.model_copy(update={"updated_at": store.now()})
                store.save_chain(current)
                summary.changed_chains.append(chain.id)
            if context_changed and status_rules.unresolved(current.caller_assumptions):
                store.save_chain(
                    current.model_copy(
                        update={
                            "status": ChainStatus.NEEDS_REEVALUATION,
                            "status_reason": REASON_CONTEXT_CHANGED,
                            "updated_at": store.now(),
                        }
                    )
                )
                summary.reevaluate.append(chain.id)
        store.set_meta(
            META_SPEC,
            {
                "digest": digest,
                "entries": [asdict(entry) for entry in entries],
                "problems": problems,
            },
        )
        store.set_meta(META_CONTEXT, context)
        if previous.get("digest") != digest or problems != previous.get("problems", []):
            store.log_event(
                "control_spec_loaded",
                {"entries": len(entries), "rejected": problems, "digest": digest},
            )
        if summary.changed_chains or summary.reevaluate:
            store.log_event(
                "chains_rejudged",
                {
                    "changed": summary.changed_chains,
                    "reevaluate": summary.reevaluate,
                    "promoted": summary.promoted,
                    "reason": REASON_CONTEXT_CHANGED if context_changed else REASON_SPEC_CHANGED,
                },
            )
    return summary


def entries_from_meta(project: Project) -> list[ControlEntry]:
    """마지막으로 받아들인 명세 항목. 프롬프트와 검증이 쓴다."""
    data = project.store.get_meta(META_SPEC, {})
    return [ControlEntry(**entry) for entry in data.get("entries", [])]
