"""IDA 내보내기의 실행, 감시, 기록 읽기 (EXT-05, EXT-11, EXT-18 ~ EXT-23).

`resources/ida/export_binary.py`를 네트워크가 막힌 프로세스로 띄워 대상 바이너리 하나의
내보내기 기록을 만든다. 기록의 형식은 `docs/검증메모/추출-형식.md`를 따른다.

    <out_dir>/functions.jsonl   첫 줄은 머리 기록, 그 뒤는 함수마다 한 줄 (주소순)
    <out_dir>/tables.json       가져온·내보낸 심볼, 문자열, 포인터 칸, 실행 영역의 범위 따위
    <out_dir>/export.json       이 기록이 무엇으로 만들어졌는지 (입력, 이름표, 포인터 칸의 해시)

**시간 상한.** 디컴파일은 스크립트 안에서 끊을 수 없다. 스크립트가 함수를 시작할 때마다
`progress.json`에 그 주소를 적고, 여기서는 그것이 바뀌지 않은 채 상한을 넘으면 프로세스를
죽인다. 죽인 함수의 주소를 건너뛸 목록에 넣고 다시 띄운다. 스크립트는 그 함수를
`timeout`으로 적고(디스어셈블리는 싣는다) 다음 함수로 간다.

**이어 하기.** 스크립트는 일정한 간격으로 IDA 데이터베이스를 저장하고, 그때까지 쓴 기록의
길이를 함께 적는다. 사용자가 끊었든 상한에 걸렸든, 다시 띄우면 마지막 저장 지점의
데이터베이스를 열고 기록을 그 길이로 잘라 그 지점부터 다시 한다. 죽은 프로세스가 풀어 둔
함수를 그대로 두고 이어 가지 않는 까닭은, 디컴파일러가 함수를 풀 때마다 알아낸 원형을
데이터베이스에 남기고 뒤의 함수가 그것을 쓰기 때문이다. 저장 지점으로 돌아가야 끊기지 않은
실행에 가까운 결과가 나온다. 입력이나 이름표가 바뀌면 작업 폴더를 버리고 처음부터 한다.

**재현성 (NFR-01).** 끊기지 않은 실행은 두 번 돌려도 기록이 같다. 끊겼다 이어 한 실행은
조금 다를 수 있다. 디컴파일러가 호출하는 쪽을 풀면서 짐작한 피호출 함수의 원형은 메모리에만
있고 데이터베이스에 남지 않아서, 프로세스가 바뀌면 본문이 없는 함수(thunk)의 원형 표기가
달라진다(`f(void)`와 `f()`). 그래서 프로세스를 몇 번 띄웠는지를 `export.json`에 적는다.

**사용자 플러그인.** IDA는 사용자 폴더(`~/.idapro`)의 플러그인을 `idalib`에도 올린다. 결과가
사용자의 환경에 좌우되지 않도록, 라이선스와 등록 정보만 둔 폴더를 사용자 폴더로 준다.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from sat.extract.sandbox import no_network

FORMAT_VERSION = 1
FUNCTIONS_FILE = "functions.jsonl"
TABLES_FILE = "tables.json"
PROGRESS_FILE = "progress.json"
CHECKPOINT_FILE = "checkpoint.json"
EXPORT_FILE = "export.json"
# 스크립트가 "이미 쓴 머리 기록이 지금의 분석 결과와 다르다"고 알리는 종료 코드.
EXIT_STALE = 3

# 함수 하나의 디컴파일에 주는 시간(초). 실제 라이브러리로 재서 고친다 (OI-06, T1-12).
DEFAULT_FUNCTION_SECONDS = 600.0
# 데이터베이스를 저장하는 간격(초). 끊기면 이만큼의 일을 다시 한다.
DEFAULT_CHECKPOINT_SECONDS = 600.0
# 진행을 알리는 간격(초).
PROGRESS_SECONDS = 60.0

DECOMPILE_STATES = ("ok", "failed", "timeout", "no-decompiler", "no-function")
CALL_KINDS = ("direct", "imported", "indirect")
SLOT_STATES = ("start", "inside", "none")
NAME_SOURCES = ("symbol", "auto", "label", "table")


class ExportError(RuntimeError):
    pass


@dataclass(frozen=True)
class ExportJob:
    """대상 바이너리 하나의 내보내기 작업."""

    source: Path
    sha256: str
    work_dir: Path
    out_dir: Path
    # `{"only": bool, "functions": [{"va", "name", "signature"}]}` 꼴의 이름표.
    names_file: Path | None = None
    # ELF의 재배치에서 읽은 (칸의 주소, 가리키는 주소). 둘 다 이미지 기준 상대 주소이다.
    pointer_hints: tuple[tuple[int, int], ...] = ()
    relocatable: bool = False
    function_seconds: float = DEFAULT_FUNCTION_SECONDS
    checkpoint_seconds: float = DEFAULT_CHECKPOINT_SECONDS
    isolate_user_dir: bool = True


@dataclass(frozen=True)
class ExportOutcome:
    out_dir: Path
    reused: bool = False  # 이미 끝난 기록이 있어 IDA를 띄우지 않았다
    launches: int = 0  # IDA 프로세스를 띄운 횟수. 1보다 크면 끊겼다 이어 한 기록이다
    restarts: int = 0  # 그 가운데 상한에 걸려 다시 띄운 횟수
    timeouts: tuple[int, ...] = ()  # 상한을 넘긴 함수의 주소
    seconds: float = 0.0
    isolated: bool = False  # 사용자 플러그인이 올라오지 않게 띄웠는지


# ---------------------------------------------------------------- 기록 읽기


def read_header(out_dir: Path) -> dict:
    with open(out_dir / FUNCTIONS_FILE, encoding="utf-8") as handle:
        return json.loads(handle.readline())


def iter_functions(out_dir: Path) -> Iterator[dict]:
    """함수 기록을 주소순으로 하나씩 준다. 큰 기록을 한꺼번에 올리지 않는다."""
    with open(out_dir / FUNCTIONS_FILE, encoding="utf-8") as handle:
        handle.readline()
        for line in handle:
            if line.strip():
                yield json.loads(line)


def read_tables(out_dir: Path) -> dict:
    return json.loads((out_dir / TABLES_FILE).read_text(encoding="utf-8"))


_HEADER_FIELDS = {
    "record": str,
    "format_version": int,
    "backend": str,
    "backend_version": str,
    "hexrays": bool,
    "processor": str,
    "bits": int,
    "big_endian": bool,
    "ptr_size": int,
    "image_base": int,
    "relocatable": bool,
    "segments": list,
    "functions_total": int,
    "extern_functions": int,
    "named": int,
    "only_named": bool,
    "added_functions": list,
}
_FUNCTION_FIELDS = {
    "record": str,
    "va": int,
    "file_offset": int,
    "size": int,
    "chunks": list,
    "name": str,
    "name_from": str,
    "thunk": bool,
    "library": bool,
    "decompile": dict,
    "pseudo": list,
    "pseudo_ea": list,
    "warnings": list,
    "asm": list,
    "calls": list,
    "switches": list,
    "refs": list,
}
_TABLE_FIELDS = {
    "format_version": int,
    "imports": list,
    "exports": list,
    "strings": list,
    "data_names": list,
    "pointer_slots": list,
    "address_taken": dict,
    "types": str,
    "exec_coverage": list,
}


def _missing(record: dict, fields: Mapping[str, type], where: str) -> list[str]:
    problems = []
    for key, kind in fields.items():
        if key not in record:
            problems.append(f"{where}: `{key}`가 없다")
        elif not isinstance(record[key], kind) or (kind is int and isinstance(record[key], bool)):
            problems.append(f"{where}: `{key}`의 형식이 다르다")
    return problems


def check_function(record: dict) -> list[str]:
    """함수 기록 하나가 형식에 맞는지 본다. 어긋난 점을 글로 돌려준다."""
    where = f"함수 {record.get('va', '?'):#x}" if isinstance(record.get("va"), int) else "함수"
    problems = _missing(record, _FUNCTION_FIELDS, where)
    if problems:
        return problems
    if record["record"] != "function":
        problems.append(f"{where}: `record`가 function이 아니다")
    if record["name_from"] not in NAME_SOURCES:
        problems.append(f"{where}: 이름의 출처 `{record['name_from']}`를 모른다")
    status = record["decompile"].get("status")
    if status not in DECOMPILE_STATES:
        problems.append(f"{where}: 디컴파일 상태 `{status}`를 모른다")
    if len(record["pseudo"]) != len(record["pseudo_ea"]):
        problems.append(f"{where}: 의사코드의 줄 수와 주소 목록의 길이가 다르다")
    if (status == "ok") != bool(record["pseudo"]):
        problems.append(f"{where}: 디컴파일 상태와 의사코드의 유무가 맞지 않는다")
    chunks = record["chunks"]

    def inside(address: int) -> bool:
        return any(start <= address < end for start, end in chunks)

    if status != "no-function":
        if not chunks or chunks[0][0] != record["va"]:
            problems.append(f"{where}: 첫 조각이 함수의 시작이 아니다")
        if record["size"] != sum(end - start for start, end in chunks):
            problems.append(f"{where}: 크기가 조각의 합과 다르다")
        if not record["asm"]:
            problems.append(f"{where}: 디스어셈블리가 없다")
    for row in record["asm"]:
        if len(row) != 3 or not inside(row[0]):
            problems.append(f"{where}: 디스어셈블리의 줄 {row[:1]}이 조각 밖이다")
            break
    for addresses in record["pseudo_ea"]:
        if any(not inside(address) for address in addresses):
            problems.append(f"{where}: 의사코드의 주소가 조각 밖이다")
            break
    for call in record["calls"]:
        if call.get("kind") not in CALL_KINDS or not inside(call.get("at", -1)):
            problems.append(f"{where}: 호출 기록 {call}이 형식에 맞지 않는다")
        elif (call["kind"] == "indirect") != (call.get("target") is None):
            problems.append(f"{where}: 호출 {call['at']:#x}의 구분과 대상이 맞지 않는다")
    return problems


def check_export(out_dir: Path) -> list[str]:
    """내보내기 기록 전체가 형식에 맞는지 본다. 맞으면 빈 목록이다."""
    header = read_header(out_dir)
    problems = _missing(header, _HEADER_FIELDS, "머리 기록")
    if problems:
        return problems
    if header["record"] != "header" or header["format_version"] != FORMAT_VERSION:
        problems.append("머리 기록: 형식의 판이 다르다")
    count, previous = 0, -1
    for record in iter_functions(out_dir):
        problems += check_function(record)
        if isinstance(record.get("va"), int):
            if record["va"] <= previous:
                problems.append(f"함수 {record['va']:#x}: 주소순이 아니거나 겹친다")
            previous = record["va"]
        count += 1
    if count != header["functions_total"]:
        problems.append(f"함수 기록이 {count}개인데 머리 기록은 {header['functions_total']}개이다")
    tables = read_tables(out_dir)
    problems += _missing(tables, _TABLE_FIELDS, "표")
    for slot in tables.get("pointer_slots", []):
        if slot.get("state") not in SLOT_STATES:
            problems.append(f"표: 포인터 칸 {slot}의 상태를 모른다")
    return problems


# ---------------------------------------------------------------- 작업의 정체


def _file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def job_identity(job: ExportJob) -> dict:
    """같은 기록이 나오는 작업인지 가리는 값. 바뀌면 지금까지의 기록을 쓰지 않는다."""
    hints = json.dumps(sorted(job.pointer_hints)).encode()
    return {
        "format_version": FORMAT_VERSION,
        "sha256": job.sha256,
        "names": _file_digest(job.names_file) if job.names_file else None,
        "pointer_hints": hashlib.sha256(hints).hexdigest(),
        "relocatable": job.relocatable,
    }


def is_complete(out_dir: Path, identity: dict) -> bool:
    if not all((out_dir / name).is_file() for name in (FUNCTIONS_FILE, TABLES_FILE, EXPORT_FILE)):
        return False
    try:
        recorded = json.loads((out_dir / EXPORT_FILE).read_text(encoding="utf-8"))
    except ValueError:
        return False
    return recorded.get("identity") == identity


def prepare_user_dir(target: Path, environ: Mapping[str, str] | None = None) -> bool:
    """라이선스와 등록 정보만 든 IDA 사용자 폴더를 만든다. 만들지 못하면 거짓이다.

    등록 정보(`ida.reg`)에는 사용 조건에 동의한 기록이 있다. 없으면 IDA가 화면 없이 뜨지
    않는다. 플러그인과 사용자 설정은 가져오지 않는다.
    """
    environ = os.environ if environ is None else environ
    configured = (environ.get("IDAUSR") or "").split(os.pathsep)[0]
    source = Path(configured) if configured else Path.home() / ".idapro"
    registry = source / "ida.reg"
    if not registry.is_file():
        return False
    target.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(registry, target / "ida.reg")
    for licence in sorted(source.glob("*.hexlic")):
        link = target / licence.name
        if not link.exists():
            link.symlink_to(licence.resolve())
    return True


# ---------------------------------------------------------------- 실행


@dataclass
class _State:
    identity: dict
    skip: list[int]
    restarts: int = 0
    launches: int = 0


def _write_json(path: Path, data: object) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(data, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    os.replace(temporary, path)


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _open_work(job: ExportJob, identity: dict) -> _State:
    """작업 폴더를 연다. 다른 작업의 것이면 비우고 새로 시작한다."""
    saved = _read_json(job.work_dir / "state.json")
    if saved.get("identity") == identity:
        return _State(
            identity,
            list(saved.get("skip", [])),
            int(saved.get("restarts", 0)),
            int(saved.get("launches", 0)),
        )
    if job.work_dir.exists():
        shutil.rmtree(job.work_dir)
    job.work_dir.mkdir(parents=True)
    state = _State(identity, [])
    _save_state(job, state)
    return state


def _save_state(job: ExportJob, state: _State) -> None:
    _write_json(
        job.work_dir / "state.json",
        {
            "identity": state.identity,
            "skip": state.skip,
            "restarts": state.restarts,
            "launches": state.launches,
        },
    )


def _log_tail(job: ExportJob, lines: int = 12) -> str:
    try:
        text = (job.work_dir / "ida.log").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return "\n".join(text.strip().splitlines()[-lines:])


def _busy(out: Path) -> bool:
    """앞서 띄운 스크립트가 아직 이 출력 폴더를 잡고 있는지 본다."""
    try:
        with open(out / "lock", "a") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return True
    return False


Command = Callable[[Path], list[str]]


def run_export(
    job: ExportJob,
    ida_dir: Path | None,
    *,
    progress: Callable[[str], None] | None = None,
    command: Command | None = None,
    poll_seconds: float = 0.5,
    progress_seconds: float = PROGRESS_SECONDS,
) -> ExportOutcome:
    """내보내기 기록을 만든다. 이미 끝난 기록이 있으면 그대로 쓴다.

    `command`는 작업 명세의 경로를 받아 띄울 명령을 준다. 주지 않으면 내보내기 스크립트를
    네트워크가 막힌 상태로 띄운다. 시험에서 IDA 없이 흐름을 확인할 때 바꿔 준다.
    """
    identity = job_identity(job)
    if is_complete(job.out_dir, identity):
        return ExportOutcome(job.out_dir, reused=True)

    started = time.monotonic()
    say = progress or (lambda message: None)
    state = _open_work(job, identity)
    work = job.work_dir
    out = work / "out"
    snapshots = work / "snap"
    for directory in (out, snapshots, work / "input"):
        directory.mkdir(exist_ok=True)
    binary = work / "input" / job.source.name
    if not binary.is_file():
        shutil.copyfile(job.source, binary)

    env = dict(os.environ)
    if ida_dir is not None:
        env["IDADIR"] = str(ida_dir)
    isolated = job.isolate_user_dir and prepare_user_dir(work / "usr")
    if isolated:
        env["IDAUSR"] = str(work / "usr")

    with contextlib.ExitStack() as stack:
        if command is None:
            script = resources.files("sat.resources.ida").joinpath("export_binary.py")
            script_path = stack.enter_context(resources.as_file(script))

            def command(job_path: Path) -> list[str]:
                return no_network([sys.executable, str(script_path), str(job_path)])

        stale = False
        while True:
            if _busy(out):
                raise ExportError(
                    f"{job.source.name}: 앞서 띄운 내보내기 프로세스가 아직 끝나지 않았다. "
                    "잠시 뒤에 다시 실행한다"
                )
            database = work / "db" / "work.i64"
            shutil.rmtree(database.parent, ignore_errors=True)
            database.parent.mkdir()
            point = _read_json(out / CHECKPOINT_FILE)
            saved = snapshots / str(point.get("snapshot", "-"))
            if saved.is_file():
                shutil.copyfile(saved, database)
            else:
                # 저장 지점이 없다. 앞선 기록을 믿을 수 없으므로 처음부터 한다.
                point = {}
                shutil.rmtree(out)
                out.mkdir()
            for stray in snapshots.iterdir():
                if stray != saved:  # 저장하다 죽어 남은 것
                    stray.unlink()
            job_path = work / "job.json"
            _write_json(
                job_path,
                {
                    "input": str(binary),
                    "database": str(database) if point else None,
                    "snapshot_dir": str(snapshots),
                    "generation": int(point.get("generation", 0)),
                    "resume_offset": int(point.get("offset", 0)),
                    "checkpoint_seconds": job.checkpoint_seconds,
                    "out_dir": str(out),
                    "names": str(job.names_file) if job.names_file else None,
                    "pointer_hints": [list(pair) for pair in sorted(job.pointer_hints)],
                    "relocatable": job.relocatable,
                    "skip": sorted(state.skip),
                    # 이 프로세스가 사라지면 스크립트가 다음 함수에서 스스로 끝낸다.
                    "parent_pid": os.getpid(),
                },
            )
            state.launches += 1
            _save_state(job, state)
            code, stuck = _run_once(
                job,
                command(job_path),
                env,
                out,
                say,
                len(state.skip),
                poll_seconds,
                progress_seconds,
            )
            if code is None:
                # 상한을 넘겨 죽였다. 걸린 함수를 건너뛸 목록에 넣고 다시 띄운다.
                if stuck is not None:
                    if stuck in state.skip:
                        raise ExportError(
                            f"{job.source.name}: 건너뛰기로 한 함수 {stuck:#x}에서 다시 멈췄다"
                        )
                    state.skip.append(stuck)
                    say(
                        f"{job.source.name}: 함수 {stuck:#x}가 {job.function_seconds:.0f}초를 "
                        f"넘겨 건너뛴다 (지금까지 {len(state.skip)}개)"
                    )
                state.restarts += 1
                _save_state(job, state)
                continue
            if code == EXIT_STALE and not stale:
                # 분석 결과가 앞서 쓴 기록과 다르다. 기록과 데이터베이스를 버리고 다시 한다.
                stale = True
                (out / CHECKPOINT_FILE).unlink(missing_ok=True)
                continue
            if code != 0 or not (out / TABLES_FILE).is_file():
                raise ExportError(
                    f"IDA가 {job.source.name}을 처리하지 못했다 (종료 코드 {code}):\n"
                    + _log_tail(job)
                )
            break

    staging = job.out_dir.with_name(job.out_dir.name + ".tmp")
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True)
    for name in (FUNCTIONS_FILE, TABLES_FILE):
        os.replace(out / name, staging / name)
    _write_json(
        staging / EXPORT_FILE,
        {"identity": identity, "launches": state.launches, "timeouts": sorted(state.skip)},
    )
    shutil.rmtree(job.out_dir, ignore_errors=True)
    os.replace(staging, job.out_dir)
    shutil.rmtree(work, ignore_errors=True)
    return ExportOutcome(
        out_dir=job.out_dir,
        launches=state.launches,
        restarts=state.restarts,
        timeouts=tuple(sorted(state.skip)),
        seconds=time.monotonic() - started,
        isolated=isolated,
    )


def _run_once(
    job: ExportJob,
    arguments: list[str],
    env: dict[str, str],
    out: Path,
    say: Callable[[str], None],
    skipped: int,
    poll_seconds: float,
    progress_seconds: float,
) -> tuple[int | None, int | None]:
    """프로세스를 한 번 띄워 끝까지 지켜본다.

    (종료 코드, 없음)을 준다. 함수 하나가 상한을 넘겨 죽였으면 (없음, 그 함수의 주소)이다.
    죽이는 사이에 그 함수가 끝났으면 주소도 없음이다. 그때에는 그냥 다시 띄운다.
    """
    progress_path = out / PROGRESS_FILE
    progress_path.unlink(missing_ok=True)
    started = time.monotonic()
    with open(job.work_dir / "ida.log", "ab") as log:
        proc = subprocess.Popen(arguments, stdout=log, stderr=subprocess.STDOUT, env=env)
        try:
            key, changed, reported = None, started, started
            while True:
                try:
                    return proc.wait(timeout=poll_seconds), None
                except subprocess.TimeoutExpired:
                    pass
                info = _read_json(progress_path)
                now = time.monotonic()
                current = (info.get("phase"), info.get("seq"))
                if current != key:
                    key, changed = current, now
                elif info.get("phase") == "function" and now - changed > job.function_seconds:
                    proc.kill()
                    proc.wait()
                    after = _read_json(progress_path)
                    same = (after.get("phase"), after.get("seq")) == key
                    return None, int(info["va"]) if same else None
                if now - reported >= progress_seconds:
                    reported = now
                    say(_describe(job, info, now - started, skipped))
        except BaseException:
            # 사용자가 끊었다. 프로세스를 남기지 않는다. 작업 폴더는 이어 하도록 둔다.
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            raise


def _describe(job: ExportJob, info: dict, elapsed: float, skipped: int) -> str:
    minutes = int(elapsed // 60)
    phase = info.get("phase")
    if phase == "function":
        state = f"함수 {info.get('seq', 0):,}/{info.get('total', 0):,}개를 내보냈다"
    elif phase == "tables":
        state = "함수를 모두 내보내고 표를 쓰는 중이다"
    elif phase == "prepare":
        state = "분석을 마치고 내보낼 준비를 하는 중이다"
    elif phase == "checkpoint":
        state = "이어 할 수 있게 데이터베이스를 저장하는 중이다"
    else:
        state = "IDA가 분석하는 중이다"
    late = f", 시간 상한 초과 {skipped}개" if skipped else ""
    return f"네이티브 내보내기: {job.source.name} {state} ({minutes}분 경과{late})"
