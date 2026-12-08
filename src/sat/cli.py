"""명령줄 진입점."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Annotated

import typer

from sat import __version__
from sat.config import ConfigError, set_attack_surfaces
from sat.extract.base import ExtractionError
from sat.extract.inventory import add_target
from sat.extract.pipeline import run_extraction
from sat.models import export_schemas
from sat.ops.guard import AlreadyRunning, request_pause, run_guard
from sat.orchestrator import stages
from sat.orchestrator.stages import STAGE_NAMES, coverage
from sat.project import (
    ProjectError,
    ProjectSummary,
    create_project,
    list_projects,
    open_project,
    projects_root,
    status,
)
from sat.userreq.requests import RequestError
from sat.userreq.tools import ToolChecker

app = typer.Typer(
    help="SAT (so file Analysis Tool)",
    no_args_is_help=True,
    add_completion=False,
)

RootOption = Annotated[
    Path | None,
    typer.Option("--root", help="프로젝트들을 두는 디렉터리. 기본값은 ./projects 이다."),
]


def _version(value: bool) -> None:
    if value:
        typer.echo(f"sat {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version, is_eager=True, help="버전을 출력한다."),
    ] = False,
) -> None:
    pass


def _fail(message: str) -> typer.Exit:
    typer.echo(f"오류: {message}", err=True)
    return typer.Exit(code=1)


def _coverage_text(summary: ProjectSummary) -> str:
    cov = summary.coverage
    if cov.total_units == 0:
        return "검토 단위 없음"
    return f"{cov.percent:.1f}% ({cov.done_units}/{cov.total_units})"


def _progress(text: str) -> None:
    """오래 걸리는 명령이 지금 하는 일을 시각과 함께 한 줄로 알린다."""
    typer.echo(f"[{time.strftime('%H:%M:%S')}] {text}")


def _usage_line(usage: dict) -> str:
    """누적 사용량 한 줄. 캐시에서 읽은 입력 토큰은 입력 토큰에 든 몫이다."""
    cached = usage.get("cached_input_tokens")
    cached_text = f" (그 가운데 캐시 {cached:,})" if cached else ""
    return (
        f"누적 사용량: 호출 {usage['calls']}회, 입력 {usage['input_tokens']:,} 토큰{cached_text}, "
        f"출력 {usage['output_tokens']:,} 토큰, {usage['seconds']:.0f}초"
    )


@app.command()
def new(name: str, root: RootOption = None) -> None:
    """새 프로젝트를 만든다."""
    try:
        with create_project(projects_root(root), name) as project:
            typer.echo(f"프로젝트를 만들었다: {project.directory}")
    except (ProjectError, ConfigError, AlreadyRunning) as exc:
        raise _fail(str(exc)) from exc


@app.command(name="list")
def list_command(root: RootOption = None) -> None:
    """프로젝트 목록을 보여 준다."""
    summaries = list_projects(projects_root(root))
    if not summaries:
        typer.echo("프로젝트가 없다.")
        return
    for s in summaries:
        if s.error:
            typer.echo(f"{s.name}\t(읽지 못함: {s.error})")
            continue
        targets = ", ".join(s.targets) or "(대상 없음)"
        typer.echo(
            f"{s.name}\t{targets}\t{s.stage} {STAGE_NAMES[s.stage]}\t"
            f"커버리지 {_coverage_text(s)}\t마지막 작업 {s.last_activity or '-'}\t"
            f"대기 요청 {s.pending_requests}건"
        )


def _recheck_left_line(recheck: dict) -> str:
    return (
        f"  돌리지 않고 남긴 재검토: 청크 {recheck['remaining_work_units']}개, "
        f"단위 {recheck['remaining_units']}개"
    )


def _cross_line(cross: dict) -> str:
    """교차 확인의 결과를 한 줄로 적는다. 설정으로 꺼서 건너뛴 것은 그 수를 밝힌다."""
    results = ", ".join(f"{k} {v:,}건" for k, v in sorted(cross["by_result"].items()))
    line = (
        f"교차 확인: 작업 {cross['done']:,}/{cross['work_units']:,}개 완료, "
        f"끝내 실패 {cross['failed']:,}개" + (f" ({results})" if results else "")
    )
    if cross.get("status") == "건너뜀":
        line += (
            f"\n  설정(review.crosscheck)이 꺼져 있어 건너뛰었다: 확인하지 않은 대상 "
            f"{cross['remaining']:,}개, 그 가운데 등록된 발견 {cross['unchecked_findings']:,}건"
        )
    return line


@app.command(name="status")
def status_command(name: str, root: RootOption = None) -> None:
    """프로젝트의 단계, 게이트, 커버리지를 보여 준다."""
    try:
        with open_project(projects_root(root), name) as project:
            st = status(project)
            attack_surfaces = project.config.scope.attack_surfaces
            recheck = project.store.get_meta("recheck_result")
            cross = project.store.get_meta("crosscheck_result")
            escalation = project.store.get_meta("escalate_state")
            chain_lines = _chain_counts(project)
    except (ProjectError, ConfigError, AlreadyRunning) as exc:
        raise _fail(str(exc)) from exc
    s = st.summary
    typer.echo(f"프로젝트: {s.name}")
    typer.echo(f"대상: {', '.join(s.targets) or '(없음)'}")
    typer.echo(f"우선 공격 표면: {', '.join(attack_surfaces)}")
    typer.echo(f"단계: {s.stage} {STAGE_NAMES[s.stage]}")
    cov = coverage(st.snapshot)
    if cov.total_units == 0:
        typer.echo("커버리지: 검토 단위 없음")
    else:
        typer.echo(
            f"커버리지: {cov.percent:.1f}% (완료 {cov.done_units} / 전체 {cov.total_units}, "
            f"남은 단위 {cov.remaining_units})"
        )
    for gate in st.gates:
        typer.echo(f"{gate.name}: {'충족' if gate.open else '미충족'}")
        for reason in gate.reasons:
            typer.echo(f"  - {reason}")
    if recheck:
        typer.echo(f"표본 재검토: {recheck['status']} (표본 {recheck['sample_units']}개)")
        for kind, entry in sorted(recheck["by_kind"].items()):
            typer.echo(
                f"  {kind}: 재검토 {entry['rechecked']}/{entry['sampled']}개, "
                f"미탐률 {entry['miss_rate']:.1%}"
            )
        if recheck.get("remaining_units"):
            typer.echo(_recheck_left_line(recheck))
    if cross:
        typer.echo(_cross_line(cross))
    if escalation and escalation.get("finished"):
        typer.echo(
            f"취약점 키우기 탐색: 종료 ({escalation['reason']}, {escalation['round']}라운드)"
        )
    for line in chain_lines:
        typer.echo(line)
    if st.exclusions:
        typer.echo("분모에서 제외된 항목:")
        for label, count in st.exclusions.items():
            typer.echo(f"  - {label}: {count}")
    typer.echo(f"대기 중인 사용자 요청: {s.pending_requests}건")


@app.command()
def requests(
    name: str,
    root: RootOption = None,
    all_: Annotated[bool, typer.Option("--all", help="응답한 요청까지 모두 보여 준다.")] = False,
) -> None:
    """사용자 요청을 보여 준다."""
    try:
        with open_project(projects_root(root), name) as project:
            items = project.requests.history() if all_ else project.requests.pending()
    except (ProjectError, ConfigError, AlreadyRunning) as exc:
        raise _fail(str(exc)) from exc
    if not items:
        typer.echo("요청이 없다.")
        return
    for r in items:
        kind = "차단" if r.blocking else "비차단"
        typer.echo(f"[{r.id}] {r.type} ({kind})")
        typer.echo(f"  사유: {r.reason}")
        typer.echo(f"  할 일: {r.todo}")
        if r.error_text:
            typer.echo(f"  오류 내용: {r.error_text}")
        typer.echo(f"  선택지: {' / '.join(r.options)}")
        if r.response is not None:
            note = f" ({r.response_note})" if r.response_note else ""
            typer.echo(f"  응답: {r.response}{note} [{r.responded_at}]")


@app.command()
def respond(
    name: str,
    request_id: str,
    choice: Annotated[str, typer.Option("--choice", help="선택지 중 하나.")],
    note: Annotated[str | None, typer.Option("--note", help="덧붙일 메모.")] = None,
    root: RootOption = None,
) -> None:
    """사용자 요청에 응답한다."""
    try:
        with open_project(projects_root(root), name) as project:
            request = project.requests.respond(request_id, choice, note)
            stage = stages.read_snapshot(project.store).stage
            blocking = sum(1 for r in project.requests.pending() if r.blocking)
    except (ProjectError, ConfigError, RequestError) as exc:
        raise _fail(str(exc)) from exc
    typer.echo(f"{request.id}에 `{request.response}`로 응답했다.")
    if stage is stages.Stage.S1:
        left = f" 차단 요청이 {blocking}건 남아 있다." if blocking else ""
        typer.echo(
            f"코드 추출 단계의 응답은 추출을 다시 실행할 때 반영된다: `sat extract {name}`.{left}"
        )


@app.command()
def quota() -> None:
    """Codex 계정의 사용량 한도를 보여 준다. 마지막 호출 때 서버가 알려 준 값이다."""
    from datetime import datetime

    from sat.worker.codex import codex_rate_limits

    limits = codex_rate_limits()
    if limits is None:
        typer.echo("Codex의 세션 기록에서 사용량 한도를 찾지 못했다. 한 번 호출한 뒤 다시 본다.")
        return

    def local(moment: datetime) -> str:
        return moment.astimezone().strftime("%Y-%m-%d %H:%M")

    seen = limits.observed_at
    try:
        seen = local(datetime.fromisoformat(seen.replace("Z", "+00:00")))
    except ValueError:
        pass
    plan = f", 요금제 {limits.plan}" if limits.plan else ""
    typer.echo(f"Codex 사용량 한도 ({seen} 기준{plan})")
    for window in limits.windows:
        left = max(0.0, 100.0 - window.used_percent)
        reset = ""
        if window.resets_at:
            reset = f", {local(datetime.fromtimestamp(window.resets_at).astimezone())}에 초기화"
        typer.echo(f"  {window.label}: {window.used_percent:.0f}% 사용, {left:.0f}% 남음{reset}")
    typer.echo("토큰의 수가 아니라 요금제의 창마다 쓴 비율이다. 호출할 때마다 갱신된다.")


@app.command()
def tools(name: str, root: RootOption = None) -> None:
    """외부 도구의 가용성을 점검한다."""
    try:
        with open_project(projects_root(root), name) as project:
            statuses = ToolChecker(project.config).check_all()
    except (ProjectError, ConfigError, AlreadyRunning) as exc:
        raise _fail(str(exc)) from exc
    for s in statuses:
        detail = f" - {s.detail}" if s.detail else ""
        typer.echo(f"{s.name}: {s.state}{detail}")


@app.command()
def add(
    name: str,
    files: Annotated[list[Path], typer.Argument(help="대상 바이너리 (.so 따위의 ELF 파일).")],
    root: RootOption = None,
) -> None:
    """대상 바이너리를 프로젝트에 등록한다. 파일은 프로젝트 안으로 복사된다.

    직접 등록한 ELF 파일은 묻지 않고 대상 바이너리가 된다.
    """
    try:
        with open_project(projects_root(root), name) as project:
            for file in files:
                record = add_target(project, file)
                digest = record["sha256"][:16]
                typer.echo(f"등록: {record['name']} ({record['size']:,}바이트, sha256 {digest}…)")
    except (ProjectError, ConfigError, ExtractionError, AlreadyRunning) as exc:
        raise _fail(str(exc)) from exc


@app.command()
def targets(name: str, root: RootOption = None) -> None:
    """대상 바이너리의 목록과 ELF에서 읽은 보호 기법을 보인다."""
    try:
        with open_project(projects_root(root), name) as project:
            binaries = project.store.list_binaries()
            counts = project.store.get_meta("target_counts", {})
    except (ProjectError, ConfigError) as exc:
        raise _fail(str(exc)) from exc
    if not binaries:
        typer.echo("대상 바이너리가 없다. `sat add`로 등록하고 `sat extract`를 실행한다.")
    for binary in binaries:
        order = "빅 엔디언" if binary.big_endian else "리틀 엔디언"
        typer.echo(f"{binary.id}  {binary.name}  ({binary.size:,}바이트)")
        typer.echo(f"  형식: {binary.format}, {binary.machine} {binary.bits}비트 {order}")
        typer.echo(f"  sha256: {binary.sha256}")
        typer.echo(f"  빌드 식별자: {binary.build_id or '없음'}")
        typer.echo(f"  의존 라이브러리: {', '.join(binary.needed) or '없음'}")
        typer.echo(
            f"  심볼: {binary.symbol_source} (내보낸 함수 {binary.exported_functions}개, "
            f"가져온 심볼 {binary.imported_symbols}개)"
        )
        typer.echo("  보호 기법:")
        for item in binary.protections:
            typer.echo(f"    {item.label}: {item.state}. {item.detail}")
        for problem in binary.problems:
            typer.echo(f"  읽다가 막힌 곳: {problem}")
    left_out = {state: count for state, count in counts.items() if state != "대상"}
    if left_out:
        typer.echo("대상이 되지 않은 후보:")
        for state, count in left_out.items():
            typer.echo(f"  {state}: {count}개")


@app.command()
def extract(name: str, root: RootOption = None) -> None:
    """코드 추출(S1)을 실행한다. 대상을 실행하지 않으며 네트워크에 접근하지 않는다."""
    try:
        with open_project(projects_root(root), name) as project:
            summary = run_extraction(project, progress=_progress)
            file_rows = project.store.file_counts()
            unit_rows = project.store.unit_counts()
            blocking = len(project.requests.pending(blocking_only=True))
            gate = stages.gate_g1(stages.read_snapshot(project.store))
    except (ProjectError, ConfigError, ExtractionError, AlreadyRunning) as exc:
        raise _fail(str(exc)) from exc
    inv = summary.inventory
    typer.echo(f"인벤토리: 파일 {inv.files}개 (새로 들어오거나 바뀐 것 {inv.new_or_changed}개)")
    if inv.renamed:
        typer.echo(
            f"  이름이 다른 항목과 겹쳐 번호를 붙인 이름으로 풀어 둔 파일: {inv.renamed}개 "
            "(기록의 이름은 압축 파일 안의 이름 그대로이다)"
        )
    for line in summary.skipped:
        typer.echo(f"  건너뜀: {line}")
    typer.echo("파일 분류:")
    for row in file_rows:
        typer.echo(f"  {row['scope']}\t{row['file_type']}\t{row['n']}개\t{row['bytes']:,}바이트")
    typer.echo("추출기별 새 검토 단위:")
    for extractor, count in summary.units_added.items():
        typer.echo(f"  {extractor}: {count}개")
    for note in summary.notes:
        typer.echo(f"  {note}")
    typer.echo("검토 단위 현황:")
    for row in unit_rows:
        typer.echo(f"  {row['scope']}\t{row['code_kind']}\t{row['n']}개\t{row['lines']:,}줄")
    if summary.requests_created:
        typer.echo(f"새 사용자 요청: {', '.join(summary.requests_created)}")
    typer.echo(f"분류되지 않은 파일: {summary.unclassified_files}개")
    typer.echo(f"현재 단계: {summary.stage} {STAGE_NAMES[summary.stage]}")
    if summary.stage != stages.Stage.S1:
        return
    # 다음에 할 일을 한 줄로 알린다 (EXT-13).
    if blocking:
        typer.echo(
            f"다음: 응답을 기다리는 요청이 {blocking}건 있다. `sat requests {name}`으로 보고 "
            f"`sat respond {name} <요청 ID> --choice <선택지>`로 응답한 뒤 추출을 다시 실행한다."
        )
    elif gate.open:
        typer.echo(f"다음: `sat review {name}`으로 코드 검토를 시작한다.")
    elif gate.reasons == ("사용자가 검토 시작을 확인하지 않았다",):
        typer.echo(
            f"다음: 결과가 맞으면 `sat confirm {name}`으로 검토 시작을 확인하고 "
            f"`sat review {name}`을 실행한다."
        )
    else:
        typer.echo("다음: 남은 조건을 `sat status`로 확인한다. " + "; ".join(gate.reasons))


@app.command()
def confirm(name: str, root: RootOption = None) -> None:
    """추출 결과를 확인하고 코드 검토를 시작해도 된다고 표시한다 (EXT-13)."""
    try:
        with open_project(projects_root(root), name) as project:
            project.store.set_meta(stages.META_REVIEW_CONFIRMED, True)
            project.store.log_event("review_start_confirmed", {})
            stage = stages.try_advance(project.store)
            gate = stages.gate_g1(stages.read_snapshot(project.store))
    except (ProjectError, ConfigError, AlreadyRunning) as exc:
        raise _fail(str(exc)) from exc
    typer.echo("검토 시작을 확인했다.")
    if stage == stages.Stage.S1:
        typer.echo("아직 코드 추출 단계이다. 남은 조건:")
        for reason in gate.reasons:
            typer.echo(f"  - {reason}")
    else:
        typer.echo(f"현재 단계: {stage} {STAGE_NAMES[stage]}")


def _retry_failed_pilot(name: str, root: Path | None) -> None:
    from sat.ops.guard import acquire
    from sat.review.run import RestartError, retry_failed_pilot

    try:
        with open_project(projects_root(root), name) as project:
            lock = acquire(project, "review --retry-failed")
            try:
                count = retry_failed_pilot(project)
            finally:
                lock.unlink(missing_ok=True)
    except (ProjectError, ConfigError, AlreadyRunning, RestartError) as exc:
        raise _fail(str(exc)) from exc
    if not count:
        typer.echo("시험 실행에서 실패한 청크가 없다. 바뀐 것은 없다.")
        return
    typer.echo(
        f"실패한 청크 {count}개를 다시 시도하게 돌렸다. `sat review {name}`을 실행하면 "
        "그것만 다시 검토하고 예상치를 새로 낸다."
    )


def _restart_review(name: str, root: Path | None, yes: bool) -> None:
    from sat.ops.guard import acquire
    from sat.review.run import RestartError, restart_counts, restart_review

    try:
        with open_project(projects_root(root), name) as project:
            counts = restart_counts(project)
            typer.echo(
                f"지워지는 것: 작업 단위 {counts['work_units']:,}개, 검토 기록 "
                f"{counts['reviews']:,}건, 이 단계의 발견 {counts['findings']:,}건. "
                f"검토를 마친 단위 {counts['reviewed_units']:,}개가 미검토로 돌아간다."
            )
            typer.echo("추출 결과, 사용자가 면제한 단위, 누적 사용량은 그대로 둔다.")
            if not yes and not typer.confirm("코드 검토를 처음부터 다시 하게 되돌릴까?"):
                typer.echo("그만두었다. 바뀐 것은 없다.")
                return
            # 실행 중인 명령이 있으면 그 작업 큐를 건드리지 않는다.
            lock = acquire(project, "review --restart")
            try:
                restart_review(project)
            finally:
                lock.unlink(missing_ok=True)
    except (ProjectError, ConfigError, AlreadyRunning, RestartError) as exc:
        raise _fail(str(exc)) from exc
    typer.echo(f"되돌렸다. `sat review {name}`을 실행하면 시험 실행부터 다시 한다.")


def _select_attack_surfaces(project, selected: list[str], stage: str) -> None:
    """우선 조사할 공격 표면을 프로젝트에 저장하고, 이미 끝난 작업에는 닿지 않음을 알린다."""
    before = project.config.scope.attack_surfaces
    project.config = set_attack_surfaces(project.directory, tuple(selected))
    after = project.config.scope.attack_surfaces
    typer.echo(f"우선 공격 표면을 {', '.join(after)}(으)로 저장했다. 다음 실행에도 쓰인다.")
    if before == after:
        return
    done = project.store.scalar(
        "SELECT COUNT(*) FROM work_units WHERE stage LIKE ? AND state = 'done'", [f"{stage}%"]
    )
    if done:
        typer.echo(
            f"이 단계에서 이미 끝난 작업 {done}개는 앞선 선택({', '.join(before)})으로 처리했다. "
            "다시 하지 않는다. 보고서에는 두 선택을 함께 적는다.",
            err=True,
        )


@app.command()
def review(
    name: str,
    attack_surface: Annotated[
        list[str] | None,
        typer.Option(
            "--attack-surface",
            help="우선 조사할 공격 표면. 여러 번 지정 가능: all, exported-api, jni, "
            "file-parse, network, ipc, device, cli-env. 기본값은 all.",
        ),
    ] = None,
    restart: Annotated[
        bool,
        typer.Option(
            "--restart",
            help="검토 기록과 이 단계의 발견을 지우고 시험 실행부터 다시 하게 되돌린다. "
            "되돌리기만 하고 검토를 시작하지는 않는다.",
        ),
    ] = False,
    yes: Annotated[bool, typer.Option("--yes", help="--restart를 묻지 않고 진행한다.")] = False,
    retry_failed: Annotated[
        bool,
        typer.Option(
            "--retry-failed",
            help="시험 실행에서 끝내 실패한 청크만 다시 시도하게 돌린다. 돌리기만 하고 "
            "검토를 시작하지는 않는다.",
        ),
    ] = False,
    root: RootOption = None,
) -> None:
    """코드 검토(S2)를 실행한다. 멈춘 곳에서 다시 실행하면 이어서 진행한다.

    이 단계부터 디컴파일된 코드가 Codex CLI를 통해 LLM으로 전송된다.
    """
    from sat.review.run import META_USAGE, run_review
    from sat.worker.codex import CodexRunner, codex_config_sha256, codex_version

    if attack_surface and (restart or retry_failed):
        raise _fail("`--attack-surface`는 `--restart`, `--retry-failed`와 함께 쓸 수 없다")
    if restart:
        _restart_review(name, root, yes)
        return
    if retry_failed:
        _retry_failed_pilot(name, root)
        return
    try:
        with open_project(projects_root(root), name) as project:
            with run_guard(project, "review") as guard:
                if attack_surface:
                    _select_attack_surfaces(project, attack_surface, "S2")
                summary = run_review(
                    project,
                    CodexRunner(project.config),
                    codex_cli_version=codex_version(),
                    codex_config=codex_config_sha256(),
                    should_stop=guard.should_stop,
                )
            usage = project.store.get_meta(META_USAGE, {})
            cov = coverage(stages.read_snapshot(project.store))
            pending = len(project.requests.pending())
    except (ProjectError, ConfigError, AlreadyRunning) as exc:
        raise _fail(str(exc)) from exc
    typer.echo(f"결과: {summary.status}")
    if summary.message:
        typer.echo(f"  {summary.message}")
    typer.echo(
        f"이번 실행: 새로 계획한 청크 {summary.planned}개, 완료한 청크 {summary.completed}개, "
        f"실패한 시도 {summary.failed_attempts}회, 나눈 청크 {summary.split}개, "
        f"새 발견 {summary.findings}건"
    )
    if summary.unreviewable:
        typer.echo(f"검토 불가로 돌린 단위: {', '.join(summary.unreviewable)}")
    if summary.recheck is not None:
        recheck = summary.recheck
        typer.echo(f"표본 재검토: {recheck['status']} (표본 {recheck['sample_units']}개)")
        for kind, entry in sorted(recheck["by_kind"].items()):
            typer.echo(
                f"  {kind}: 재검토 {entry['rechecked']}/{entry['sampled']}개, 놓친 단위 "
                f"{entry['missed']}개, 미탐률 {entry['miss_rate']:.1%}"
            )
        if recheck["full_recheck_kinds"]:
            kinds = ", ".join(recheck["full_recheck_kinds"])
            typer.echo(f"  미탐률이 기준을 넘어 전체를 다시 검토한 종류: {kinds}")
        if recheck.get("remaining_units"):
            typer.echo(_recheck_left_line(recheck))
    if summary.crosscheck is not None:
        typer.echo(_cross_line(summary.crosscheck))
    typer.echo(f"커버리지: {cov.percent:.1f}% (완료 {cov.done_units} / 전체 {cov.total_units})")
    if usage:
        typer.echo(_usage_line(usage))
    typer.echo(f"대기 중인 사용자 요청: {pending}건")
    typer.echo(f"현재 단계: {summary.stage} {STAGE_NAMES[stages.Stage(summary.stage)]}")


@app.command()
def escalate(
    name: str,
    attack_surface: Annotated[
        list[str] | None,
        typer.Option(
            "--attack-surface",
            help="우선 연결할 외부 공격 표면. 여러 번 지정 가능. 선택값은 프로젝트에 저장된다.",
        ),
    ] = None,
    triage_only: Annotated[
        bool,
        typer.Option(
            "--triage-only",
            help="선별 평가까지만 하고 멈춘다. 영향 기준마다 남는 수와 묶음 수를 보여 준다.",
        ),
    ] = False,
    chain: Annotated[
        list[str] | None,
        typer.Option(
            "--chain",
            help=(
                "발생 가능성이 `확정(정적)`이 아닌 체인의 ID. 그 체인만 골라 확정과 영향 확대를 "
                "시도한다. 여러 번 줄 수 있다."
            ),
        ),
    ] = None,
    again: Annotated[
        list[str] | None,
        typer.Option(
            "--again",
            help=(
                "끝났거나 닫힌 묶음 작업의 ID. 같은 내용으로 한 번 더 돌린다. 반복 실패로 둘로 "
                "나뉜 묶음을 나누지 않은 꼴로 다시 맡길 때 쓴다. 여러 번 줄 수 있다."
            ),
        ),
    ] = None,
    root: RootOption = None,
) -> None:
    """취약점 키우기(S3)를 실행한다. 멈춘 곳에서 다시 실행하면 이어서 진행한다.

    발견을 엮어 체인을 구성하고, 빠진 고리를 찾고, 영향을 키운다.

    `--chain`을 주면 탐색을 이어가지 않는다. 지정한 체인만 원문을 끝까지 따라가 확정과 영향
    확대를 시도한다. `--again`을 주어도 탐색을 이어가지 않는다. 지정한 묶음 작업만 한 번 더
    돌린다.
    """
    from sat.escalate.run import (
        EscalateError,
        run_again,
        run_escalate,
        run_focus,
        triage_report,
    )
    from sat.review.run import META_USAGE
    from sat.worker.codex import CodexRunner, codex_config_sha256, codex_version

    if chain and triage_only:
        raise _fail("`--chain`과 `--triage-only`는 함께 쓸 수 없다")
    if again and (chain or triage_only):
        raise _fail("`--again`은 `--chain`이나 `--triage-only`와 함께 쓸 수 없다")
    try:
        with open_project(projects_root(root), name) as project:
            with run_guard(project, "escalate") as guard:
                if attack_surface:
                    _select_attack_surfaces(project, attack_surface, "S3")
                options = dict(
                    codex_cli_version=codex_version(),
                    codex_config=codex_config_sha256(),
                    should_stop=guard.should_stop,
                )
                if chain:
                    summary = run_focus(project, CodexRunner(project.config), chain, **options)
                elif again:
                    summary = run_again(project, CodexRunner(project.config), again, **options)
                else:
                    summary = run_escalate(
                        project, CodexRunner(project.config), triage_only=triage_only, **options
                    )
            usage = project.store.get_meta(META_USAGE, {})
            triage = triage_report(project) if summary.status == "선별 완료" else None
            chain_lines = _chain_counts(project)
            pending = len(project.requests.pending())
    except (ProjectError, ConfigError, AlreadyRunning, EscalateError) as exc:
        raise _fail(str(exc)) from exc
    typer.echo(f"결과: {summary.status}")
    if summary.message:
        typer.echo(f"  {summary.message}")
    if chain or again:
        _echo_focus(summary) if chain else _echo_again(summary)
        if usage:
            typer.echo(_usage_line(usage))
        typer.echo(f"현재 단계: {summary.stage} {STAGE_NAMES[stages.Stage(summary.stage)]}")
        return
    typer.echo(
        f"이번 실행: 새로 계획한 작업 {summary.planned}개, 완료한 작업 {summary.completed}개, "
        f"실패한 시도 {summary.failed_attempts}회, 나눈 작업 {summary.split}개"
    )
    for problem in summary.control_problems:
        typer.echo(f"통제 인자 명세에서 받지 않은 항목: {problem}", err=True)
    if summary.bundle_plan:
        plan = summary.bundle_plan
        typer.echo(
            f"묶음 계획: 묶음 {plan['bundles']:,}개, 발견 {plan['findings']:,}건, 발견 하나가 "
            f"실린 평균 횟수 {plan['average_repeat']:.2f}회, 진입점 후보에서 닿지 않은 발견 "
            f"{plan['unassigned']:,}건"
        )
    typer.echo(f"라운드: {summary.round}")
    if summary.finish_reason:
        typer.echo(f"탐색 종료 사유: {summary.finish_reason}")
    for line in chain_lines:
        typer.echo(line)
    if triage and triage["triaged"]:
        typer.echo(
            f"선별 평가: {triage['triaged']:,}건 (이어 붙일 재료로 본 것 {triage['chainable']:,}건)"
        )
        impact = ", ".join(f"{k} {v:,}" for k, v in triage["by_impact"].items())
        likelihood = ", ".join(f"{k} {v:,}" for k, v in triage["by_likelihood"].items() if v)
        typer.echo(f"  영향: {impact}")
        typer.echo(f"  발생 가능성: {likelihood}")
        typer.echo("  영향 기준(escalate.chain_min_impact)마다 체인 구성에 남는 수:")
        for grade, row in triage["by_threshold"].items():
            typer.echo(
                f"    {grade} 이상: 남는 부실 코드 {row['kept']:,}건, 걸러지는 것 "
                f"{row['dropped']:,}건, 묶음 {row['bundles']:,}개"
            )
    if usage:
        typer.echo(_usage_line(usage))
    typer.echo(f"대기 중인 사용자 요청: {pending}건")
    typer.echo(f"현재 단계: {summary.stage} {STAGE_NAMES[stages.Stage(summary.stage)]}")


def _echo_again(summary) -> None:
    """한 번 더 돌린 묶음 작업마다 결과를 보여 준다."""
    for item in summary.again:
        typer.echo(f"{item['origin']} → {item['work_unit']}: {item['state']}")
        if item["state"] == "실패":
            typer.echo(f"  마지막 오류: {item['error']}")
            continue
        if item["new_findings"]:
            typer.echo(f"  새로 찾은 발견: {', '.join(item['new_findings'])}")
        if item["new_chains"]:
            typer.echo(f"  새로 만든 체인: {', '.join(item['new_chains'])}")
        if item["replaced_chains"]:
            typer.echo(f"  고쳐 쓴 체인: {', '.join(item['replaced_chains'])}")
        if item["merged_chains"]:
            typer.echo(f"  이미 있어 그대로 둔 체인: {', '.join(item['merged_chains'])}")
    if any(item["new_chains"] or item["replaced_chains"] for item in summary.again):
        typer.echo(
            "체인이 생기거나 바뀌었다. 성립한 체인의 영향 확대는 옵션 없는 `sat escalate`가 "
            "하고, 보고서에는 `sat report`로 반영한다."
        )


def _echo_focus(summary) -> None:
    """지정한 체인마다 앞뒤의 상태와 등급을 보여 준다 (ESC-23)."""
    for item in summary.focus:
        typer.echo(f"{item['chain_id']} ({item['work_unit']}): {item['state']}")
        if item["state"] == "실패":
            typer.echo(f"  마지막 오류: {item['error']}")
            continue
        if item["state"] != "완료":
            continue
        if item["changed"]:
            typer.echo(f"  앞: {item['before']}")
            typer.echo(f"  뒤: {item['after']}")
        else:
            typer.echo(f"  바뀌지 않음: {item['after']}")
        if item["new_findings"]:
            typer.echo(f"  새로 찾은 발견: {', '.join(item['new_findings'])}")
        if item["new_chains"]:
            typer.echo(f"  결합해 새로 만든 체인: {', '.join(item['new_chains'])}")
    if any(item["changed"] or item["new_chains"] for item in summary.focus):
        typer.echo("체인이 바뀌었다. 보고서에 반영하려면 `sat report`를 실행한다.")


def _chain_counts(project) -> list[str]:
    """체인과 단독 평가의 수를 상태와 등급별로 센다."""
    store = project.store
    lines = []
    rows = store.query(
        "SELECT status, likelihood, impact, COUNT(*) AS n FROM chains "
        "GROUP BY status, likelihood, impact ORDER BY status, likelihood, impact"
    )
    total = sum(row["n"] for row in rows)
    if total:
        lines.append(f"체인: {total}건")
        for row in rows:
            lines.append(
                f"  {row['status']} | 발생 가능성 {row['likelihood']} | 영향 {row['impact']}: "
                f"{row['n']}건"
            )
    if total:
        from sat.escalate.status import counts

        standing = counts(store.list_chains())["by_standing"]
        lines.append("  공격자 구분: " + ", ".join(f"{k} {v}건" for k, v in standing.items()))
    solo = store.query(
        "SELECT likelihood, impact, COUNT(*) AS n FROM assessments "
        "GROUP BY likelihood, impact ORDER BY likelihood, impact"
    )
    if solo:
        lines.append(f"단독 평가: {sum(row['n'] for row in solo)}건")
        for row in solo:
            lines.append(f"  발생 가능성 {row['likelihood']} | 영향 {row['impact']}: {row['n']}건")
    return lines


@app.command()
def chains(name: str, root: RootOption = None) -> None:
    """등록된 체인을 보여 준다."""
    try:
        with open_project(projects_root(root), name) as project:
            items = project.store.list_chains()
    except (ProjectError, ConfigError, AlreadyRunning) as exc:
        raise _fail(str(exc)) from exc
    if not items:
        typer.echo("등록된 체인이 없다.")
        return
    for chain in items:
        typer.echo(
            f"[{chain.id}] {chain.status} | 발생 가능성 {chain.likelihood.grade} | "
            f"영향 {chain.impact.grade}"
        )
        typer.echo(f"  가설: {chain.hypothesis}")
        typer.echo(f"  공격자 전제: {', '.join(chain.attacker_model)}")
        if chain.attacker_standing is not None:
            typer.echo(f"  공격자 구분: {chain.attacker_standing}")
        if chain.controller is not None:
            typer.echo(f"  출발 값을 정하는 쪽: {chain.controller.who}")
        for assumption in chain.caller_assumptions:
            state = f"풀림({assumption.resolution})" if assumption.resolved else "풀리지 않음"
            typer.echo(
                f"  호출자 가정 [{assumption.kind}] {state}: {assumption.function}의 "
                f"{assumption.position} ({assumption.extent})"
            )
        if chain.policy_scope is not None:
            typer.echo(f"  제보 범위: {chain.policy_scope.scope} ({chain.policy_scope.reason})")
        for number, link in enumerate(chain.links, start=1):
            mark = "확인함" if link.verified else "확인하지 못함"
            typer.echo(f"  고리 {number}: {link.finding_id} ({mark}) → {link.gains}")
        for missing in chain.missing_links:
            typer.echo(f"  빠진 고리: {missing.precondition} → {missing.capability}")
        if chain.status_reason:
            typer.echo(f"  사유: {chain.status_reason}")


@app.command()
def trace(
    name: str,
    chain: Annotated[
        list[str] | None,
        typer.Option(
            "--chain", help="추적할 체인의 ID. 여러 번 줄 수 있다. 없으면 조건부 체인 모두이다."
        ),
    ] = None,
    up: Annotated[
        int, typer.Option("--up", min=1, help="호출자 쪽으로 거슬러 올라가는 걸음 수.")
    ] = 6,
    down: Annotated[
        int,
        typer.Option(
            "--down", min=0, help="만난 호출자에서 입력을 읽는 함수까지 내려가는 걸음 수."
        ),
    ] = 2,
    max_nodes: Annotated[
        int, typer.Option("--max-nodes", min=1, help="가정 하나에서 보는 단위의 수.")
    ] = 20000,
    table_slots: Annotated[
        int, typer.Option("--table-slots", min=0, help="이보다 칸이 많은 표는 건너지 않는다.")
    ] = 64,
    paths: Annotated[int, typer.Option("--paths", min=1, help="종류마다 적는 경로의 수.")] = 5,
    detail: Annotated[
        bool, typer.Option("--detail", help="입력을 읽는 함수까지의 경로를 모두 보인다.")
    ] = False,
    as_json: Annotated[bool, typer.Option("--json", help="결과를 JSON으로 낸다.")] = False,
    root: RootOption = None,
) -> None:
    """조건부 체인의 호출자 가정을 호출 관계에서 거슬러 올라가 진입 경로의 후보를 찾는다.

    모델을 부르지 않고 체인의 상태를 바꾸지 않는다. 경로는 후보이며, 값이 그 경로로 전달되는지는
    보지 않는다.
    """
    from sat.escalate import entrytrace

    limits = entrytrace.Limits(
        up=up, down=down, max_nodes=max_nodes, table_slots=table_slots, paths=paths
    )
    try:
        with open_project(projects_root(root), name) as project:
            try:
                selected = entrytrace.select_chains(project, chain)
            except KeyError as exc:
                raise _fail(f"그런 체인이 없다: {exc.args[0]}") from exc
            if not selected:
                typer.echo("조건부 체인이 없다.")
                return
            result = entrytrace.trace_chains(project, selected, limits)
    except (ProjectError, ConfigError, AlreadyRunning) as exc:
        raise _fail(str(exc)) from exc
    if as_json:
        typer.echo(json.dumps(result, ensure_ascii=False, indent=2))
        return
    for line in entrytrace.describe(result, detail=detail):
        typer.echo(line)


@app.command()
def reject(
    name: str,
    finding_id: str,
    reason: Annotated[str, typer.Option("--reason", help="오탐으로 보는 사유.")],
    root: RootOption = None,
) -> None:
    """발견을 오탐으로 표시한다. 그 발견을 쓴 체인만 다시 평가하게 된다."""
    from sat.escalate.run import EscalateError, reject_finding

    try:
        with open_project(projects_root(root), name) as project:
            affected = reject_finding(project, finding_id, reason)
            stage = stages.read_snapshot(project.store).stage
    except (ProjectError, ConfigError, EscalateError) as exc:
        raise _fail(str(exc)) from exc
    typer.echo(f"{finding_id}을 오탐으로 표시했다. 이 발견은 조합에서 빠진다.")
    if affected:
        typer.echo(f"다시 평가할 체인: {', '.join(affected)}")
        typer.echo(f"`sat escalate {name}`를 실행하면 이 체인만 다시 평가한다.")
    else:
        typer.echo("이 발견을 고리로 쓴 체인은 없다.")
    typer.echo(f"현재 단계: {stage} {STAGE_NAMES[stage]}")


@app.command()
def report(name: str, root: RootOption = None) -> None:
    """보고서 작성(S4)을 실행한다. 종합 보고서와 취약점 보고서를 쓰고 대조한다."""
    from sat.report.run import run_report
    from sat.review.run import META_USAGE
    from sat.worker.codex import CodexRunner, codex_config_sha256, codex_version

    try:
        with open_project(projects_root(root), name) as project:
            with run_guard(project, "report") as guard:
                summary = run_report(
                    project,
                    CodexRunner(project.config),
                    codex_cli_version=codex_version(),
                    codex_config=codex_config_sha256(),
                    should_stop=guard.should_stop,
                )
            usage = project.store.get_meta(META_USAGE, {})
            pending = len(project.requests.pending())
            folder = project.directory / "evidence" / "reports"
    except (ProjectError, ConfigError, AlreadyRunning) as exc:
        raise _fail(str(exc)) from exc
    typer.echo(f"결과: {summary.status}")
    if summary.message:
        typer.echo(f"  {summary.message}")
    typer.echo(
        f"이번 실행: 새로 계획한 보고서 {summary.planned}개, 대조를 통과한 보고서 "
        f"{summary.completed}개, 불합격한 시도 {summary.failed_attempts}회"
    )
    if summary.files:
        typer.echo(f"보고서 폴더: {folder}")
        for filename in summary.files:
            typer.echo(f"  {filename}")
    if usage:
        typer.echo(_usage_line(usage))
    typer.echo(f"대기 중인 사용자 요청: {pending}건")
    typer.echo(f"현재 단계: {summary.stage} {STAGE_NAMES[stages.Stage(summary.stage)]}")


@app.command()
def export(name: str, root: RootOption = None) -> None:
    """레코드, 스키마, 안내 문서를 증적 묶음에 내보낸다. 어느 단계에서든 쓸 수 있다."""
    from sat.report.export import export_evidence

    try:
        with open_project(projects_root(root), name) as project:
            summary = export_evidence(project)
            folder = project.directory / "evidence"
    except (ProjectError, ConfigError, AlreadyRunning) as exc:
        raise _fail(str(exc)) from exc
    typer.echo(f"증적 묶음: {folder}")
    typer.echo(
        f"새로 쓴 파일 {summary.written}개, 그대로인 파일 {summary.unchanged}개, "
        f"지운 파일 {summary.removed}개"
    )
    for table, count in sorted(summary.counts.items()):
        typer.echo(f"  {table}: {count:,}건")


@app.command(name="verify-evidence")
def verify_evidence(
    name: str,
    count: Annotated[int | None, typer.Option("--count", help="물어볼 발견의 수.")] = None,
    moved: Annotated[
        bool, typer.Option("--moved", help="묶음을 다른 경로에 두고 점검한다 (AC-09).")
    ] = False,
    root: RootOption = None,
) -> None:
    """문맥이 없는 새 세션에 증적 묶음만 주고 발견을 설명하게 해 레코드와 대조한다."""
    from sat.report.export import export_evidence
    from sat.report.query_check import run_query_check
    from sat.worker.codex import CodexRunner

    try:
        with open_project(projects_root(root), name) as project:
            export_evidence(project)
            outcome = run_query_check(
                project, CodexRunner(project.config), count=count, moved=moved
            )
    except (ProjectError, ConfigError, AlreadyRunning) as exc:
        raise _fail(str(exc)) from exc
    typer.echo(f"점검 방식: {outcome['method']}")
    typer.echo(f"물어본 발견 {outcome['asked']}개 중 {outcome['passed']}개가 레코드와 일치했다.")
    for item in outcome["items"]:
        typer.echo(f"  {item['finding_id']}: {'일치' if item['ok'] else '불일치'}")
        for problem in item["problems"]:
            typer.echo(f"    - {problem}")
    if outcome["passed"] != outcome["asked"]:
        raise typer.Exit(code=1)


@app.command()
def restore(
    name: str,
    finding_id: str,
    reason: Annotated[str, typer.Option("--reason", help="되돌리는 사유.")] = "",
    root: RootOption = None,
) -> None:
    """발견의 오탐 표시를 되돌린다."""
    from sat.escalate.run import EscalateError, restore_finding

    try:
        with open_project(projects_root(root), name) as project:
            affected = restore_finding(project, finding_id, reason)
            stage = stages.read_snapshot(project.store).stage
    except (ProjectError, ConfigError, EscalateError) as exc:
        raise _fail(str(exc)) from exc
    typer.echo(f"{finding_id}의 오탐 표시를 되돌렸다. 이 발견은 조합에 돌아온다.")
    if affected:
        typer.echo(f"다시 평가할 체인: {', '.join(affected)}")
    typer.echo(f"현재 단계: {stage} {STAGE_NAMES[stage]}")


@app.command()
def dashboard(
    port: Annotated[int, typer.Option("--port", help="열 포트.")] = 8765,
    tailscale: Annotated[
        bool,
        typer.Option(
            "--tailscale",
            help="이 기기의 Tailscale 주소에도 연다. 같은 tailnet의 기기에서 접속할 수 있다.",
        ),
    ] = False,
    root: RootOption = None,
) -> None:
    """대시보드를 연다. 기본은 이 기기의 로컬 주소(127.0.0.1)에서만 접속할 수 있다."""
    from sat.config import DASHBOARD_HOST
    from sat.dashboard.app import TailnetError, detect_tailnet, run_dashboard

    tailnet = None
    if tailscale:
        try:
            tailnet = detect_tailnet()
        except TailnetError as exc:
            raise _fail(str(exc)) from exc
    typer.echo(f"대시보드: http://{DASHBOARD_HOST}:{port}/ (멈추려면 Ctrl+C)")
    if tailnet is not None:
        for address in tailnet.addresses:
            shown = f"[{address}]" if ":" in address else address
            typer.echo(f"  tailnet: http://{shown}:{port}/")
        for name in tailnet.names[:1]:
            typer.echo(f"  tailnet: http://{name}:{port}/")
        typer.echo(
            "  같은 tailnet의 기기는 로그인 없이 발견을 보고 요청에 응답할 수 있다. "
            "다른 사람과 함께 쓰는 tailnet이면 켜지 않는다."
        )
    try:
        run_dashboard(projects_root(root), port, tailnet)
    except OSError as exc:
        raise _fail(f"대시보드를 열지 못했다: {exc}") from exc


def _print_resume_summary(summary) -> None:
    """OPS-10: 재개 요약."""
    typer.echo(f"프로젝트: {summary.name}")
    typer.echo(f"현재 단계: {summary.stage.value} {summary.stage_name}")
    last = summary.last_event_at or "-"
    typer.echo(f"마지막 작업: {last}" + (f" ({summary.last_event})" if summary.last_event else ""))
    if summary.last_stop_at:
        typer.echo(f"마지막 중단: {summary.last_stop_at} ({summary.last_stop_reason})")
    cov = summary.coverage
    typer.echo(
        f"커버리지: {cov.percent:.1f}% (완료 {cov.done_units} / 전체 {cov.total_units}, "
        f"남은 단위 {cov.remaining_units})"
    )
    if summary.work_units:
        states = ", ".join(
            f"{state} {count}" for state, count in sorted(summary.work_units.items())
        )
        typer.echo(f"이 단계의 작업 단위: {states}")
    typer.echo(f"대기 중인 사용자 요청: {len(summary.pending_requests)}건")
    for request in summary.pending_requests:
        mark = "차단" if request.blocking else "비차단"
        typer.echo(
            f"  [{request.id}] {request.type} ({mark}) {request.reason.splitlines()[0][:80]}"
        )
    typer.echo("다음에 할 일:")
    for step in summary.next_steps:
        typer.echo(f"  - {step}")


@app.command()
def resume(
    name: str,
    single_stage: Annotated[
        bool, typer.Option("--one-stage", help="현재 단계만 실행하고 다음 단계로 넘어가지 않는다.")
    ] = False,
    root: RootOption = None,
) -> None:
    """중단된 프로젝트를 이어서 진행한다. 재개 요약을 보여 주고 점검한 뒤 남은 일을 실행한다."""
    from sat.ops.driver import resume as run_resume
    from sat.resume import resume_summary
    from sat.worker.codex import CodexRunner, codex_config_sha256, codex_version

    try:
        with open_project(projects_root(root), name) as project:
            _print_resume_summary(resume_summary(project))
            typer.echo("")
            with run_guard(project, "resume") as guard:
                outcome = run_resume(
                    project,
                    CodexRunner(project.config),
                    should_stop=guard.should_stop,
                    codex_cli_version=codex_version(),
                    codex_config=codex_config_sha256(),
                    single_stage=single_stage,
                )
            after = resume_summary(project)
    except (ProjectError, ConfigError, ExtractionError, AlreadyRunning) as exc:
        raise _fail(str(exc)) from exc
    check = outcome.check
    if check is not None:
        for line in check.blockers:
            typer.echo(f"진행을 막음: {line}")
        if check.changes:
            typer.echo("마지막 실행과 달라진 것:")
            for line in check.changes:
                typer.echo(f"  - {line}")
        if check.request is not None:
            typer.echo(f"판단 요청 {check.request.id}을 만들었다. 응답한 뒤 다시 재개한다.")
        if check.stopped_by_user:
            typer.echo("이 변경으로는 진행하지 않기로 응답되어 있다.")
    for stage, result, message in outcome.steps:
        typer.echo(
            f"{stage} {STAGE_NAMES[stages.Stage(stage)]}: {result}"
            + (f" ({message})" if message else "")
        )
    typer.echo(f"현재 단계: {after.stage.value} {after.stage_name}")
    typer.echo("다음에 할 일:")
    for step in after.next_steps:
        typer.echo(f"  - {step}")
    if check is not None and check.blockers:
        raise typer.Exit(code=1)


@app.command()
def pause(name: str, root: RootOption = None) -> None:
    """실행 중인 명령을 일시 정지한다. 진행 중인 작업 단위가 끝나면 멈춘다."""
    try:
        with open_project(projects_root(root), name) as project:
            request_pause(project)
    except (ProjectError, ConfigError, AlreadyRunning) as exc:
        raise _fail(str(exc)) from exc
    typer.echo("일시 정지를 요청했다. 실행 중인 명령은 진행 중인 작업 단위를 끝낸 뒤 멈춘다.")
    typer.echo(f"이어서 하려면 `sat resume {name}`을 실행한다.")


@app.command()
def netcheck(
    name: str,
    dns_log: Annotated[
        Path | None,
        typer.Option("--dns-log", help="실행하는 동안 따로 받아 둔 DNS 질의 기록 (tcpdump 출력)."),
    ] = None,
    root: RootOption = None,
) -> None:
    """실행 중에 기록한 통신 상대를 대상의 서버 주소 목록과 대조한다 (AC-10)."""
    from sat.ops.netmon import HOSTS_JSON
    from sat.ops.netmon import netcheck as run_netcheck

    try:
        with open_project(projects_root(root), name) as project:
            result = run_netcheck(project, dns_log)
    except (ProjectError, ConfigError, OSError) as exc:
        raise _fail(str(exc)) from exc
    typer.echo(f"대상에서 뽑은 서버 주소: {result['app_hosts']}개 (evidence/{HOSTS_JSON})")
    typer.echo(f"실행 중에 연결을 살핀 횟수: {result['samples']}회")
    typer.echo(f"기록된 연결 상대: {len(result['observed'])}개")
    for peer in result["observed"]:
        typer.echo(f"  {peer}")
    if result["dns_log"]:
        typer.echo(f"DNS 질의 기록 {result['dns_log']}: 이름 {result['queried_names']}개")
        if result["other_names"]:
            typer.echo(
                f"  대상과도, 시스템이 쓰는 상대와도 무관한 이름 {len(result['other_names'])}개 "
                "(이 기기의 다른 프로그램이 조회한 것일 수 있다)"
            )
    for line in result["ambiguous"]:
        typer.echo(f"가려낼 수 없음: {line}")
    if result["violations"]:
        for line in result["violations"]:
            typer.echo(f"위반: {line}")
        raise typer.Exit(code=1)
    typer.echo("대상의 서버 주소로 나간 통신은 기록에서 발견되지 않았다.")


@app.command()
def evaluate(
    name: str,
    answers: Annotated[Path, typer.Argument(help="정답 파일 (JSON).")],
    label: Annotated[str | None, typer.Option("--label", help="이 평가에 붙일 이름.")] = None,
    root: RootOption = None,
) -> None:
    """실행 결과를 정답과 대조한다. 정답 항목마다 성립, 기록만, 놓침으로 가른다 (EVL-03)."""
    from sat.evaluate.run import EvaluationError, counts
    from sat.evaluate.run import evaluate as run_evaluate

    try:
        with open_project(projects_root(root), name) as project:
            result = run_evaluate(project, answers, label=label)
    except (ProjectError, ConfigError, EvaluationError) as exc:
        raise _fail(str(exc)) from exc
    typer.echo(f"평가: {result.label}")
    typer.echo(f"앱: {result.app} | 모델: {result.model} ({result.reasoning_effort})")
    versions = ", ".join(f"{stage} {version}" for stage, version in result.prompt_versions.items())
    typer.echo(f"프롬프트 판본: {versions}")
    for item in result.results:
        matched = f" ({', '.join(item.matched_ids)})" if item.matched_ids else ""
        typer.echo(f"  [{item.answer_id}] {item.outcome.value}: {item.title}{matched}")
    summary = ", ".join(f"{outcome} {count}건" for outcome, count in counts(result).items())
    typer.echo(f"합계: {summary}")
    typer.echo(f"정답에 없는 부실 코드: {result.extra_findings}건")


@app.command()
def evaluations(
    names: Annotated[
        list[str], typer.Argument(help="프로젝트 이름. 여러 개를 적으면 나란히 놓는다.")
    ],
    root: RootOption = None,
) -> None:
    """기록된 평가를 정답 항목별로 나란히 보여 준다 (EVL-04)."""
    from sat.evaluate.run import compare, list_evaluations

    found = []
    try:
        for name in names:
            with open_project(projects_root(root), name) as project:
                found += list_evaluations(project)
    except (ProjectError, ConfigError, AlreadyRunning) as exc:
        raise _fail(str(exc)) from exc
    if not found:
        typer.echo("기록된 평가가 없다.")
        return
    for number, evaluation in enumerate(found, start=1):
        versions = ", ".join(f"{s} {v}" for s, v in evaluation.prompt_versions.items())
        typer.echo(
            f"({number}) {evaluation.label} | 모델 {evaluation.model} "
            f"({evaluation.reasoning_effort}) | {versions}"
        )
    table = compare(found)
    typer.echo("")
    for row in table["rows"]:
        cells = " | ".join(f"({n}) {outcome}" for n, outcome in enumerate(row["outcomes"], start=1))
        typer.echo(f"[{row['answer_id']}] {row['title']}: {cells}")
    typer.echo("")
    for number, (count, extra) in enumerate(zip(table["counts"], table["extra"], strict=True), 1):
        summary = ", ".join(f"{outcome} {value}" for outcome, value in count.items())
        typer.echo(f"({number}) {summary}, 정답에 없는 부실 코드 {extra}")


@app.command()
def unexempt(
    name: str,
    unit_id: str,
    reason: Annotated[str, typer.Option("--reason", help="면제를 거두는 사유.")] = "",
    root: RootOption = None,
) -> None:
    """면제했던 검토 단위를 다시 검토 대상으로 되돌린다."""
    from sat.review.run import ExemptionError, withdraw_exemption

    try:
        with open_project(projects_root(root), name) as project:
            withdraw_exemption(project, unit_id, reason)
            stage = stages.read_snapshot(project.store).stage
    except (ProjectError, ConfigError, ExemptionError) as exc:
        raise _fail(str(exc)) from exc
    typer.echo(f"{unit_id}의 면제를 거두었다. 다시 검토 대상이다.")
    typer.echo(f"현재 단계: {stage} {STAGE_NAMES[stage]}")
    typer.echo(f"`sat review {name}`을 실행하면 이 단위를 검토한다.")


@app.command()
def unit(name: str, unit_id: str, root: RootOption = None) -> None:
    """검토 단위 하나의 정보와 검토 이력을 보여 준다 (NFR-06)."""
    try:
        with open_project(projects_root(root), name) as project:
            record = project.store.get_unit(unit_id)
            rows = project.store.query(
                "SELECT data FROM reviews WHERE unit_id = ? ORDER BY id", [unit_id]
            )
    except (ProjectError, ConfigError, AlreadyRunning) as exc:
        raise _fail(str(exc)) from exc
    if record is None:
        raise _fail(f"없는 검토 단위이다: {unit_id}")
    typer.echo(f"{record.id}  {record.symbol}")
    typer.echo(f"  위치: {record.bundle_path} {record.line_start}-{record.line_end}행")
    typer.echo(f"  종류: {record.code_kind} / {record.kind}, 층 {record.layer}")
    reason = f" ({record.exclusion_reason})" if record.exclusion_reason else ""
    typer.echo(f"  분류: {record.scope}{reason}. {record.scope_evidence or ''}")
    typer.echo(f"  검토 상태: {record.review_state}")
    for row in rows:
        data = json.loads(row["data"])
        typer.echo(
            f"  - {data['finished_at']} 세션 {data['session_id']} 작업 단위 {data['work_unit_id']} "
            f"조각 {data['part']}: {data['verdict']}. {data['summary']}"
        )
        if data["finding_ids"]:
            typer.echo(f"    발견: {', '.join(data['finding_ids'])}")


@app.command()
def schemas(
    out: Annotated[Path, typer.Option("--out", help="스키마 파일을 쓸 디렉터리.")] = Path(
        "schemas"
    ),
) -> None:
    """레코드와 워커 출력의 JSON 스키마 파일을 쓴다."""
    written = export_schemas(out)
    typer.echo(f"스키마 파일 {len(written)}개를 {out}에 썼다.")
