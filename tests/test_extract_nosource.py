"""원문을 얻지 못한 함수의 처리 (EXT-21, COV-07, AC-25).

디컴파일러가 함수로 만들지 못한 주소는 원문 없는 단위(`검토 불가`)로 등록된다. 다른 함수의 범위
안에 있는 것은 그 함수의 단위가 맡고, 그 밖의 것은 사용자가 면제할 수 있게 묻는다.
"""

from __future__ import annotations

import json

from sat.extract.classify import (
    EXCLUSIONS_JSON,
    INNER_LABEL,
    NO_SOURCE_PREFIX,
    OPTION_KEEP_UNREVIEWABLE,
)
from sat.extract.pipeline import run_extraction
from sat.models.records import ExclusionReason, Scope
from sat.orchestrator import stages
from sat.project import create_project
from sat.userreq.requests import OPTION_EXEMPT
from test_extract_native import all_units, fn, run_with_export

NO_FUNCTION = {"status": "no-function", "code": None, "ea": None, "text": "따로 만들 수 없다"}


def ghost(va: int, name: str) -> dict:
    """함수로 만들어지지 않은 주소의 기록. 크기가 0이고 원문이 없다."""
    return fn(va, name, "no-function", decompile=NO_FUNCTION, asm=[], size=0, chunks=[])


def inner(job):
    # `outer`는 0x1000부터 0x1020까지이고, `inside`의 주소 0x1018은 그 안에 있다.
    return (
        {},
        [fn(0x1000, "outer", size=0x20, chunks=[[0x1000, 0x1020]]), ghost(0x1018, "inside")],
        {},
    )


def stray(job):
    # `lost`의 주소는 어느 함수의 범위에도 들지 않는다.
    return ({}, [fn(0x1000, "outer"), ghost(0x1800, "lost")], {})


def by_name(project, name: str):
    return next(u for u in all_units(project) if u.symbol.startswith(name))


def no_source_requests(project) -> list:
    rows = project.store.query(
        "SELECT request_id FROM requests WHERE dedupe_key LIKE ? AND state = 'pending'",
        [NO_SOURCE_PREFIX + "%"],
    )
    return [project.requests.get(row["request_id"]) for row in rows]


def test_address_inside_another_function_is_left_to_that_unit(tmp_path, monkeypatch):
    with create_project(tmp_path / "projects", "demo") as project:
        run_with_export(project, monkeypatch, tmp_path, inner)
        assert by_name(project, "inside").scope is Scope.UNREVIEWABLE

        summary = run_extraction(project)
        unit = by_name(project, "inside")
        assert unit.scope is Scope.EXCLUDED
        assert unit.exclusion_reason is ExclusionReason.DUPLICATE
        assert "outer@0x1000" in unit.scope_evidence
        assert by_name(project, "outer").scope is Scope.IN_SCOPE
        assert any("따로 함수가 되지 못한 주소 1개" in note for note in summary.notes)
        assert no_source_requests(project) == []

        # 제외 목록에 사유와 함께 실린다 (AC-25).
        listing = json.loads(
            (project.directory / "evidence" / EXCLUSIONS_JSON).read_text(encoding="utf-8")
        )
        (entry,) = [item for item in listing if item["name"] == INNER_LABEL]
        assert entry["reason"] == ExclusionReason.DUPLICATE and entry["units"] == 1

        # 다시 실행해도 그대로이고, 분모에 들지 않는다.
        again = run_extraction(project)
        assert not any("따로 함수가 되지 못한" in note for note in again.notes)
        assert by_name(project, "inside").exclusion_reason is ExclusionReason.DUPLICATE
        assert stages.read_snapshot(project.store).total_units == 1


def test_function_without_source_is_asked_about_and_only_the_user_exempts_it(tmp_path, monkeypatch):
    """COV-07: 시스템이 스스로 면제하지 않는다. 묻지 않으면 G2가 끝내 열리지 않는다."""
    with create_project(tmp_path / "projects", "demo") as project:
        run_with_export(project, monkeypatch, tmp_path, stray)
        run_extraction(project)
        lost = by_name(project, "lost")
        assert lost.scope is Scope.UNREVIEWABLE
        (request,) = no_source_requests(project)
        assert request.blocking and request.affected_units == [lost.id]
        assert request.options == [OPTION_EXEMPT, OPTION_KEEP_UNREVIEWABLE]
        assert "lost@0x1800" in request.reason

        # 응답하기 전에는 다시 실행해도 요청이 늘지 않는다.
        run_extraction(project)
        assert [r.id for r in no_source_requests(project)] == [request.id]

        project.requests.respond(request.id, OPTION_EXEMPT)
        lost = by_name(project, "lost")
        assert lost.scope is Scope.EXCLUDED
        assert lost.exclusion_reason is ExclusionReason.EXEMPTED
        run_extraction(project)
        assert no_source_requests(project) == []
        assert by_name(project, "lost").exclusion_reason is ExclusionReason.EXEMPTED


def test_keeping_the_unit_is_not_asked_again_and_it_stays_in_the_denominator(tmp_path, monkeypatch):
    with create_project(tmp_path / "projects", "demo") as project:
        run_with_export(project, monkeypatch, tmp_path, stray)
        run_extraction(project)
        (request,) = no_source_requests(project)
        project.requests.respond(request.id, OPTION_KEEP_UNREVIEWABLE)

        run_extraction(project)
        assert no_source_requests(project) == []
        assert by_name(project, "lost").scope is Scope.UNREVIEWABLE
        assert stages.read_snapshot(project.store).total_units == 2


def test_address_inside_a_function_without_source_stays_unreviewable(tmp_path, monkeypatch):
    """감싼 함수에도 원문이 없으면 맡길 단위가 없다."""

    def make(job):
        outer = fn(
            0x1000,
            "outer",
            "no-function",
            decompile=NO_FUNCTION,
            asm=[],
            size=0x20,
            chunks=[[0x1000, 0x1020]],
        )
        return ({}, [outer, ghost(0x1018, "inside")], {})

    with create_project(tmp_path / "projects", "demo") as project:
        run_with_export(project, monkeypatch, tmp_path, make)
        run_extraction(project)
        assert by_name(project, "inside").scope is Scope.UNREVIEWABLE
        (request,) = no_source_requests(project)
        assert len(request.affected_units) == 2


# ---------------------------------------------------------------- 대체 단위의 호출 목록


def test_call_names_of_a_disassembly_unit_follow_the_text():
    """REV-22: 호출 목록은 워커가 보는 원문의 표기로 뽑는다.

    내보내기 기록의 이름은 연결용 함수를 건너 가리키는 함수의 것일 수 있다. 원문에 없는 이름을
    기준으로 삼으면 워커가 그것을 적을 수 없어 검증에서 늘 빠뜨린 것으로 센다.
    """
    from sat.extract.callgraph import asm_calls_at

    lines = [
        "; ==== sub_1000 | va 0x1000 | file offset 0x1000 | size 24 ====",
        "00001000  STP             X30, X19, [SP,#-0x10]!",
        "00001004  BL              sub_2000; 연결용 함수",
        "00001008  BL              .memcpy",
        "0000100C  BLR             X8",
        "00001010  B.NE            loc_1008",
        "00001014  RET",
    ]
    # 간접 호출(`BLR X8`)은 호출 그래프가 이름을 알 수 없어 넘기지 않는다.
    sites = {0x1004: "sub_3000", 0x1008: "memcpy", 0x2000: "elsewhere"}
    assert asm_calls_at(lines, 1, len(lines), sites) == [".memcpy", "sub_2000"]
    # 줄을 찾지 못한 호출은 기록의 이름이 원문에 있을 때만 쓴다.
    assert asm_calls_at(lines, 1, len(lines), {0x9000: "sub_2000", 0x9004: "ghost"}) == ["sub_2000"]
    assert asm_calls_at(lines, 1, len(lines), {}) == []
