"""적힌 함수 이름을 검토 단위로 푸는 것 (CTX-05, CTX-06).

실제 추출 결과의 식별자는 `이름@0x주소` 꼴이고 C++ 함수는 맹글링된 기호이다. 워커와 사용자는
풀어 쓴 이름으로 적는다. 그 둘이 맞물려야 통제 인자 명세가 호출자 가정을 푼다.
"""

from __future__ import annotations

import json

import pytest

from helpers import LIBRARY, SHA, make_unit
from sat.escalate import control, entrytrace
from sat.escalate.funcnames import FunctionNames, normalize_function
from sat.escalate.status import REASON_NO_CONTROLLER
from sat.extract.native import FUNCTIONS_INDEX, LIBRARIES_JSON
from sat.models.records import Binary, ResolutionKind
from test_entrytrace import assumption, save_chain

BINARY_ID = "B-000001"
ROOT = "extracted/native/demo"
REMOTE = "원격 입력 제공자"
# 단위 번호 → (맹글링된 기호, 풀어 쓴 이름, 연결용 함수인가). 주소는 0x1000 * n이다.
FUNCTIONS = {
    1: (
        "_ZN7android14MPEG4Extractor10parseChunkEPli",
        "android::MPEG4Extractor::parseChunk(long *,int)",
        False,
    ),
    2: ("_ZN7android4heif3Box10parseChunkEPl", "android::heif::Box::parseChunk(long *)", False),
    3: (
        "_ZN7android4heif7IprpBox11onChunkDataEjlm",
        "android::heif::IprpBox::onChunkData(uint,long,ulong)",
        False,
    ),
    # 제어 흐름 무결성이 본체를 `.cfi`로 옮기고, 원래 이름에는 건너뛰는 함수를 남긴 꼴.
    4: (
        "_ZN7androidL15CreateExtractorEPNS_11CDataSourceEPv.cfi",
        "android::CreateExtractor(android::CDataSource *,void *) [clone]",
        False,
    ),
    5: (
        "_ZN7androidL15CreateExtractorEPNS_11CDataSourceEPv",
        "android::CreateExtractor(android::CDataSource *,void *)",
        True,
    ),
    6: (
        "_ZNK7android6VectorIjE8do_splatEPvPKvm",
        "android::Vector<uint>::do_splat(void *,void const*,ulong)",
        False,
    ),
    # 인자만 다른 함수 둘. 이름으로는 가릴 수 없다.
    7: ("_ZN7android3ID36removeEi", "android::ID3::remove(int)", False),
    8: ("_ZN7android3ID36removeEl", "android::ID3::remove(long)", False),
    9: ("plain_helper", None, False),
}


def symbol_of(n: int) -> str:
    return f"{FUNCTIONS[n][0]}@{0x1000 * n:#x}"


@pytest.fixture
def project(tmp_path):
    from sat.project import create_project

    with create_project(tmp_path / "projects", "demo") as p:
        p.store.save_binary(
            Binary(
                id=BINARY_ID,
                container_path=LIBRARY,
                name="libdemo.so",
                sha256=SHA,
                size=0x20000,
                format="ELF",
                machine="AArch64",
                bits=64,
                big_endian=False,
                stripped=False,
                symbol_source="심볼 표",
            )
        )
        p.store.add_units(
            [
                make_unit(n, symbol=symbol_of(n), flags=["thunk"] if thunk else [])
                for n, (_, _, thunk) in FUNCTIONS.items()
            ]
        )
        evidence = p.directory / "evidence"
        index = evidence / ROOT / "index"
        index.mkdir(parents=True)
        (evidence / LIBRARIES_JSON).write_text(
            json.dumps(
                [
                    {
                        "directory": ROOT,
                        "sha256": SHA,
                        "binary_id": BINARY_ID,
                        "container_path": LIBRARY,
                    }
                ]
            ),
            encoding="utf-8",
        )
        lines = ['{"format": 1}', "not json"]
        lines += [
            json.dumps({"symbol": symbol_of(n), "name": name, "demangled": full, "va": 0x1000 * n})
            for n, (name, full, _) in FUNCTIONS.items()
        ]
        (index / FUNCTIONS_INDEX).write_text("\n".join(lines) + "\n", encoding="utf-8")
        yield p


def found(names: FunctionNames, wanted: str) -> str | None:
    function, _ = names.find(wanted)
    return function.unit_id if function else None


def test_names_are_normalized_to_one_comparable_form():
    assert normalize_function("`android::A::f(int, char *)`") == "android::A::f"
    assert normalize_function("_ZN1A1fEv@0x2b2bc") == "ZN1A1fEv"
    assert (
        normalize_function("android::Vector<unsigned int>::add(x)")
        == "android::Vector<unsignedint>::add"
    )
    assert normalize_function("A::operator()(int)") == "A::operator()"
    assert normalize_function("android::f(void) [clone]") == "android::f"
    assert normalize_function(".plain") == "plain"


def test_a_function_is_found_by_any_name_it_goes_by(project):
    names = FunctionNames(project)
    # 풀어 쓴 이름, 인자 목록이 붙은 것, 그 뒤쪽, 맹글링된 기호, 주소 꼬리표가 붙은 것, 주소.
    for wanted in (
        "android::MPEG4Extractor::parseChunk",
        "android::MPEG4Extractor::parseChunk(long *,int)",
        "MPEG4Extractor::parseChunk",
        "_ZN7android14MPEG4Extractor10parseChunkEPli",
        "`_ZN7android14MPEG4Extractor10parseChunkEPli@0x1000`",
        "0x1000",
    ):
        assert found(names, wanted) == "U-000001", wanted
    assert found(names, "IprpBox::onChunkData") == "U-000003"
    assert found(names, "onChunkData") == "U-000003"  # 하나뿐이면 맨 이름으로도 찾는다
    assert found(names, "android::Vector<uint>::do_splat") == "U-000006"
    assert found(names, "plain_helper") == "U-000009"
    assert names.functions["U-000001"].display == "android::MPEG4Extractor::parseChunk"
    assert names.functions["U-000009"].display == "plain_helper"


def test_the_body_is_chosen_over_the_stub_that_jumps_to_it(project):
    names = FunctionNames(project)
    assert found(names, "android::CreateExtractor") == "U-000004"
    assert found(names, "_ZN7androidL15CreateExtractorEPNS_11CDataSourceEPv") == "U-000004"
    assert found(names, "0x5000") == "U-000005"  # 주소로 적으면 그 함수이다


def test_names_shared_by_several_functions_are_not_guessed(project):
    names = FunctionNames(project)
    function, problem = names.find("parseChunk")
    assert function is None and "2개 있다" in problem and "0x1000, 0x2000" in problem
    function, problem = names.find("android::ID3::remove")
    assert function is None and "주소로 적어야 가린다" in problem
    assert names.find("nothing::here") == (None, "그런 함수가 없다: nothing::here")
    assert "주소를 읽을 수 없다" in names.find("0xzz")[1]
    # 겹치는 이름은 그 함수의 이름으로 싣지 않는다.
    assert "parseChunk" not in names.names_of("U-000001")
    assert "MPEG4Extractor::parseChunk" in names.names_of("U-000001")
    assert "android::ID3::remove" not in names.names_of("U-000007")
    assert "ZN7android3ID36removeEi" in names.names_of("U-000007")


def test_a_project_without_the_index_still_resolves_stored_names(project):
    (project.directory / "evidence" / LIBRARIES_JSON).unlink()
    names = FunctionNames(project)
    assert found(names, "_ZN7android4heif3Box10parseChunkEPl") == "U-000002"
    assert found(names, "android::heif::Box::parseChunk") is None


# ---------------------------------------------------------------- 통제 인자 명세


def write_spec(project, *entries: dict) -> None:
    lines = []
    for entry in entries:
        lines.append("[[control]]")
        lines += [
            f"{key} = {json.dumps(value, ensure_ascii=False)}" for key, value in entry.items()
        ]
    (project.directory / control.SPEC_FILE).write_text("\n".join(lines) + "\n", encoding="utf-8")


def entry(function: str, position: str = "읽어 들인 외부 데이터") -> dict:
    return {"binary": "libdemo.so", "function": function, "position": position, "attacker": REMOTE}


def test_spec_takes_demangled_names_and_says_why_it_cannot(project):
    write_spec(
        project,
        entry("android::MPEG4Extractor::parseChunk"),
        entry("IprpBox::onChunkData", "인자 4"),
        entry("android::CreateExtractor", "인자 1이 가리키는 메모리"),
        entry("0x7000", "인자 2"),
        entry("parseChunk"),
        entry("android::ID3::remove", "인자 2"),
    )
    entries, problems = control.load_spec(project)
    assert [(e.unit_id, e.function) for e in entries] == [
        ("U-000001", "android::MPEG4Extractor::parseChunk"),
        ("U-000003", "android::heif::IprpBox::onChunkData"),
        ("U-000004", "android::CreateExtractor"),
        ("U-000007", "android::ID3::remove"),
    ]
    assert len(problems) == 2
    assert "5번째 항목: `libdemo.so`에 이름이 `parseChunk`인 함수가 2개 있다" in problems[0]
    assert "6번째 항목" in problems[1] and "주소로 적어야 가린다" in problems[1]


def test_assumption_written_another_way_is_resolved_by_the_same_entry(project):
    """워커가 적은 이름과 명세에 적은 이름의 꼴이 달라도 같은 함수이면 풀린다."""
    write_spec(
        project,
        entry("0x1000"),
        entry("_ZN7android4heif7IprpBox11onChunkDataEjlm", "인자 4"),
        entry("0x7000", "인자 2"),
    )
    entries, problems = control.load_spec(project)
    assert problems == [] and len(entries) == 3

    def matched(function: str, position: str = "읽어 들인 외부 데이터"):
        from sat.models.records import CallerAssumption

        hit = control.match(CallerAssumption(**assumption(function, position)), entries)
        return hit.unit_id if hit else None

    assert matched("android::MPEG4Extractor::parseChunk") == "U-000001"
    assert matched("MPEG4Extractor::parseChunk") == "U-000001"
    assert matched("android::MPEG4Extractor::parseChunk(long *, int)") == "U-000001"
    assert matched("0x1000") == "U-000001"
    assert matched("IprpBox::onChunkData", "인자 4") == "U-000003"
    assert matched("IprpBox::onChunkData", "인자 3") is None  # 자리가 다르다
    # 어느 함수인지 가릴 수 없는 이름은 풀지 않는다.
    assert matched("parseChunk") is None
    assert matched("android::heif::Box::parseChunk") is None
    assert matched("android::ID3::remove", "인자 2") is None
    assert matched("_ZN7android3ID36removeEi", "인자 2") == "U-000007"


def test_conditional_chain_is_resolved_through_a_demangled_name(project):
    """조건부 체인의 가정이 풀어 쓴 이름으로 적혀 있어도 명세로 풀려 상태가 다시 정해진다."""
    wanted = [assumption("MPEG4Extractor::parseChunk", "읽어 들인 외부 데이터")]
    save_chain(project, "C-000001", wanted)
    save_chain(project, "C-000002", [assumption("android::heif::Box::parseChunk", "인자 2")])
    write_spec(project, entry("android::MPEG4Extractor::parseChunk"))
    summary = control.sync(project)
    # 다른 체인도 상태 사유가 채워져 바뀐 것으로 잡히지만, 가정이 풀리는 것은 첫 체인뿐이다.
    assert summary.problems == [] and "C-000001" in summary.changed_chains
    (solved,) = project.store.get_chain("C-000001").caller_assumptions
    assert solved.resolved and solved.resolution is ResolutionKind.GIVEN_PREMISE
    assert "android::MPEG4Extractor::parseChunk의 읽어 들인 외부 데이터" in solved.resolution_note
    # 가정은 풀렸고, 남은 사유는 체인이 출발 값을 정하는 쪽을 적지 않았다는 것뿐이다 (6.3절).
    assert project.store.get_chain("C-000001").status_reason == REASON_NO_CONTROLLER
    assert not project.store.get_chain("C-000002").caller_assumptions[0].resolved
    # 저장해 둔 항목으로도 똑같이 맞춘다 (검증과 프롬프트가 쓴다).
    (stored,) = control.entries_from_meta(project)
    assert stored == control.load_spec(project)[0][0]
    assert control.sync(project).changed_chains == []


def test_the_trace_finds_the_function_of_a_demangled_assumption(project):
    index = entrytrace.FunctionIndex(project)
    assert index.find("android::CreateExtractor") == ("U-000004", None)
    assert index.find("IprpBox::onChunkData") == ("U-000003", None)
    unit, problem = index.find("parseChunk")
    assert unit is None and "2개" in problem
