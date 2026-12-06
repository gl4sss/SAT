"""난독화된 서드파티의 판별 (SCP-01, SCP-02, SCP-07, SCP-08)."""

from __future__ import annotations

import json

import pytest

from helpers import make_unit
from sat.config import CONFIG_FILENAME
from sat.extract.boundary import select_boundary
from sat.extract.classify import classify_units
from sat.extract.obfuscated import (
    OBFUSCATED_JSON,
    OPTION_NONE,
    OPTION_TIER_2,
    OPTION_TIER_3,
    SHARED_LABEL,
    analyze_obfuscated,
    approved_exclusions,
    find_candidates,
    is_obfuscated_package,
)
from sat.models.records import RequestType, Scope
from sat.project import create_project, open_project
from sat.userreq.requests import WITHDRAWN

# 번호 → 식별자. 패키지 a ~ e는 이름이 줄여진 것이다.
SYMBOLS = {
    1: "com.app.Main.start()V",  # 자체 코드
    2: "com.app.Net.call()V",
    3: "okhttp3.Client.send()V",  # 이름이 남은 서드파티
    4: "kotlin.Text.trim()V",
    5: "a.A.connect()V",  # okhttp3이 부른다
    6: "a.B.close()V",
    7: "b.C.parse()V",  # a만 부른다
    8: "c.D.pack()V",  # 아무 관계도 없다
    9: "d.E.format()V",  # 자체 코드가 부를 뿐이다
    10: "e.F.notify()V",  # 자체 코드를 부른다
}
EDGES = [(2, 3), (3, 5), (5, 7), (6, 7), (8, 4), (1, 9), (10, 1), (2, 6)]


def setup(project) -> None:
    project.store.add_units(
        [
            make_unit(n, symbol=symbol, bundle_path=f"extracted/java/x/U{n}.java")
            for n, symbol in SYMBOLS.items()
        ]
    )
    with project.store.transaction():
        for caller, callee in EDGES:
            project.store.execute(
                "INSERT INTO call_edges VALUES (?, ?)", [f"U-{caller:06d}", f"U-{callee:06d}"]
            )


@pytest.fixture
def project(tmp_path):
    with create_project(tmp_path / "projects", "demo") as p:
        setup(p)
        yield p


def scope_of(project, number: int):
    return project.store.get_unit(f"U-{number:06d}")


def pending_request(project):
    (request,) = [r for r in project.requests.pending() if "난독화" in r.reason]
    return request


@pytest.mark.parametrize(
    ("package", "expected"),
    [
        ("a", True),
        ("J3", True),
        ("a.b.c", True),
        ("", True),
        ("com.app", False),
        ("kr.co.vendor", False),
    ],
)
def test_short_package_names_are_taken_as_obfuscated(package, expected):
    assert is_obfuscated_package(package) is expected


def test_packages_are_sorted_into_tiers_by_who_calls_them(project):
    found = {c.package: c for c in find_candidates(project)}
    assert {name: c.tier for name, c in found.items()} == {"a": 1, "b": 2, "c": 3}
    # 자체 코드가 부르기만 하는 것과 자체 코드를 부르는 것은 후보가 아니다 (SCP-02).
    assert "d" not in found and "e" not in found
    assert found["a"].label == found["b"].label == "OkHttp"
    assert found["a"].units == 2 and found["a"].called_by_own == 1
    assert found["c"].label is None  # 누구나 쓰는 라이브러리로는 짐작하지 않는다
    assert find_candidates(project) == list(found.values())  # 같은 상태에서 같은 결과


def test_nothing_is_excluded_until_the_user_approves(project):
    """SCP-02, SCP-07."""
    analyze_obfuscated(project)
    classify_units(project)
    request = pending_request(project)
    assert request.type is RequestType.DECISION and request.blocking
    assert "1단 (이름이 남은 서드파티 코드가 직접 부른다): 패키지 1개, 단위 2개" in request.reason
    assert "a: 단위 2개 (OkHttp)" in request.reason
    assert request.options == [OPTION_TIER_2, OPTION_TIER_3, OPTION_NONE]
    assert approved_exclusions(project) == {}
    assert all(scope_of(project, n).scope is Scope.IN_SCOPE for n in (5, 6, 7, 8))
    listing = json.loads((project.directory / "evidence" / OBFUSCATED_JSON).read_text("utf-8"))
    assert [p["package"] for p in listing["packages"]] == ["a", "b", "c"]
    kept = {p["package"]: p["why_kept"] for p in listing["kept_in_scope"]}
    assert kept == {"d": "자체 코드가 부르는 것만 확인된다", "e": "자체 코드를 부른다"}
    analyze_obfuscated(project)
    assert len(project.requests.pending()) == 1  # 같은 요청이 쌓이지 않는다


def test_approved_tiers_are_excluded_with_their_evidence(project):
    """SCP-01, SCP-12."""
    analyze_obfuscated(project)
    project.requests.respond(pending_request(project).id, OPTION_TIER_2)
    summary = classify_units(project)
    select_boundary(project)
    excluded = scope_of(project, 5)
    assert excluded.scope is Scope.EXCLUDED and excluded.exclusion_reason == "서드파티"
    assert "난독화된 서드파티 (1단" in excluded.scope_evidence
    assert "`OkHttp`의 일부로 보인다" in excluded.scope_evidence
    assert scope_of(project, 7).scope is Scope.EXCLUDED  # 2단
    assert scope_of(project, 8).scope is Scope.IN_SCOPE  # 3단은 승인하지 않았다
    assert (
        scope_of(project, 9).scope is Scope.IN_SCOPE
        and scope_of(project, 10).scope is Scope.IN_SCOPE
    )
    assert summary.labels["난독화된 서드파티 (OkHttp 추정)"] == 3
    # 제외한 패키지에서 자체 코드가 직접 부르는 메서드는 경계 코드로 남는다.
    boundary = scope_of(project, 6)
    assert boundary.scope is Scope.IN_SCOPE and boundary.boundary
    names = json.loads(
        (project.directory / "evidence/extracted/third-party.json").read_text("utf-8")
    )
    assert "난독화된 서드파티 (OkHttp 추정)" in [item["name"] for item in names]
    analyze_obfuscated(project)
    assert [r for r in project.requests.pending() if "난독화" in r.reason] == []


def test_third_tier_is_excluded_only_when_chosen(project):
    analyze_obfuscated(project)
    project.requests.respond(pending_request(project).id, OPTION_TIER_3)
    classify_units(project)
    assert scope_of(project, 8).scope is Scope.EXCLUDED
    assert "3단" in scope_of(project, 8).scope_evidence


def test_declining_keeps_everything_in_scope(project):
    analyze_obfuscated(project)
    project.requests.respond(pending_request(project).id, OPTION_NONE)
    classify_units(project)
    assert all(scope_of(project, n).scope is Scope.IN_SCOPE for n in (5, 6, 7, 8))
    analyze_obfuscated(project)
    assert [r for r in project.requests.pending() if "난독화" in r.reason] == []  # 다시 묻지 않는다


def test_user_can_keep_a_package_as_own_code(tmp_path):
    """SCP-08."""
    root = tmp_path / "projects"
    with create_project(root, "demo") as p:
        (p.directory / CONFIG_FILENAME).write_text(
            '[scope]\nown_packages = ["b."]\n', encoding="utf-8"
        )
    with open_project(root, "demo") as p:
        setup(p)
        found = {c.package: c.tier for c in find_candidates(p)}
        # b는 사용자가 자체 코드로 정했다. 그 b를 부르는 a도 더는 후보가 아니다.
        assert found == {"c": 3}


def test_approval_does_not_carry_over_to_a_changed_candidate_list(project):
    analyze_obfuscated(project)
    first = pending_request(project)
    project.requests.respond(first.id, OPTION_TIER_3)
    assert set(approved_exclusions(project)) == {"a", "b", "c"}
    # 자체 코드가 c를 부르게 되면 c는 후보에서 빠진다. 앞의 승인은 쓰지 않고 다시 묻는다.
    with project.store.transaction():
        project.store.execute("INSERT INTO call_edges VALUES ('U-000001', 'U-000008')")
    analyze_obfuscated(project)
    assert approved_exclusions(project) == {}
    again = pending_request(project)
    assert again.id != first.id and "3단" in again.reason
    classify_units(project)
    assert scope_of(project, 5).scope is Scope.IN_SCOPE


def test_stale_request_is_withdrawn_when_candidates_change(project):
    analyze_obfuscated(project)
    first = pending_request(project)
    with project.store.transaction():
        project.store.execute("INSERT INTO call_edges VALUES ('U-000001', 'U-000008')")
    analyze_obfuscated(project)
    assert project.requests.get(first.id).response == WITHDRAWN
    assert pending_request(project).id != first.id


def test_code_shared_by_several_libraries_is_not_pinned_on_one(project):
    """부르는 쪽이 여러 라이브러리이면 어느 하나의 일부라고 적지 않는다."""
    project.store.add_units(
        [
            make_unit(20, symbol="com.google.gson.Gson.read()V"),
            make_unit(21, symbol="f.G.util()V"),
        ]
    )
    with project.store.transaction():
        project.store.execute("INSERT INTO call_edges VALUES ('U-000003', 'U-000021')")
        project.store.execute("INSERT INTO call_edges VALUES ('U-000020', 'U-000021')")
    found = {c.package: c for c in find_candidates(project)}
    assert found["f"].tier == 1 and found["f"].label == SHARED_LABEL
    assert "여러 서드파티가 함께 쓰는 코드이다" in found["f"].evidence()
