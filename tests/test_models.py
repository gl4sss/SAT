"""T0-03 레코드 정의와 JSON 스키마 (EVD-09)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from helpers import finding_fields, make_location, make_unit
from sat.models import SCHEMAS, WORKER_PREFIX, export_schemas, schema_text
from sat.models.records import (
    Chain,
    Finding,
    NativeLocation,
    PrimitiveSide,
    sha256_text,
)
from sat.models.worker_io import EscalateOutput, ReviewOutput

REPO_SCHEMAS = Path(__file__).resolve().parent.parent / "schemas"


# ---------------------------------------------------------------- 위치 (EVD-02, EVD-07)


@pytest.mark.parametrize("path", ["/abs/A.java", "../up/A.java", "a/../../A.java", "C:\\a", ""])
def test_location_requires_relative_path(path):
    with pytest.raises(ValidationError):
        make_location(bundle_path=path)


def test_location_rejects_wrong_snippet_hash():
    with pytest.raises(ValidationError):
        make_location(snippet="a", snippet_sha256=sha256_text("b"))


def test_location_rejects_reversed_lines():
    with pytest.raises(ValidationError):
        make_location(line_start=5, line_end=4)


# ---------------------------------------------------------------- 발견 (EVD-04, REV-16)


def test_valid_finding():
    assert Finding(**finding_fields()).status == "등록"


def test_sloppy_code_requires_both_sides_of_the_primitive():
    """AC-11: 모든 부실 코드에 전제와 능력이 있다."""
    with pytest.raises(ValidationError):
        Finding(**finding_fields(capability=None))
    with pytest.raises(ValidationError):
        Finding(**finding_fields(precondition=None))


def test_entry_point_requires_capability_only():
    Finding(**finding_fields(kind="진입점", precondition=None))
    with pytest.raises(ValidationError):
        Finding(**finding_fields(kind="진입점", capability=None))


def test_impact_point_requires_precondition_only():
    Finding(**finding_fields(kind="영향 지점", capability=None))
    with pytest.raises(ValidationError):
        Finding(**finding_fields(kind="영향 지점", precondition=None))


def test_known_vulnerability_requires_details():
    """SCP-11."""
    base = finding_fields(kind="알려진 취약점", precondition=None, capability=None, location=[])
    with pytest.raises(ValidationError):
        Finding(**base)
    Finding(
        **base,
        known_vuln=dict(
            library="com.example:lib",
            version="1.2.3",
            vuln_id="GHSA-xxxx",
            version_evidence="META-INF의 버전 파일",
        ),
    )


def test_rejected_finding_keeps_a_reason():
    """EVD-08: 기각된 항목도 사유와 함께 남긴다."""
    with pytest.raises(ValidationError):
        Finding(**finding_fields(status="기각"))
    Finding(**finding_fields(status="사용자 기각", status_reason="도달할 수 없는 코드"))


def test_unknown_field_is_rejected():
    with pytest.raises(ValidationError):
        Finding(**finding_fields(coverage=100))


# ---------------------------------------------------------------- 체인 (EVD-05, ESC-13)


def chain_fields(**overrides) -> dict:
    fields = dict(
        id="C-000001",
        hypothesis="링크 하나로 인증 토큰을 탈취한다",
        attacker_model=["원격 입력 제공자"],
        links=[
            dict(finding_id="F-000001", satisfies="링크를 연다", gains="URL 로드", verified=True)
        ],
        likelihood=dict(grade="유력", rationale="서버 응답에 의존"),
        impact=dict(grade="높음", rationale="인증 정보 탈취"),
        status="성립",
    )
    fields.update(overrides)
    return fields


def test_valid_chain():
    Chain(**chain_fields())


def test_confirmed_chain_needs_every_link_verified():
    links = [dict(finding_id="F-000001", satisfies="a", gains="b", verified=False)]
    with pytest.raises(ValidationError):
        Chain(
            **chain_fields(
                links=links,
                likelihood=dict(grade="확정(정적)", rationale="모두 확인"),
                repro_draft="1. 링크를 연다",
            )
        )


def test_confirmed_chain_needs_a_repro_draft():
    with pytest.raises(ValidationError):
        Chain(**chain_fields(likelihood=dict(grade="확정(정적)", rationale="모두 확인")))
    Chain(
        **chain_fields(
            likelihood=dict(grade="확정(정적)", rationale="모두 확인"),
            repro_draft="1. 링크를 연다 (실행하지 않은 초안)",
        )
    )


def test_grades_are_limited_to_the_spec():
    with pytest.raises(ValidationError):
        Chain(**chain_fields(likelihood=dict(grade="90%", rationale="x")))
    with pytest.raises(ValidationError):
        Chain(**chain_fields(impact=dict(grade="심각", rationale="x")))


def test_chain_needs_an_attacker_model():
    """ESC-06."""
    with pytest.raises(ValidationError):
        Chain(**chain_fields(attacker_model=[]))


# ---------------------------------------------------------------- 검토 단위 (COV-06, EVD-03)


def test_excluded_unit_needs_a_reason():
    with pytest.raises(ValidationError):
        make_unit(1, scope="제외")
    make_unit(1, scope="제외", exclusion_reason="식별된 오픈소스")


def test_exclusion_reason_is_limited_to_the_spec():
    with pytest.raises(ValidationError):
        make_unit(1, scope="제외", exclusion_reason="중요하지 않음")


def test_native_unit_needs_address_and_offset():
    with pytest.raises(ValidationError):
        make_unit(1, native=None)
    make_unit(
        1,
        native=NativeLocation(
            library="lib/arm64-v8a/libapp.so", virtual_address=0x1000, file_offset=0x1000
        ),
    )


# ---------------------------------------------------------------- 워커 출력 (부록 C)


def test_review_output_reports_units_left_out():
    """C.2: 범위 목록의 단위가 하나라도 빠지면 형식 불합격이다."""
    output = ReviewOutput(
        units=[
            dict(
                unit_id="U-000001",
                verdict="이상 없음",
                summary="입력을 돌려준다",
                calls=[],
                decompiler_doubts=[],
                entry_candidate=None,
            )
        ],
        findings=[],
        unobtained=[],
        injection_suspects=[],
    )
    assert output.missing_units(["U-000001", "U-000002"]) == ["U-000002"]
    assert output.missing_units(["U-000001"]) == []


def test_worker_cannot_register_known_vulnerabilities():
    draft = dict(
        kind="알려진 취약점",
        category="x",
        unit_id="U-000001",
        line_start=1,
        line_end=1,
        snippet="x",
        rationale="x",
        verified=[],
        unverified=[],
    )
    with pytest.raises(ValidationError):
        ReviewOutput(units=[], findings=[draft], unobtained=[], injection_suspects=[])


def test_escalate_output_reports_assessments_left_out():
    """C.4: 할당된 부실 코드의 단독 평가가 빠지면 형식 불합격이다."""
    output = EscalateOutput(
        chains=[],
        solo_assessments=[],
        candidate_verdicts=[],
        missing_links=[],
        new_findings=[],
        opened=[],
    )
    assert output.missing_assessments(["F-000001"]) == ["F-000001"]


def test_worker_output_has_no_orchestrator_fields():
    """부록 C: ID, 해시, 실행 식별자는 워커가 쓰지 않는다."""
    schema = ReviewOutput.model_json_schema()
    draft = schema["$defs"]["FindingDraft"]["properties"]
    assert not {"id", "snippet_sha256", "origin", "status"} & set(draft)


def test_primitive_side_needs_tag_and_text():
    """REV-21."""
    with pytest.raises(ValidationError):
        PrimitiveSide(tag="", text="x")


# ---------------------------------------------------------------- JSON 스키마


def test_schema_export_is_deterministic(tmp_path):
    first = {p.name: p.read_text(encoding="utf-8") for p in export_schemas(tmp_path / "a")}
    second = {p.name: p.read_text(encoding="utf-8") for p in export_schemas(tmp_path / "b")}
    assert first == second
    assert len(first) == len(SCHEMAS)


def test_checked_in_schemas_are_up_to_date():
    """`sat schemas`로 다시 만들어 커밋해야 한다."""
    for name, model in SCHEMAS.items():
        path = REPO_SCHEMAS / f"{name}.schema.json"
        assert path.is_file(), f"{path.name}이 없다. `sat schemas`를 실행한다."
        expected = schema_text(model, strict=name.startswith(WORKER_PREFIX))
        assert path.read_text(encoding="utf-8") == expected, path.name


def test_worker_schemas_are_strict():
    """WRK-07: 워커에 주는 스키마는 객체마다 모든 속성을 필수로 적고 그 밖의 속성을 막는다."""
    import json

    from sat.models import worker_schema

    def objects(node):
        if isinstance(node, dict):
            if isinstance(node.get("properties"), dict):
                yield node
            for value in node.values():
                yield from objects(value)
        elif isinstance(node, list):
            for item in node:
                yield from objects(item)

    for name in ("worker_review_output", "worker_escalate_output", "worker_report_output"):
        schema = worker_schema(name)
        found = list(objects(schema))
        assert found, name
        for node in found:
            assert node["required"] == list(node["properties"]), name
            assert node["additionalProperties"] is False
        assert '"default"' not in json.dumps(schema)
        # 선택 항목은 빠지는 대신 null로 온다. 그런 응답도 모델이 받아들인다.
    draft = {
        "kind": "진입점",
        "category": "입력",
        "unit_id": "U-000001",
        "line_start": 1,
        "line_end": 1,
        "snippet": "x",
        "rationale": "r",
        "precondition": None,
        "capability": {"tag": "기타", "text": "t"},
        "constraints": None,
        "trust_assumption": None,
        "inputs": [],
        "flows_to": None,
        "entry_kind": "내보낸 함수",
        "verified": [],
        "unverified": [],
    }
    output = {"units": [], "findings": [draft], "unobtained": [], "injection_suspects": []}
    assert SCHEMAS["worker_review_output"].model_validate(output).findings[0].precondition is None
