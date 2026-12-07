"""연결 후보 생성기 (ESC-03, ORC-04).

한 프리미티브의 능력 태그가 다른 프리미티브의 전제 태그와 같고, 둘이 구조적으로 이어질 수
있을 때 연결 후보로 만든다. 성립 여부는 판단하지 않는다. 그것은 워커가 원문을 보고 한다.

구조적으로 이어진다는 근거는 셋이다. 같은 검토 단위에 있다. 호출 관계로 닿는다. 값이 호출
관계 밖에서 넘어간다(같은 전역 변수, 저장된 파일이나 상태). 뒤 발견의 전제가 기대는 값의
자리(`inputs`, REV-30)를 후보에 함께 적어, 워커가 어느 값을 따라가야 하는지 알게 한다.
"""

from __future__ import annotations

from sat.escalate.bundles import TRANSFER_TAGS, BundleInput
from sat.models.records import Finding, InputKind

OTHER_TAG = "기타"
BASIS_SAME_UNIT = "같은 검토 단위"
BASIS_CALL = "호출 관계"
BASIS_GLOBAL = "같은 전역 변수 `{name}`"


def input_slots(finding: Finding) -> str:
    """전제가 기대는 값의 자리를 한 줄로 적는다. 없으면 빈 문자열."""
    parts = []
    for item in finding.inputs:
        text = item.kind.value
        if item.index is not None and item.kind is InputKind.ARGUMENT_MEMORY:
            # 통제 인자 명세의 자리 표기(`인자 N이 가리키는 메모리`)와 같게 적는다.
            text = f"인자 {item.index}이 가리키는 메모리"
        elif item.index is not None:
            text = text.replace("인자", f"인자 {item.index}", 1)
        if item.name:
            text += f" `{item.name}`"
        parts.append(text)
    return ", ".join(dict.fromkeys(parts))


def _globals(finding: Finding) -> set[str]:
    return {item.name for item in finding.inputs if item.kind is InputKind.GLOBAL and item.name}


def structural_basis(data: BundleInput, source: str, target: str, tag: str) -> str | None:
    """두 발견이 구조적으로 이어지는 근거. 없으면 None."""
    unit_a, unit_b = data.unit_of.get(source), data.unit_of.get(target)
    if unit_a is not None and unit_a == unit_b:
        return BASIS_SAME_UNIT
    if unit_a is not None and unit_b is not None:
        if unit_b in data.reach(unit_a) or unit_a in data.reach(unit_b):
            return BASIS_CALL
    # 값의 전달: 뒤 발견이 읽는 전역 변수를 앞 발견도 다룬다.
    shared = _globals(data.findings[source]) & _globals(data.findings[target])
    if shared:
        return BASIS_GLOBAL.format(name=sorted(shared)[0])
    return TRANSFER_TAGS.get(tag)


def link_candidates(data: BundleInput, finding_ids: list[str], limit: int) -> list[dict]:
    """묶음 안의 발견들로 연결 후보를 만든다. 순서는 (앞 발견, 뒤 발견)의 ID 순이다."""
    candidates = []
    members = sorted(set(finding_ids))
    for source in members:
        capability = data.findings[source].capability
        if capability is None or capability.tag == OTHER_TAG:
            continue
        for target in members:
            precondition = data.findings[target].precondition
            if target == source or precondition is None or precondition.tag != capability.tag:
                continue
            basis = structural_basis(data, source, target, capability.tag)
            if basis is None:
                continue
            candidate = {"from": source, "to": target, "tag": capability.tag, "basis": basis}
            slots = input_slots(data.findings[target])
            if slots:
                candidate["inputs"] = slots
            candidates.append(candidate)
    return candidates[:limit]
