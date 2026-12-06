"""연결 후보 생성기 (ESC-03, ORC-04).

한 프리미티브의 능력 태그가 다른 프리미티브의 전제 태그와 같고, 둘이 구조적으로 이어질 수
있을 때 연결 후보로 만든다. 성립 여부는 판단하지 않는다. 그것은 워커가 원문을 보고 한다.
"""

from __future__ import annotations

from sat.escalate.bundles import CROSS_COMPONENT_TAG, BundleInput

OTHER_TAG = "기타"

# 호출 관계가 없어도 이어질 수 있는 능력. 전달이 호출 그래프 밖에서 일어난다 (ORC-04).
TRANSFER_TAGS = {
    CROSS_COMPONENT_TAG: "컴포넌트 사이의 전달",
    "임의의 URL을 WebView에 로드한다": "WebView로 넘어가는 전달",
    "JS 브리지 메서드를 호출한다": "WebView의 내용이 네이티브로 넘어오는 전달",
    "통제한 위치에 파일을 쓴다": "저장된 파일을 통한 전달",
    "앱의 상태를 바꾼다": "저장된 상태를 통한 전달",
}
BASIS_SAME_UNIT = "같은 검토 단위"
BASIS_CALL = "호출 관계"


def structural_basis(data: BundleInput, source: str, target: str, tag: str) -> str | None:
    """두 발견이 구조적으로 이어지는 근거. 없으면 None."""
    unit_a, unit_b = data.unit_of.get(source), data.unit_of.get(target)
    if unit_a is not None and unit_a == unit_b:
        return BASIS_SAME_UNIT
    if unit_a is not None and unit_b is not None:
        if unit_b in data.reach(unit_a) or unit_a in data.reach(unit_b):
            return BASIS_CALL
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
            if basis is not None:
                candidates.append(
                    {"from": source, "to": target, "tag": capability.tag, "basis": basis}
                )
    return candidates[:limit]
