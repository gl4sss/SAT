"""체인의 겹침 판정 (ESC-08, ESC-09, RPT-02).

이 단계의 워커들은 서로의 결과를 모른 채 같은 발견을 엮으므로, 고리가 거의 같은 체인이 여러 개
나온다. 겹치는 체인을 하나하나 다시 탐색하거나 따로 보고하면 비용만 늘고 얻는 것이 없다.
여기서는 고리의 집합만 보고 기계적으로 판정한다 (ORC-02).
"""

from __future__ import annotations

from sat.models.records import Chain, Impact, Likelihood

LIKELIHOOD_ORDER = {
    Likelihood.CONFIRMED: 3,
    Likelihood.LIKELY: 2,
    Likelihood.POSSIBLE: 1,
    Likelihood.LOW: 0,
}
IMPACT_ORDER = {Impact.CRITICAL: 3, Impact.HIGH: 2, Impact.MEDIUM: 1, Impact.LOW: 0}
# 두 체인의 고리가 이 비율 이상 겹치면 같은 곳을 살피는 체인으로 본다.
RELATED_RATIO = 0.5


def link_set(chain: Chain) -> frozenset[str]:
    return frozenset(link.finding_id for link in chain.links)


def grades(chain: Chain) -> tuple[int, int]:
    return LIKELIHOOD_ORDER[chain.likelihood.grade], IMPACT_ORDER[chain.impact.grade]


def rank(chain: Chain) -> tuple:
    """정렬 키. 등급이 높은 체인, 고리가 많은 체인, ID가 앞선 체인의 순서이다."""
    likelihood, impact = grades(chain)
    return (-likelihood, -impact, -len(chain.links), chain.id)


def dominates(a: Chain, b: Chain) -> bool:
    """b의 고리가 모두 a에 들어 있고, a의 두 등급이 b보다 낮지 않으면 a가 b를 덮는다.

    고리와 등급이 모두 같으면 ID가 앞선 쪽이 덮는다.
    """
    if a.id == b.id or not link_set(b) <= link_set(a):
        return False
    (la, ia), (lb, ib) = grades(a), grades(b)
    if la < lb or ia < ib:
        return False
    same = link_set(a) == link_set(b) and (la, ia) == (lb, ib)
    return a.id < b.id if same else True


def related(a: frozenset[str], b: frozenset[str]) -> bool:
    """두 고리 집합이 절반 이상 겹치는지. 작은 쪽을 기준으로 잰다."""
    if not a or not b:
        return False
    return len(a & b) / min(len(a), len(b)) >= RELATED_RATIO


def split_covered(chains: list[Chain]) -> tuple[list[Chain], dict[str, list[Chain]]]:
    """다른 체인에 덮이지 않는 체인과, 그 체인마다 덮는 체인의 목록으로 나눈다.

    덮이는 체인은 자신을 덮는 것 가운데 순위가 가장 높은 체인 하나에 붙인다. 같은 입력에서는
    항상 같은 결과가 나온다.
    """
    ordered = sorted(chains, key=rank)
    kept: list[Chain] = []
    covered: dict[str, list[Chain]] = {}
    for chain in ordered:
        owner = next((other for other in kept if dominates(other, chain)), None)
        if owner is None:
            kept.append(chain)
            covered[chain.id] = []
        else:
            covered[owner.id].append(chain)
    kept.sort(key=lambda chain: chain.id)
    return kept, covered
