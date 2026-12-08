"""체인의 상태와 공격자 구분 (요구 명세서 6.3절, 6.4절, ESC-26, SRF-17).

둘 다 워커가 적은 필드로 오케스트레이터가 기계적으로 정한다. 워커는 상태와 구분을 적지 않고,
적더라도 스키마가 받지 않는다. 판정은 순수 함수이며 같은 입력에서 항상 같은 결과를 낸다 (ORC-02).
"""

from __future__ import annotations

from sat.config import Config
from sat.models.records import (
    AssumptionKind,
    AttackerStanding,
    CallerAssumption,
    Chain,
    ChainStatus,
    Controller,
    ControllerClaim,
    Likelihood,
    ResolutionKind,
)

REASON_LOW_GRADE = "빠진 고리는 없으나 발생 가능성이 `{grade}`이다"
REASON_MISSING = "빠진 고리가 {count}개 있다"
REASON_TRUSTED = "출발 값을 정하는 쪽이 신뢰 주체이다"
REASON_UNKNOWN_CONTROLLER = "출발 값을 정하는 쪽이 미상이다"
REASON_ASSUMPTIONS = "풀리지 않은 호출자 가정이 {count}개 남았다"
REASON_NO_CONTROLLER = "출발 값을 정하는 쪽이 적혀 있지 않다"
REASON_GIVEN_PREMISE = (
    "출발 값을 정하는 쪽은 미상으로 적혔으나, 호출자 가정이 주어진 전제로 모두 풀렸다"
)


def unresolved(assumptions: list[CallerAssumption]) -> list[CallerAssumption]:
    return [assumption for assumption in assumptions if not assumption.resolved]


def chain_status(
    likelihood: Likelihood,
    missing_links: int,
    controller: ControllerClaim | None,
    assumptions: list[CallerAssumption],
) -> tuple[ChainStatus, str | None]:
    """6.3절. 위에서부터 먼저 맞는 것이 상태이다. `재평가 필요`는 부르는 쪽이 따로 다룬다.

    빠진 고리가 없어도, 도달 경로를 확인하지 못했거나(`가능`) 방어 코드를 확인한(`낮음`) 체인은
    성립한 것이 아니다. 호출자 가정은 등급을 낮추지 않고 상태로만 나타난다 (6.1절).
    """
    if missing_links:
        return ChainStatus.NOT_ESTABLISHED, REASON_MISSING.format(count=missing_links)
    if likelihood in (Likelihood.POSSIBLE, Likelihood.LOW):
        return ChainStatus.NOT_ESTABLISHED, REASON_LOW_GRADE.format(grade=likelihood.value)
    if controller is not None and controller.who is Controller.TRUSTED:
        return ChainStatus.TRUSTED_PREMISE, REASON_TRUSTED
    open_assumptions = unresolved(assumptions)
    if open_assumptions:
        return ChainStatus.CONDITIONAL, REASON_ASSUMPTIONS.format(count=len(open_assumptions))
    if controller is None:
        # 값을 정하는 쪽을 밝히지 않은 체인은 외부인이 정한다고 볼 근거가 없다.
        return ChainStatus.CONDITIONAL, REASON_NO_CONTROLLER
    if controller.who is Controller.UNKNOWN:
        # `미상`인 체인은 그 모름을 호출자 가정으로도 적는다 (SRF-05). 사용자가 준 전제가 그
        # 가정을 풀었으면 누가 값을 정하는지에 답이 주어진 것이다. 확인된 호출자로만 풀린
        # 가정은 값이 전달되는 길을 보였을 뿐 누가 정하는지를 말하지 않으므로 조건부로 둔다.
        if any(a.resolution is ResolutionKind.GIVEN_PREMISE for a in assumptions):
            return ChainStatus.ESTABLISHED, REASON_GIVEN_PREMISE
        return ChainStatus.CONDITIONAL, REASON_UNKNOWN_CONTROLLER
    return ChainStatus.ESTABLISHED, None


def attacker_standing(
    status: ChainStatus,
    attacker_model: list[str],
    assumptions: list[CallerAssumption],
    reportable: tuple[str, ...],
) -> AttackerStanding:
    """6.4절. 상태와는 따로 매긴다.

    공격자 전제가 여럿이면 그 가운데 하나라도 목록에 있으면 된다. 체인의 전제는 그 체인을 쓸
    수 있는 공격자들이기 때문이다. `앱 계층에서 값을 넘기는 쪽`만 적힌 체인은 누가 그 값을
    넣는지가 밝혀지지 않은 것이므로 목록 밖이다 (SRF-17).
    """
    if status is ChainStatus.TRUSTED_PREMISE:
        return AttackerStanding.OTHER
    if any(a.kind is AssumptionKind.CONTRACT_VIOLATION for a in unresolved(assumptions)):
        return AttackerStanding.OTHER
    if not set(map(str, attacker_model)) & set(reportable):
        return AttackerStanding.OTHER
    return AttackerStanding.REPORTABLE


def judge(chain: Chain, config: Config) -> tuple[ChainStatus, str | None, AttackerStanding]:
    """이미 있는 체인의 상태와 공격자 구분을 다시 정한다.

    호출자 가정이 풀리거나 되돌려져 바뀌는 것은 `성립`, `조건부`, `신뢰 주체 전제` 사이뿐이다.
    `재평가 필요`와 `미성립`은 그대로 둔다. 다시 평가해 성립하지 않았다고 닫은 체인이 가정이
    풀렸다는 것만으로 되살아나면 안 되기 때문이다.
    """
    status, reason = chain_status(
        chain.likelihood.grade, len(chain.missing_links), chain.controller, chain.caller_assumptions
    )
    if chain.status in (ChainStatus.NEEDS_REEVALUATION, ChainStatus.NOT_ESTABLISHED):
        status, reason = chain.status, chain.status_reason
    standing = attacker_standing(
        status, chain.attacker_model, chain.caller_assumptions, config.escalate.reportable_attackers
    )
    return status, reason, standing


def counts(chains: list[Chain]) -> dict:
    """SRF-09: 상태와 공격자 구분마다 따로 센 수."""
    by_status = {status.value: 0 for status in ChainStatus}
    by_standing = {standing.value: 0 for standing in AttackerStanding}
    for chain in chains:
        by_status[chain.status.value] += 1
        if chain.attacker_standing is not None:
            by_standing[chain.attacker_standing.value] += 1
    return {"by_status": by_status, "by_standing": by_standing}
