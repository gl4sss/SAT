"""분류와 갈래 (부록 B.4, REV-31).

부실 코드의 갈래는 워커가 고르지 않는다. 워커가 적은 분류에서 여기서 기계적으로 정한다.
분류 → 갈래의 표는 로컬 데이터 파일(`resources/native/tiers.json`)이고, 프로젝트 설정의
`review.tier_overrides`로 바꿀 수 있다.

표에 없는 분류(자유 기술)는 `조력`으로 다룬다. 버리지 않되 `flows_to`를 요구해, 치명적 결과에
닿는지를 적게 한다. 닿는지를 가릴 수 없으면 `미상`으로 적으면 된다.
"""

from __future__ import annotations

import hashlib
import json
import re
from functools import lru_cache
from importlib import resources

from sat.config import Config
from sat.models.records import Tier

_SPACES = re.compile(r"[\s·,/()\-]+")


def _key(category: str) -> str:
    return _SPACES.sub("", category).lower()


def _source():
    return resources.files("sat.resources.native").joinpath("tiers.json")


@lru_cache(maxsize=1)
def default_table() -> dict[str, tuple[str, Tier]]:
    """다듬은 분류 이름 → (표의 분류 이름, 갈래). 다른 표기도 함께 싣는다."""
    data = json.loads(_source().read_text(encoding="utf-8"))["tiers"]
    table: dict[str, tuple[str, Tier]] = {}
    for tier_name, rows in data.items():
        tier = Tier(tier_name)
        for row in rows:
            for name in (row["name"], *row.get("aliases", [])):
                table.setdefault(_key(name), (row["name"], tier))
    return table


def tiers_digest() -> str:
    """SCP-13: 쓴 판별 데이터의 해시."""
    return hashlib.sha256(_source().read_bytes()).hexdigest()


def category_names() -> dict[Tier, list[str]]:
    """갈래 → 표의 분류 이름들. 지침의 분류 목록과 시험에 쓴다."""
    data = json.loads(_source().read_text(encoding="utf-8"))["tiers"]
    return {Tier(tier): [row["name"] for row in rows] for tier, rows in data.items()}


def tier_of(category: str, config: Config | None = None) -> tuple[Tier, str]:
    """분류의 갈래와, 표에 맞춘 분류 이름. 표에 없으면 `조력`이고 이름은 그대로이다."""
    overrides = config.review.tier_overrides if config is not None else {}
    wanted = _key(category)
    for name, tier in overrides.items():
        if _key(name) == wanted:
            return Tier(tier), name
    hit = default_table().get(wanted)
    if hit is not None:
        return hit[1], hit[0]
    return Tier.ASSIST, category.strip()
