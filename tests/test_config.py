"""T0-02 설정 로더와 기본값."""

from __future__ import annotations

import tomllib

import pytest

from sat.config import (
    ATTACKER_MODELS,
    CONFIG_FILENAME,
    DASHBOARD_HOST,
    DEFAULT_REPORTABLE_ATTACKERS,
    DEFAULT_TRUSTED_PARTIES,
    TIERS,
    Config,
    ConfigError,
    default_config_toml,
    load_config,
    parse_range,
)
from sat.models.records import AttackerModel, Tier


def test_defaults_match_the_spec():
    """요구 명세서 10.1절의 확정된 기본값."""
    c = Config()
    assert c.worker.model == "gpt-6-sol"  # WRK-09
    assert c.worker.reasoning_effort == "high"  # WRK-09
    assert c.reasoning_efforts() == {"S2": "medium", "S3": "xhigh", "S4": "high"}  # WRK-09
    assert c.worker.cyber_access_program is None  # WRK-09: 계정마다 달라 기본값을 두지 않는다
    assert c.worker.concurrency == 4  # WRK-10
    assert (c.review.chunk_max_lines, c.review.chunk_max_chars) == (400, 24_000)  # REV-04
    assert c.review.reference_max_chars == 8_000  # REV-04
    assert c.review.split_overlap_lines == 20  # REV-05
    assert c.review.max_attempts == 2  # REV-15: 한 번만 다시 시킨다
    assert (c.escalate.max_attempts, c.report.max_attempts) == (3, 3)
    assert c.review.call_miss_threshold == 0.20  # REV-22
    assert c.review.pilot_ratio == 0.01  # REV-25
    assert c.review.recheck_ratio == 0.05  # REV-14
    assert c.review.miss_rate_threshold == 0.10  # REV-20
    assert c.escalate.max_rounds == 3  # ESC-09
    assert c.escalate.bundle_max_findings == 30  # ESC-18
    assert c.scope.representative_abi == "arm64-v8a"  # EXT-08
    assert c.tools.native_backend == "ida"
    assert c.tools.when_ida_unavailable == "ask"  # REQ-07: 기본은 묻는다
    assert DASHBOARD_HOST == "127.0.0.1"  # DSH-14


def test_missing_file_gives_defaults(tmp_path):
    assert load_config(tmp_path) == Config()


def test_changing_the_file_changes_the_model(tmp_path):
    """AC-13: 설정 파일의 모델 항목을 바꾸면 코드 변경 없이 반영된다."""
    (tmp_path / CONFIG_FILENAME).write_text(
        '[worker]\nmodel = "another-model"\nconcurrency = 2\n', encoding="utf-8"
    )
    config = load_config(tmp_path)
    assert config.worker.model == "another-model"
    assert config.worker.concurrency == 2
    assert config.worker.reasoning_effort == "high"  # 적지 않은 값은 기본값


def test_unknown_key_is_rejected(tmp_path):
    (tmp_path / CONFIG_FILENAME).write_text("[worker]\nmodle = 'x'\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(tmp_path)


def test_out_of_range_value_is_rejected(tmp_path):
    (tmp_path / CONFIG_FILENAME).write_text("[worker]\nconcurrency = 0\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(tmp_path)


def test_broken_toml_is_reported(tmp_path):
    (tmp_path / CONFIG_FILENAME).write_text("[worker\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(tmp_path)


def test_default_file_round_trips():
    assert Config.model_validate(tomllib.loads(default_config_toml())) == Config()


def test_default_file_lists_every_setting():
    """기본 설정 파일에는 모든 설정이 보인다. 값이 없는 것은 주석으로 적힌다."""
    text = default_config_toml()
    for section, values in Config().model_dump().items():
        assert f"[{section}]" in text
        for key, value in values.items():
            line = f"# {key} = (설정하지 않음)" if value is None else f"{key} = "
            assert f"\n{line}" in text, (section, key)


def write(tmp_path, text: str):
    (tmp_path / CONFIG_FILENAME).write_text(text, encoding="utf-8")
    return tmp_path


# ---------------------------------------------------------------- 네이티브 검토의 설정


def test_extraction_and_scope_defaults():
    c = Config()
    assert c.extract.callback_table_max_slots == 256  # SRF-01
    assert c.extract.unrecognized_code_ratio == 0.05  # EXT-22
    assert c.extract.big_table_slots == 2000
    assert (c.tools.vuln_data, c.tools.vuln_lookup) == (None, "online")  # SCP-10
    assert c.tools.decompile_seconds == 600  # EXT-21
    assert (c.tools.ida_checkpoint_seconds, c.tools.ida_isolate_user_dir) == (600, True)
    # 범위를 고치는 설정은 기본으로 모두 비어 있다 (SCP-07, SCP-08, SCP-13, SCP-14, SCP-17).
    for name in (
        "exclude_patterns",
        "third_party_native",
        "own_native",
        "runtime_names",
        "full_review_components",
        "own_functions",
        "own_ranges",
        "exclude_ranges",
        "only_binaries",
        "only_functions",
        "only_ranges",
    ):
        assert getattr(c.scope, name) == (), name
    assert c.scope.attack_surfaces == ("all",)  # SRF-10
    assert (c.review.asm_chunk_max_lines, c.review.asm_chunk_max_chars) == (600, 36_000)  # REV-04
    assert (c.review.attach_asm, c.review.crosscheck_max_lines) == (False, 1500)  # REV-27
    assert c.review.crosscheck is False  # REV-27: 교차 확인은 켰을 때만 돈다
    assert c.review.tier_overrides == {}  # REV-31
    assert c.escalate.reportable_attackers == DEFAULT_REPORTABLE_ATTACKERS  # SRF-17
    assert c.escalate.trusted_parties == DEFAULT_TRUSTED_PARTIES  # SRF-06
    assert c.escalate.trusted_as_attacker == ()
    assert c.escalate.web_search == "cached"  # WRK-06


def test_file_with_the_native_settings_is_read(tmp_path):
    text = """
[scope]
exclude_patterns = ["sqlite3_*"]
third_party_native = ["libvendor*.so"]
own_native = ["libz.so*"]
runtime_names = ["my_alloc*"]
full_review_components = ["zlib"]
own_functions = ["inflate*"]
own_ranges = ["libgame.so:0x1000-0x2000"]
exclude_ranges = ["libgame.so:0x3000-0x4000"]
only_binaries = ["libgame.so"]
only_functions = ["Java_*"]
only_ranges = ["libgame.so:0x1000-0x8000"]
attack_surfaces = ["network", "jni"]

[extract]
callback_table_max_slots = 16
unrecognized_code_ratio = 0.2
big_table_slots = 10

[tools]
vuln_data = "/data/osv"
vuln_lookup = "local"

[review.tier_overrides]
"널 포인터 역참조" = "조력"

[escalate]
reportable_attackers = ["물리 접근", "원격 입력 제공자"]
trusted_as_attacker = ["제작사의 서버(업데이트 서버 포함)"]
"""
    config = load_config(write(tmp_path, text))
    assert config.scope.exclude_patterns == ("sqlite3_*",)
    assert config.scope.own_ranges == ("libgame.so:0x1000-0x2000",)
    assert config.scope.only_binaries == ("libgame.so",)
    assert config.scope.attack_surfaces == ("network", "jni")
    assert config.extract.model_dump() == {
        "callback_table_max_slots": 16,
        "unrecognized_code_ratio": 0.2,
        "big_table_slots": 10,
    }
    assert (config.tools.vuln_data, config.tools.vuln_lookup) == ("/data/osv", "local")
    assert config.review.tier_overrides == {"널 포인터 역참조": "조력"}
    assert config.escalate.reportable_attackers == ("물리 접근", "원격 입력 제공자")
    # 적지 않은 값은 기본값이다.
    assert config.scope.runtime_names == ("my_alloc*",) and config.worker == Config().worker


@pytest.mark.parametrize(
    "text",
    [
        "[extract]\ncallback_table_max_slots = 0\n",
        "[extract]\nbig_table_slots = 0\n",
        "[extract]\nunrecognized_code_ratio = 1.5\n",
        "[extract]\nunrecognized_code_ratio = -0.1\n",
        "[extract]\nbig_tables = 10\n",
        '[tools]\nvuln_lookup = "offline"\n',
        '[escalate]\nweb_search = "live"\n',  # 바깥에 접속하는 방식은 고를 수 없다 (NFR-07)
        '[scope]\nattack_surfaces = ["all", "network"]\n',
        '[scope]\nattack_surfaces = ["bluetooth"]\n',
    ],
)
def test_bad_native_settings_are_rejected(tmp_path, text):
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, text))


# ---------------------------------------------------------------- 주소 범위 (SCP-08, SCP-14)


def test_address_range_names_the_target_and_a_half_open_span():
    assert parse_range("libgame.so:0x1000-0x2000") == ("libgame.so", 0x1000, 0x2000)
    assert parse_range("libgame.so:1000-2000") == ("libgame.so", 0x1000, 0x2000)
    # 대상 이름에 쌍점이 있어도 마지막 쌍점에서 나눈다.
    assert parse_range("fw.bin:kernel.ko:0x0-0x10") == ("fw.bin:kernel.ko", 0, 0x10)


@pytest.mark.parametrize("key", ["own_ranges", "exclude_ranges", "only_ranges"])
@pytest.mark.parametrize(
    "bad",
    [
        "libgame.so",
        "0x1000-0x2000",
        ":0x1000-0x2000",
        "libgame.so:0x1000",
        "libgame.so:0x2000-0x1000",
        "libgame.so:0x1000-0x1000",
        "libgame.so:start-end",
        "libgame.so:-0x10-0x20",
    ],
)
def test_unreadable_address_range_is_rejected(tmp_path, key, bad):
    with pytest.raises(ValueError, match="주소 범위를 읽을 수 없다"):
        parse_range(bad)
    with pytest.raises(ConfigError, match="주소 범위를 읽을 수 없다"):
        load_config(write(tmp_path, f'[scope]\n{key} = ["{bad}"]\n'))


# ---------------------------------------------------------------- 갈래와 공격자 전제


def test_tiers_and_attacker_models_are_the_ones_the_records_use():
    """설정이 받는 이름은 레코드의 열거값과 순서까지 같아야 한다."""
    assert tuple(TIERS) == tuple(tier.value for tier in Tier)
    assert tuple(ATTACKER_MODELS) == tuple(model.value for model in AttackerModel)
    assert set(DEFAULT_REPORTABLE_ATTACKERS) <= set(ATTACKER_MODELS)
    assert len(set(DEFAULT_REPORTABLE_ATTACKERS)) == len(DEFAULT_REPORTABLE_ATTACKERS)


@pytest.mark.parametrize("tier", TIERS)
def test_tier_override_accepts_every_tier(tmp_path, tier):
    config = load_config(write(tmp_path, f'[review.tier_overrides]\n"타입 혼동" = "{tier}"\n'))
    assert config.review.tier_overrides == {"타입 혼동": tier}


@pytest.mark.parametrize("tier", ["치명", "direct", "직접치명", ""])
def test_tier_override_rejects_names_that_are_not_tiers(tmp_path, tier):
    text = f'[review.tier_overrides]\n"타입 혼동" = "조력"\n"널 포인터 역참조" = "{tier}"\n'
    with pytest.raises(ConfigError, match="모르는 갈래이다"):
        load_config(write(tmp_path, text))


def test_tier_override_error_names_the_unknown_tier_and_the_choices(tmp_path):
    with pytest.raises(ConfigError) as caught:
        load_config(write(tmp_path, '[review.tier_overrides]\n"타입 혼동" = "치명"\n'))
    assert "모르는 갈래이다: 치명. 쓸 수 있는 값은 직접 치명, 조력, 그 밖이다" in str(caught.value)


@pytest.mark.parametrize("model", ATTACKER_MODELS)
def test_reportable_attackers_accept_every_attacker_model(tmp_path, model):
    config = load_config(write(tmp_path, f'[escalate]\nreportable_attackers = ["{model}"]\n'))
    assert config.escalate.reportable_attackers == (model,)


def test_reportable_attackers_may_be_all_or_none(tmp_path):
    every = ", ".join(f'"{model}"' for model in ATTACKER_MODELS)
    config = load_config(write(tmp_path, f"[escalate]\nreportable_attackers = [{every}]\n"))
    assert config.escalate.reportable_attackers == tuple(ATTACKER_MODELS)
    config = load_config(write(tmp_path, "[escalate]\nreportable_attackers = []\n"))
    assert config.escalate.reportable_attackers == ()


@pytest.mark.parametrize(
    "name", ["해커", "remote", "원격 입력 제공자 ", "제작사의 서버(업데이트 서버 포함)"]
)
def test_reportable_attackers_reject_names_that_are_not_attacker_models(tmp_path, name):
    text = f'[escalate]\nreportable_attackers = ["원격 입력 제공자", "{name}"]\n'
    with pytest.raises(ConfigError) as caught:
        load_config(write(tmp_path, text))
    assert f"모르는 공격자 전제이다: {name}. 쓸 수 있는 값은 원격 입력 제공자," in str(caught.value)
