"""T0-02 설정 로더와 기본값."""

from __future__ import annotations

import tomllib

import pytest

from sat.config import (
    CONFIG_FILENAME,
    DASHBOARD_HOST,
    Config,
    ConfigError,
    default_config_toml,
    load_config,
)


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
