"""T0-04 상태 저장소."""

from __future__ import annotations

import sqlite3
import subprocess
import sys
import textwrap

import pytest

from helpers import make_unit
from sat.store import SCHEMA_VERSION, Store, StoreError


def test_crash_in_the_middle_of_a_write_leaves_a_consistent_store(tmp_path):
    """T0-04 완료 기준: 쓰기 도중 강제 종료해도 일관된 상태로 열린다."""
    path = tmp_path / "state.sqlite"
    script = textwrap.dedent(
        """
        import os, sys
        sys.path.insert(0, sys.argv[2])
        from helpers import make_unit
        from sat.store import Store

        store = Store(sys.argv[1])
        store.add_units([make_unit(1)])          # 커밋된 쓰기
        with store.transaction():
            store.add_units([make_unit(2), make_unit(3)])
            store.set_meta("stage", "S3")
            os._exit(9)                           # 커밋 전에 죽는다
        """
    )
    tests_dir = str(__import__("pathlib").Path(__file__).parent)
    proc = subprocess.run([sys.executable, "-c", script, str(path), tests_dir], check=False)
    assert proc.returncode == 9

    with Store(path) as store:
        assert store.scalar("PRAGMA integrity_check") == "ok"
        assert store.get_unit("U-000001") is not None  # 커밋된 것은 남는다
        assert store.get_unit("U-000002") is None  # 커밋되지 않은 것은 없다
        assert store.get_meta("stage") is None


def test_transaction_rolls_back_on_error(store):
    with pytest.raises(RuntimeError):
        with store.transaction():
            store.add_units([make_unit(1)])
            raise RuntimeError("도중 실패")
    assert store.get_unit("U-000001") is None


def test_nested_transaction_joins_the_outer_one(store):
    with pytest.raises(RuntimeError):
        with store.transaction():
            with store.transaction():
                store.set_meta("a", 1)
            raise RuntimeError("바깥에서 실패")
    assert store.get_meta("a") is None


def test_ids_are_never_reused(store):
    """EVD-08."""
    assert [store.next_id("F") for _ in range(3)] == ["F-000001", "F-000002", "F-000003"]
    assert store.next_id("C") == "C-000001"


def test_adding_the_same_unit_twice_is_ignored(store):
    assert store.add_units([make_unit(1), make_unit(2)]) == 2
    assert store.add_units([make_unit(2), make_unit(3)]) == 1


def test_unreviewable_units_stay_in_the_denominator(store):
    """COV-07: 검토 불가 항목은 면제 승인 전까지 분모에 남는다."""
    store.add_units(
        [
            make_unit(1, lines=10),
            make_unit(2, lines=30, scope="검토 불가"),
            make_unit(3, lines=50, scope="제외", exclusion_reason="식별된 오픈소스"),
            make_unit(4, lines=70, scope="미확보"),
        ]
    )
    store.mark_unit_reviewed("U-000001")
    counts = store.coverage_counts()
    assert counts == {"total_units": 2, "total_lines": 40, "done_units": 1, "done_lines": 10}
    assert store.exclusion_counts() == {"미확보": 1, "식별된 오픈소스": 1}


def test_unit_scope_change_is_validated(store):
    store.add_units([make_unit(1)])
    with pytest.raises(ValueError):
        store.set_unit_scope("U-000001", "제외")  # 사유 없는 제외는 안 된다
    store.set_unit_scope("U-000001", "제외", "ABI 중복", evidence="arm64-v8a를 대표로 선택")
    unit = store.get_unit("U-000001")
    assert unit.exclusion_reason == "ABI 중복"
    assert unit.scope_evidence == "arm64-v8a를 대표로 선택"


def test_store_of_another_version_is_refused(tmp_path):
    path = tmp_path / "state.sqlite"
    Store(path).close()
    conn = sqlite3.connect(path)
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    conn.close()
    with pytest.raises(StoreError):
        Store(path)


def test_events_record_time(tmp_path):
    with Store(tmp_path / "s.sqlite", clock=lambda: "2026-11-16T00:00:00+00:00") as store:
        store.log_event("something", {"n": 1})
        assert store.last_event_at() == "2026-11-16T00:00:00+00:00"
