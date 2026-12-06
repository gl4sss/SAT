from __future__ import annotations

import pytest

from sat.orchestrator.queue import WorkQueue
from sat.store import Store
from sat.userreq.requests import RequestService


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """시험은 네트워크를 쓰지 않는다. OSV 서버 조회는 연결 실패로 흉내 낸다."""

    def refuse(url, body=None):
        raise OSError("시험에서는 네트워크를 쓰지 않는다")

    monkeypatch.setattr("sat.extract.osv.http_json", refuse)


@pytest.fixture
def store(tmp_path):
    with Store(tmp_path / "state.sqlite") as s:
        yield s


@pytest.fixture
def queue(store):
    return WorkQueue(store, max_attempts=3)


@pytest.fixture
def requests(store, queue):
    return RequestService(store, queue)
