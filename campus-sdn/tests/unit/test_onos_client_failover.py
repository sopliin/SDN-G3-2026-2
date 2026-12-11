"""El adaptador sigue con otro nodo del clúster si su ONOS local cae."""

import httpx
import pytest
from fastapi import HTTPException

from services.controller_adapter import main as adapter


class _Response:
    def __init__(self, status, data=None):
        self.status_code = status
        self._data = data or {}

    def json(self):
        return self._data


def _fake_http(replies, calls):
    class _Http:
        def request(self, method, url, **_):
            calls.append(url)
            reply = replies[url.split("/onos")[0]]
            if isinstance(reply, Exception):
                raise reply
            return reply
    return _Http()


def test_falls_back_when_local_onos_is_down(monkeypatch):
    calls = []
    monkeypatch.setattr(adapter, "_HTTP", _fake_http({
        "http://127.0.0.1:8181": httpx.ConnectError("refused"),
        "http://192.168.0.12:8181": _Response(503),
        "http://192.168.0.13:8181": _Response(200, {"devices": [
            {"id": "of:0000000000000003", "available": True}]}),
    }, calls))
    client = adapter.OnosClient(
        "http://127.0.0.1:8181,http://192.168.0.12:8181,"
        "http://192.168.0.13:8181", "karaf", "karaf")
    assert client.devices() == ["of:0000000000000003"]
    assert len(calls) == 3


def test_booting_onos_404_falls_back(monkeypatch):
    calls = []
    monkeypatch.setattr(adapter, "_HTTP", _fake_http({
        "http://127.0.0.1:8181": _Response(404),
        "http://192.168.0.13:8181": _Response(200, {"devices": []}),
    }, calls))
    client = adapter.OnosClient(
        "http://127.0.0.1:8181,http://192.168.0.13:8181", "karaf", "karaf")
    assert client.devices() == []
    assert len(calls) == 2


def test_bad_request_does_not_fall_back(monkeypatch):
    calls = []
    monkeypatch.setattr(adapter, "_HTTP", _fake_http({
        "http://127.0.0.1:8181": _Response(400),
        "http://192.168.0.13:8181": _Response(200),
    }, calls))
    client = adapter.OnosClient(
        "http://127.0.0.1:8181,http://192.168.0.13:8181", "karaf", "karaf")
    with pytest.raises(HTTPException):
        client.devices()
    assert len(calls) == 1


def test_all_nodes_down_is_503(monkeypatch):
    monkeypatch.setattr(adapter, "_HTTP", _fake_http({
        "http://127.0.0.1:8181": httpx.ConnectError("refused"),
    }, []))
    with pytest.raises(HTTPException) as error:
        adapter.OnosClient("http://127.0.0.1:8181", "k", "k").devices()
    assert error.value.status_code == 503
