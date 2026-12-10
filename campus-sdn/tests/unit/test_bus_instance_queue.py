"""Colas por instancia: Consola y Auditoría ven todos los eventos en srv2 y srv3."""

from sdn_common.bus import instance_queue


def test_without_instance_keeps_base_queue(monkeypatch):
    monkeypatch.delenv("INSTANCE_ID", raising=False)
    assert instance_queue("console") == "console"


def test_each_instance_gets_its_own_queue(monkeypatch):
    monkeypatch.setenv("INSTANCE_ID", "10.0.0.12")
    assert instance_queue("console") == "console.10.0.0.12"
    monkeypatch.setenv("INSTANCE_ID", "10.0.0.13")
    assert instance_queue("audit") == "audit.10.0.0.13"


def test_console_receives_r4_chain():
    from services.console.main import BINDINGS

    for event in ("AnomalyDetected", "IncidentOpened", "MitigationApplied",
                  "MitigationVerified", "MitigationExpired"):
        assert event in BINDINGS
