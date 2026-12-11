"""El consumidor del bus se reconecta si RabbitMQ corta la conexión.

Medido en el slice (2026-12-10): tras un reinicio de RabbitMQ el hilo de
consumo moría en silencio y todas las colas quedaban sin consumidores.
"""

import pika.exceptions
import pytest

from sdn_common import bus


class _Stop(BaseException):
    """Corta el lazo infinito de la prueba (no la atrapa `except Exception`)."""


class _FakeChannel:
    def __init__(self, plan):
        self.plan = plan

    def basic_qos(self, **_):
        pass

    def exchange_declare(self, **_):
        pass

    def queue_declare(self, **_):
        pass

    def queue_bind(self, **_):
        pass

    def basic_consume(self, **_):
        pass

    def start_consuming(self):
        raise self.plan.pop(0)


class _FakeConnection:
    opened = 0

    def __init__(self, plan):
        type(self).opened += 1
        self.plan = plan

    def channel(self):
        return _FakeChannel(self.plan)

    def close(self):
        pass


def test_reconnects_after_connection_loss(monkeypatch):
    plan = [pika.exceptions.StreamLostError("latidos perdidos"),
            pika.exceptions.ConnectionClosedByBroker(320, "reinicio"),
            _Stop()]
    _FakeConnection.opened = 0
    monkeypatch.setattr(bus.pika, "BlockingConnection",
                        lambda _params: _FakeConnection(plan))
    monkeypatch.setattr(bus.time, "sleep", lambda _s: None)
    with pytest.raises(_Stop):
        bus.consume_events("amqp://guest:guest@localhost/", "detection",
                           ["MetricSample"], lambda _e: True)
    # Tres conexiones: la original y dos reconexiones tras cada corte.
    assert _FakeConnection.opened == 3
