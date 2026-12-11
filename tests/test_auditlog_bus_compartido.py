"""Regresión del defecto de AuditLog sin bus compartido.

Antes, AuditLog(database) creaba un bus privado. Sus eventos quedaban marcados como entregados en la
tabla compartida sin llegar al consumidor del bus de la plataforma. Ahora el bus es obligatorio y debe
tener registrado AuditConsumer.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from natxajo_auditor.core.exceptions import ConfigurationError
from natxajo_auditor.core.utilities import utc_now
from natxajo_auditor.storage.audit import AUDIT_CONSUMER, AuditConsumer, AuditLog
from natxajo_auditor.storage.database import Database
from natxajo_auditor.storage.migrations import apply_migrations
from natxajo_auditor.storage.outbox import EventOutbox


@pytest.fixture
def database(tmp_path: Path) -> Iterator[Database]:
    db = Database(tmp_path / "bus.db")
    db.open()
    apply_migrations(db)
    yield db
    db.close()


class OtroConsumidor:
    name = "otro_consumidor"
    llamadas = 0

    def accepts(self, event: object) -> bool:
        return True

    def handle(self, event: object, connection: object) -> None:
        OtroConsumidor.llamadas += 1


def test_audit_log_requires_the_shared_bus(database: Database) -> None:
    with pytest.raises(TypeError):
        AuditLog(database)  # type: ignore[call-arg]


def test_a_bus_without_the_audit_consumer_is_refused(database: Database) -> None:
    bus = EventOutbox(database, utc_now)
    bus.register(OtroConsumidor())
    with pytest.raises(ConfigurationError, match=AUDIT_CONSUMER):
        AuditLog(database, bus)


def test_an_audit_event_reaches_every_consumer_of_the_shared_bus(database: Database) -> None:
    OtroConsumidor.llamadas = 0
    bus = EventOutbox(database, utc_now)
    bus.register(AuditConsumer())
    bus.register(OtroConsumidor())
    audit = AuditLog(database, bus)
    audit.record("module.enabled", {"module": "alfa"})
    eventos = audit.list_events()
    assert [evento["event_type"] for evento in eventos] == ["module.enabled"]
    assert OtroConsumidor.llamadas == 1
    assert (
        database.fetchall(
            "SELECT COUNT(*) FROM event_deliveries WHERE consumer = ?", ("otro_consumidor",)
        )[0][0]
        == 1
    )
