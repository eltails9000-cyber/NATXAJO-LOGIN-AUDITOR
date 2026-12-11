"""Apoyo de pruebas: un registro de auditoría sobre un bus con su consumidor, como en producción."""

from __future__ import annotations

from natxajo_auditor.core.utilities import utc_now
from natxajo_auditor.storage.audit import AuditConsumer, AuditLog
from natxajo_auditor.storage.database import Database
from natxajo_auditor.storage.outbox import EventOutbox


def registro_de_auditoria(database: Database) -> AuditLog:
    """AuditLog sobre un bus propio de la prueba, con AuditConsumer registrado."""
    bus = EventOutbox(database, utc_now)
    bus.register(AuditConsumer())
    return AuditLog(database, bus)
