"""Parámetro `consumidores` de Kernel y compose.

Sirve para que las pruebas de entrega usen el bus real sin registrar consumidores tarde. El arranque
normal no pasa ninguno. Los consumidores extra se registran después del de auditoría y antes de
verificar el bus, así que quedan guardados como conjunto verificado. Después del arranque el
registro está sellado y el kernel no ofrece ninguna otra vía para añadir consumidores.
"""

from __future__ import annotations

import json
import sqlite3
from typing import cast

import pytest

from natxajo_auditor.core.events import Event
from natxajo_auditor.core.exceptions import ConfigurationError, ValidationError
from natxajo_auditor.core.utilities import utc_now
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import SERVICE_DATABASE, SERVICE_OUTBOX, Kernel
from natxajo_auditor.storage.database import Database
from natxajo_auditor.storage.migrations import apply_migrations
from natxajo_auditor.storage.outbox import CLAVE_CONSUMIDORES, EventOutbox


class Recibidor:
    """Consumidor de prueba: anota los eventos que recibe."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.recibidos: list[str] = []

    def accepts(self, event: Event) -> bool:
        return True

    def handle(self, event: Event, connection: sqlite3.Connection) -> None:
        self.recibidos.append(event.event_id)


def _bus(kernel: Kernel) -> EventOutbox:
    return cast(EventOutbox, kernel.services.get(SERVICE_OUTBOX))


def _consumidores_guardados(kernel: Kernel) -> list[str]:
    base = cast(Database, kernel.services.get(SERVICE_DATABASE))
    filas = base.fetchall(
        "SELECT value FROM platform_metadata WHERE key = ?", (CLAVE_CONSUMIDORES,)
    )
    return list(json.loads(str(filas[0][0])))


def test_extra_consumers_are_registered_before_the_check_and_receive_events(
    context: RuntimeContext,
) -> None:
    extra = Recibidor("extra")
    kernel = Kernel(context, password_iterations=1_000, consumidores=(extra,))
    kernel.start()
    try:
        assert _bus(kernel).nombres_de_consumidores() == ("auditoria", "extra")
        # Lo guardado en la verificación incluye al consumidor extra: se registró antes de verificar.
        assert _consumidores_guardados(kernel) == ["auditoria", "extra"]
        assert _bus(kernel).sellado
        evento = _bus(kernel).emit("module.enabled", {"module": "alfa"})
        # Acepta todos los eventos, así que también recibe el de arranque. El último es el emitido.
        assert extra.recibidos[-1] == evento.event_id
    finally:
        kernel.stop()


def test_after_the_start_no_consumer_can_be_added(context: RuntimeContext) -> None:
    kernel = Kernel(context, password_iterations=1_000, consumidores=(Recibidor("extra"),))
    kernel.start()
    try:
        with pytest.raises(ConfigurationError, match="sellado"):
            _bus(kernel).register(Recibidor("tardio"))
        assert _bus(kernel).nombres_de_consumidores() == ("auditoria", "extra")
    finally:
        kernel.stop()


def test_a_database_with_extra_consumers_refuses_a_start_without_them(
    context: RuntimeContext,
) -> None:
    primero = Kernel(context, password_iterations=1_000, consumidores=(Recibidor("extra"),))
    primero.start()
    primero.stop()
    sin_extra = Kernel(context, password_iterations=1_000)
    with pytest.raises(ConfigurationError, match="no coinciden"):
        sin_extra.start()


def test_a_consumer_with_a_repeated_name_is_refused_at_start(context: RuntimeContext) -> None:
    kernel = Kernel(context, password_iterations=1_000, consumidores=(Recibidor("auditoria"),))
    with pytest.raises(ValidationError, match="ya está registrado"):
        kernel.start()


def test_the_normal_startup_registers_only_the_audit_consumer(context: RuntimeContext) -> None:
    kernel = Kernel(context, password_iterations=1_000)
    kernel.start()
    try:
        assert _bus(kernel).nombres_de_consumidores() == ("auditoria",)
        assert _consumidores_guardados(kernel) == ["auditoria"]
        assert _bus(kernel).sellado
    finally:
        kernel.stop()


def test_the_bus_built_outside_the_kernel_seals_on_its_first_dispatch(
    context: RuntimeContext,
) -> None:
    """Referencia: un bus sin verificar también queda sellado en su primer despacho."""
    base = Database(context.storage_dir / "referencia.db")
    base.open()
    try:
        apply_migrations(base)
        bus = EventOutbox(base, utc_now)
        bus.dispatch_pending()
        assert bus.sellado
    finally:
        base.close()
