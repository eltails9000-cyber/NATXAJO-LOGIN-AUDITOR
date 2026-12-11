"""Regresiones del registro de consumidores: se sella al verificar el arranque o en el primer
despacho.

Un consumidor registrado después de que el bus haya entregado eventos no los recibiría, y lo
haría en silencio. El registro se cierra para que ese caso sea un error explícito y no una
pérdida.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import pytest

from natxajo_auditor.core.events import Event
from natxajo_auditor.core.exceptions import ConfigurationError, ValidationError
from natxajo_auditor.core.utilities import utc_now
from natxajo_auditor.kernel.composition import SERVICE_OUTBOX
from natxajo_auditor.kernel.kernel import SERVICE_DATABASE, Kernel
from natxajo_auditor.storage.database import Database
from natxajo_auditor.storage.migrations import apply_migrations
from natxajo_auditor.storage.outbox import (
    CLAVE_CONSUMIDORES,
    EventOutbox,
    verificar_consumidores,
)


class Recibidor:
    """Consumidor que anota los identificadores de los eventos que recibe."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.recibidos: list[str] = []

    def accepts(self, event: Event) -> bool:
        return True

    def handle(self, event: Event, connection: Any) -> None:
        self.recibidos.append(event.event_id)


@pytest.fixture
def base(tmp_path: Path) -> Iterator[Database]:
    database = Database(tmp_path / "bus.db")
    database.open()
    apply_migrations(database)
    yield database
    database.close()


# --- Registro anterior al sellado: funciona y el consumidor recibe todos los eventos -----------


def test_consumers_registered_before_the_check_receive_every_event(base: Database) -> None:
    bus = EventOutbox(base, utc_now)
    primero = Recibidor("primero")
    segundo = Recibidor("segundo")
    bus.register(primero)
    bus.register(segundo)
    verificar_consumidores(base, bus)
    evento = bus.emit("module.enabled", {"module": "alfa"})
    assert primero.recibidos == [evento.event_id]
    assert segundo.recibidos == [evento.event_id]
    assert bus.pending_count() == 0


def test_a_duplicate_name_is_still_refused_before_sealing(base: Database) -> None:
    bus = EventOutbox(base, utc_now)
    bus.register(Recibidor("primero"))
    with pytest.raises(ValidationError):
        bus.register(Recibidor("primero"))
    assert not bus.sellado


# --- Registro posterior a la verificación de arranque: error explícito ------------------------


def test_a_consumer_registered_after_the_startup_check_is_refused(base: Database) -> None:
    bus = EventOutbox(base, utc_now)
    bus.register(Recibidor("primero"))
    verificar_consumidores(base, bus)
    assert bus.sellado
    tardio = Recibidor("tardio")
    with pytest.raises(ConfigurationError, match="sellado"):
        bus.register(tardio)
    assert bus.nombres_de_consumidores() == ("primero",)


def test_a_refused_late_consumer_never_receives_events_registered_before(base: Database) -> None:
    bus = EventOutbox(base, utc_now)
    primero = Recibidor("primero")
    bus.register(primero)
    verificar_consumidores(base, bus)
    tardio = Recibidor("tardio")
    with pytest.raises(ConfigurationError):
        bus.register(tardio)
    evento = bus.emit("module.enabled", {"module": "beta"})
    assert primero.recibidos == [evento.event_id]
    assert tardio.recibidos == []


# --- Registro posterior al primer despacho: aunque no se haya verificado ---------------------


def test_the_first_dispatch_seals_the_registry(base: Database) -> None:
    bus = EventOutbox(base, utc_now)
    bus.register(Recibidor("primero"))
    assert not bus.sellado
    bus.dispatch_pending()
    assert bus.sellado
    with pytest.raises(ConfigurationError, match="sellado"):
        bus.register(Recibidor("tardio"))


def test_a_consumer_registered_after_an_emitted_event_is_refused(base: Database) -> None:
    bus = EventOutbox(base, utc_now)
    primero = Recibidor("primero")
    bus.register(primero)
    alfa = bus.emit("module.enabled", {"module": "alfa"})
    # La entrega ya ocurrió al confirmarse el evento: el registro está sellado.
    assert bus.sellado
    with pytest.raises(ConfigurationError):
        bus.register(Recibidor("tardio"))
    assert primero.recibidos == [alfa.event_id]


# --- Verificación fallida: no sella y el registro sigue abierto -------------------------------


def test_a_refused_startup_check_leaves_the_registry_open(base: Database) -> None:
    referencia = EventOutbox(base, utc_now)
    referencia.register(Recibidor("primero"))
    verificar_consumidores(base, referencia)
    # Un arranque con otro conjunto de consumidores no puede arrancar...
    otro = EventOutbox(base, utc_now)
    otro.register(Recibidor("otro"))
    with pytest.raises(ConfigurationError):
        verificar_consumidores(base, otro)
    # ...y por eso no queda sellado: el registro sigue abierto.
    assert not otro.sellado
    otro.register(Recibidor("extra"))
    assert otro.nombres_de_consumidores() == ("extra", "otro")


# --- Arranque real: todos los consumidores se registran antes de verificar -------------------


def test_the_real_startup_registers_every_consumer_before_the_check(kernel: Kernel) -> None:
    bus = cast(EventOutbox, kernel.services.get(SERVICE_OUTBOX))
    assert bus.sellado
    base = cast(Database, kernel.services.get(SERVICE_DATABASE))
    guardado = base.fetchall(
        "SELECT value FROM platform_metadata WHERE key = ?", (CLAVE_CONSUMIDORES,)
    )
    # El conjunto que se verificó es el que el arranque registró: no falta ni sobra ninguno.
    assert json.loads(str(guardado[0][0])) == list(bus.nombres_de_consumidores())
    with pytest.raises(ConfigurationError):
        bus.register(Recibidor("tardio"))
