"""Fase B del outbox: reanudación del despacho, validación de consumidores al arrancar, dead sin
reapertura, errores que no consumen intentos y alertas de diagnóstico.

Los bloqueos se provocan con otra conexión que los mantiene hasta que la prueba los suelta.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from natxajo_auditor.core.exceptions import ConfigurationError, StorageError
from natxajo_auditor.kernel import composition
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.maintenance.diagnostics import Status, _outbox
from natxajo_auditor.storage.audit import AuditConsumer, AuditLog
from natxajo_auditor.storage.database import Database
from natxajo_auditor.storage.outbox import DispatchReport, EventOutbox
from tests.apoyo_outbox import (
    EVENTO,
    Efecto,
    Intruso,
    confirma_y_falla_una_vez,
    crear_base,
    distintos,
    efectos,
    estado,
    otra_instancia,
    reloj,
    retener,
    sembrar,
    transaccion_rota,
)


@pytest.fixture
def base(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Database]:
    db = crear_base(tmp_path, monkeypatch)
    yield db
    db.close()


def _pendientes_tolerante(bus: EventOutbox) -> int:
    """Lectura de observación del drenado.

    Un bloqueo transitorio del otro proceso no es un fallo del drenado: esta lectura se reintenta.
    Lo que verifica la prueba es el total entregado, no que cada lectura tenga éxito a la primera.
    """
    for _ in range(200):
        try:
            return bus.pending_count()
        except StorageError:
            time.sleep(0.01)
    return bus.pending_count()


# 1. Dos instancias drenando simultáneamente el mismo backlog.
def test_dos_instancias_drenan_el_mismo_backlog(base: Database) -> None:
    n = 600
    sembrar(base, n)
    otra = otra_instancia(base)
    bus_a = EventOutbox(base, reloj)
    bus_a.register(Efecto())
    bus_b = EventOutbox(otra, reloj)
    bus_b.register(Efecto())
    barrera = threading.Barrier(2)
    entregados: list[int] = []
    errores: list[BaseException] = []

    def drenar(bus: EventOutbox, db: Database) -> None:
        try:
            barrera.wait(10)
            total = 0
            for _ in range(500):
                total += bus.dispatch_pending().delivered
                if _pendientes_tolerante(bus) == 0:
                    break
            entregados.append(total)
        except BaseException as exc:  # noqa: BLE001 - la prueba debe ver cualquier fallo del hilo
            errores.append(exc)
        finally:
            db.cerrar_conexion_del_hilo()

    hilos = [
        threading.Thread(target=drenar, args=(bus_a, base)),
        threading.Thread(target=drenar, args=(bus_b, otra)),
    ]
    for hilo in hilos:
        hilo.start()
    for hilo in hilos:
        hilo.join(60)
    otra.close()
    assert errores == []
    assert sum(entregados) == n  # cada transición pending->delivered se cuenta una sola vez
    assert bus_a.pending_count() == 0
    assert efectos(base) == n
    assert distintos(base) == n


# 2. Fallo persistente de almacenamiento cuando se agota el presupuesto.
def test_fallo_persistente_al_agotar_el_presupuesto_no_entra_en_bucle(
    base: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    sembrar(base, 1200)
    efecto = Efecto()
    bus = EventOutbox(base, reloj)
    bus.register(efecto)
    assert bus.dispatch_pending().delivered == 1000  # presupuesto: 5 lotes de 200
    assert bus.pending_count() == 200

    monkeypatch.setattr(base, "transaction", transaccion_rota)
    assert bus.dispatch_pending() == DispatchReport(aplazados=1)

    assert bus.pending_count() == 200
    assert efecto.llamadas == 1000
    assert all(attempts == 0 for _, attempts in estado(base))


# 3. Reanudación posterior sin nueva emisión.
def test_reanudacion_con_dispatch_sin_nueva_emision(base: Database) -> None:
    sembrar(base, 1200)
    efecto = Efecto()
    bus = EventOutbox(base, reloj)
    bus.register(efecto)
    assert bus.dispatch_pending().delivered == 1000
    assert bus.dispatch_pending().delivered == 200
    assert bus.pending_count() == 0
    assert efectos(base) == 1200


def test_reanudacion_desde_una_lectura_de_auditoria(base: Database) -> None:
    sembrar(base, 1200)
    efecto = Efecto()
    bus = EventOutbox(base, reloj)
    bus.register(efecto)
    bus.register(AuditConsumer())
    auditoria = AuditLog(base, bus)
    auditoria.list_events(limit=10)
    assert efecto.llamadas == 1000
    auditoria.list_events(limit=10)
    assert bus.pending_count() == 0
    assert efecto.llamadas == 1200


# 4. Sin duplicados cuando un COMMIT se reporta como fallido en medio de la reanudación.
def test_reanudacion_sin_duplicados_con_fallo_tras_confirmar(
    base: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    sembrar(base, 1200)
    efecto = Efecto()
    bus = EventOutbox(base, reloj)
    bus.register(efecto)
    assert bus.dispatch_pending().delivered == 1000

    monkeypatch.setattr(base, "transaction", confirma_y_falla_una_vez(base.transaction))
    assert bus.dispatch_pending().aplazados == 1
    assert bus.dispatch_pending().delivered == 200
    assert bus.pending_count() == 0
    assert efecto.llamadas == 1200  # el evento confirmado no se ejecuta otra vez
    assert efectos(base) == 1200
    assert distintos(base) == 1200


# 5. Consumidores diferentes entre instancias: el arranque debe detenerse.
def test_arranque_se_detiene_si_los_consumidores_difieren(
    context: RuntimeContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    primera = Kernel(context, password_iterations=1_000)
    primera.start()
    primera.stop()

    class EventOutboxConOtroConsumidor(EventOutbox):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self.register(Efecto())

    monkeypatch.setattr(composition, "EventOutbox", EventOutboxConOtroConsumidor)
    segunda = Kernel(context, password_iterations=1_000)
    with pytest.raises(ConfigurationError, match="consumidores"):
        segunda.start()


def test_arranque_con_el_mismo_conjunto_de_consumidores_funciona(context: RuntimeContext) -> None:
    primera = Kernel(context, password_iterations=1_000)
    primera.start()
    primera.stop()
    segunda = Kernel(context, password_iterations=1_000)
    segunda.start()
    segunda.stop()


# 6. Los eventos dead no se reabren; reencolar no repite efectos ya aplicados.
def test_dead_no_se_reabre_y_no_se_reintenta_solo(base: Database) -> None:
    bus = EventOutbox(base, reloj, max_attempts=1)
    sembrar(base)
    efecto = Efecto(fallos=1)
    bus.register(efecto)
    assert bus.dispatch_pending() == DispatchReport(failed=1, dead=1)
    assert bus.dispatch_pending() == DispatchReport()
    assert efecto.llamadas == 1
    assert estado(base) == [("dead", 1)]


def test_reencolar_evento_con_efecto_ya_aplicado_no_repite_el_efecto(base: Database) -> None:
    bus = EventOutbox(base, reloj)
    sembrar(base)
    efecto = Efecto()
    bus.register(efecto)
    bus.register(AuditConsumer())
    assert bus.dispatch_pending().delivered == 1

    base.execute("UPDATE event_outbox SET status = 'dead', attempts = 5 WHERE name = ?", (EVENTO,))
    auditoria = AuditLog(base, bus)
    assert bus.requeue_dead(audit=auditoria, actor="prueba") == 1
    # La confirmación del reencolado ya dispara un despacho: el evento se entrega sin repetir efecto.
    bus.dispatch_pending()
    assert bus.pending_count() == 0
    assert base.fetchall("SELECT status, attempts FROM event_outbox WHERE name = ?", (EVENTO,)) == [
        ("delivered", 0)
    ]
    assert efecto.llamadas == 1
    assert efectos(base) == 1


# 7. Los errores de almacenamiento no consumen intentos.
def test_bloqueo_al_registrar_el_fallo_no_consume_intentos(base: Database) -> None:
    class BusConBloqueoEnRegistro(EventOutbox):
        def _record_failure(self, event_id: str, failure: tuple[str, Exception]) -> Any:
            soltar = retener(base.path, "escritura")
            try:
                return super()._record_failure(event_id, failure)
            finally:
                soltar()

    bus = BusConBloqueoEnRegistro(base, reloj, max_attempts=1)
    sembrar(base)
    bus.register(Efecto(fallos=1))
    assert bus.dispatch_pending() == DispatchReport(aplazados=1)
    assert estado(base) == [("pending", 0)]


def test_bloqueo_exclusivo_en_la_lectura_no_consume_intentos(base: Database) -> None:
    bus = EventOutbox(base, reloj, max_attempts=1)
    sembrar(base)
    efecto = Efecto()
    bus.register(efecto)
    soltar = retener(base.path, "exclusiva")
    try:
        rep = bus.dispatch_pending()
    finally:
        soltar()
    assert rep == DispatchReport(aplazados=1)
    assert efecto.llamadas == 0
    assert estado(base) == [("pending", 0)]


# 8. Los errores reales del consumidor sí consumen intentos.
def test_fallo_real_del_consumidor_consume_intentos(base: Database) -> None:
    bus = EventOutbox(base, reloj, max_attempts=5)
    sembrar(base)
    bus.register(Efecto(fallos=1))
    assert bus.dispatch_pending() == DispatchReport(failed=1)
    assert estado(base) == [("pending", 1)]


def test_denegacion_del_autorizador_consume_intentos(base: Database) -> None:
    bus = EventOutbox(base, reloj, max_attempts=5)
    sembrar(base)
    bus.register(Intruso())
    assert bus.dispatch_pending() == DispatchReport(failed=1)
    estado_evento, intentos, error = base.fetchall(
        "SELECT status, attempts, last_error FROM event_outbox"
    )[0]
    assert (estado_evento, intentos) == ("pending", 1)
    assert error is not None and error.startswith("intruso: DatabaseError: not authorized")


# 9. Alertas y antigüedad en el diagnóstico.
def test_diagnostico_muestra_aplazados_por_almacenamiento(
    base: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    sembrar(base)
    bus = EventOutbox(base, reloj)
    bus.register(Efecto())
    monkeypatch.setattr(base, "transaction", transaccion_rota)
    bus.dispatch_pending()

    check = _outbox(bus)
    assert check.status == Status.AVISO
    assert "almacenamiento" in repr(check)


def test_diagnostico_informa_de_la_antiguedad_sin_dar_alerta(base: Database) -> None:
    sembrar(base)
    ahora = [reloj().replace(minute=1, second=30)]
    bus = EventOutbox(base, lambda: ahora[0])
    bus.register(Efecto())

    check = _outbox(bus)
    assert check.status == Status.OK
    assert "pendientes de entrega: 1" in check.detail
    assert "el más antiguo lleva 90 s" in check.detail


def test_diagnostico_avisa_de_eventos_fallidos(base: Database) -> None:
    bus = EventOutbox(base, reloj, max_attempts=1)
    sembrar(base)
    bus.register(Efecto(fallos=1))
    bus.dispatch_pending()

    check = _outbox(bus)
    assert check.status == Status.AVISO
    assert "1 evento(s) fallido(s)" in check.detail
