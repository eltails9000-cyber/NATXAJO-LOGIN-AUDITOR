"""Outbox bajo contención de SQLite: qué consume intentos, qué se aplaza y qué se entrega una vez.

Los bloqueos se provocan con otra conexión que los mantiene hasta que la prueba los suelta. No hay
tiempos aleatorios ni dependencia del planificador.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from natxajo_auditor.storage import outbox as ob
from natxajo_auditor.storage.database import Database
from natxajo_auditor.storage.outbox import DEAD, DELIVERED, PENDING, DispatchReport, EventOutbox
from tests.apoyo_outbox import (
    EVENTO,
    PREFIJO_PERSISTENTE,
    Efecto,
    confirma_y_falla_una_vez,
    crear_base,
    efectos,
    estado,
    falla_la_primera_vez,
    filas,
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


# (a) (b) Un bloqueo temporal no consume intentos y el evento sigue recuperable.
def test_bloqueo_temporal_en_escritura_no_consume_intentos(base: Database) -> None:
    bus = EventOutbox(base, reloj, max_attempts=1)
    sembrar(base)
    consumidor = Efecto()
    bus.register(consumidor)

    soltar = retener(base.path, "escritura")
    try:
        rep = bus.dispatch_pending()
    finally:
        soltar()

    assert rep == DispatchReport(aplazados=1)
    assert consumidor.llamadas == 0
    assert filas(base) == [(PENDING, 0, None)]

    assert bus.dispatch_pending() == DispatchReport(delivered=1)
    assert filas(base) == [(DELIVERED, 0, None)]
    assert efectos(base) == 1


def test_bloqueo_en_commit_revierte_el_efecto_y_luego_no_duplica(base: Database) -> None:
    bus = EventOutbox(base, reloj, max_attempts=1)
    sembrar(base)
    consumidor = Efecto()
    bus.register(consumidor)

    soltar = retener(base.path, "lectura")  # el COMMIT necesita el bloqueo exclusivo
    try:
        rep = bus.dispatch_pending()
    finally:
        soltar()

    assert rep == DispatchReport(aplazados=1)
    assert consumidor.llamadas == 1  # se ejecutó, pero su transacción se revirtió
    assert efectos(base) == 0
    assert filas(base) == [(PENDING, 0, None)]

    assert bus.dispatch_pending() == DispatchReport(delivered=1)
    assert efectos(base) == 1  # un único efecto, aunque el consumidor se haya ejecutado dos veces


# (c) Un fallo real del consumidor sí consume intentos.
def test_fallo_real_del_consumidor_consume_intentos(base: Database) -> None:
    bus = EventOutbox(base, reloj, max_attempts=5)
    sembrar(base)
    bus.register(Efecto(fallos=1))

    rep = bus.dispatch_pending()

    assert rep == DispatchReport(failed=1)
    estado_evento, intentos, error = filas(base)[0]
    assert (estado_evento, intentos) == (PENDING, 1)
    assert error is not None and error.startswith("efecto: RuntimeError")
    assert efectos(base) == 0

    assert bus.dispatch_pending() == DispatchReport(delivered=1)
    assert efectos(base) == 1


# (d) Se respeta max_attempts y un evento muerto no se reintenta.
def test_max_attempts_cierra_el_evento_y_no_se_reintenta(base: Database) -> None:
    bus = EventOutbox(base, reloj, max_attempts=3)
    sembrar(base)
    consumidor = Efecto(fallos=10**6)
    bus.register(consumidor)

    assert bus.dispatch_pending() == DispatchReport(failed=1)
    assert bus.dispatch_pending() == DispatchReport(failed=1)
    assert bus.dispatch_pending() == DispatchReport(failed=1, dead=1)
    assert bus.dispatch_pending() == DispatchReport()
    assert consumidor.llamadas == 3
    assert filas(base)[0][:2] == (DEAD, 3)


# (e) Ningún efecto se aplica dos veces aunque el COMMIT se reporte como fallido.
def test_commit_confirmado_pero_reportado_como_error_no_duplica(
    base: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    bus = EventOutbox(base, reloj, max_attempts=1)
    sembrar(base)
    consumidor = Efecto()
    bus.register(consumidor)
    monkeypatch.setattr(base, "transaction", confirma_y_falla_una_vez(base.transaction))

    assert bus.dispatch_pending() == DispatchReport(aplazados=1)
    assert efectos(base) == 1  # el COMMIT sí ocurrió

    # El error es de E/S persistente: queda anotado en el evento, que sigue pendiente.
    [(estado_evento, intentos, error)] = filas(base)
    assert (estado_evento, intentos) == (PENDING, 0)
    assert error is not None and error.startswith(PREFIJO_PERSISTENTE)

    assert bus.dispatch_pending() == DispatchReport(delivered=1)
    assert consumidor.llamadas == 1  # la entrega ya registrada evita la segunda ejecución
    assert efectos(base) == 1
    assert filas(base) == [(DELIVERED, 0, None)]


def test_emit_no_lanza_aunque_el_despacho_posterior_encuentre_bloqueo(base: Database) -> None:
    bus = EventOutbox(base, reloj, max_attempts=1)
    bus.register(Efecto(fallos=1))
    soltar: list[Any] = []

    original = bus._deliver

    def entregar_y_bloquear(event: Any) -> Any:
        resultado = original(event)
        if not soltar:
            soltar.append(retener(base.path, "escritura"))
        return resultado

    bus._deliver = entregar_y_bloquear  # type: ignore[method-assign]
    try:
        bus.emit(EVENTO, {"module": "a"})  # no debe lanzar: la confirmación ya está hecha
    finally:
        for liberar in soltar:
            liberar()
    assert filas(base) == [(PENDING, 0, None)]


# Presupuesto de drenado.
def test_presupuesto_de_lotes_reparte_un_backlog_grande(
    base: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ob, "MAX_LOTES_POR_DESPACHO", 1)
    bus = EventOutbox(base, reloj)
    sembrar(base, 450)
    consumidor = Efecto()
    bus.register(consumidor)

    assert bus.dispatch_pending() == DispatchReport(delivered=200)
    assert bus.pending_count() == 250
    assert bus.dispatch_pending() == DispatchReport(delivered=200)
    assert bus.dispatch_pending() == DispatchReport(delivered=50)
    assert bus.pending_count() == 0
    assert efectos(base) == 450
    assert len(base.fetchall("SELECT DISTINCT event_id FROM efectos")) == 450


def test_lote_pequeno_se_drena_en_una_llamada(base: Database) -> None:
    bus = EventOutbox(base, reloj)
    sembrar(base, 3)
    bus.register(Efecto())
    assert bus.dispatch_pending() == DispatchReport(delivered=3)


def test_productor_concurrente_no_alarga_la_llamada_mas_alla_del_presupuesto(
    base: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ob, "MAX_LOTES_POR_DESPACHO", 4)

    class BusConProductor(EventOutbox):
        """Tras cada entrega, otro hilo emite un evento nuevo (sin transacción abierta)."""

        emitidos = 0

        def _marcar_entregado(self, event_id: str) -> bool:
            resultado = super()._marcar_entregado(event_id)
            self.emitidos += 1
            hilo = threading.Thread(
                target=self.emit, args=(EVENTO, {"module": f"p{self.emitidos}"})
            )
            hilo.start()
            hilo.join(10)
            return resultado

    bus = BusConProductor(base, reloj)
    sembrar(base)
    bus.register(Efecto())
    rep = bus.dispatch_pending()
    # El presupuesto corta: sin él, la llamada seguiría mientras haya emisiones.
    assert rep.delivered == 4
    assert bus.pending_count() >= 1  # lo que queda se entrega en la siguiente llamada


# Informe de despacho: una instancia no cuenta lo que hace otra.
class BusConHueco(EventOutbox):
    """Permite que otra instancia actúe entre el SELECT de este despacho y la entrega."""

    antes_entrega: Any = None
    antes_registro: Any = None

    def _deliver(self, event: Any) -> Any:
        if self.antes_entrega is not None:
            gancho, self.antes_entrega = self.antes_entrega, None
            gancho()
        return super()._deliver(event)

    def _record_failure(self, event_id: str, fallo: Any) -> Any:
        if self.antes_registro is not None:
            gancho, self.antes_registro = self.antes_registro, None
            gancho()
        return super()._record_failure(event_id, fallo)


def test_informe_no_cuenta_eventos_que_entrego_otra_instancia(base: Database) -> None:
    bus = BusConHueco(base, reloj)
    sembrar(base, 2)
    consumidor = Efecto()
    bus.register(consumidor)
    otra = Database(base.path)
    otra.open()
    otro_bus = EventOutbox(otra, reloj)
    otro_bus.register(Efecto())
    bus.antes_entrega = lambda: otro_bus.dispatch_pending()

    assert bus.dispatch_pending() == DispatchReport()
    assert consumidor.llamadas == 0
    assert filas(base) == [(DELIVERED, 0, None), (DELIVERED, 0, None)]
    otra.close()


def test_fallo_tardio_no_cuenta_ni_reabre_el_evento(base: Database) -> None:
    bus = BusConHueco(base, reloj, max_attempts=5)
    sembrar(base)
    bus.register(Efecto(fallos=1))
    otra = Database(base.path)
    otra.open()
    bus.antes_registro = lambda: otra.execute("UPDATE event_outbox SET status = 'delivered'")

    assert bus.dispatch_pending() == DispatchReport()
    assert filas(base) == [(DELIVERED, 0, None)]
    otra.close()


def test_dead_por_otra_instancia_no_se_reabre_ni_cuenta_como_entregado(base: Database) -> None:
    bus = BusConHueco(base, reloj, max_attempts=1)
    sembrar(base)
    consumidor = Efecto()
    bus.register(consumidor)
    otra = Database(base.path)
    otra.open()
    bus.antes_entrega = lambda: otra.execute(
        "UPDATE event_outbox SET status = 'dead', attempts = 1, last_error = 'otra instancia'"
    )

    assert bus.dispatch_pending() == DispatchReport()
    assert filas(base) == [(DEAD, 1, "otra instancia")]
    assert efectos(base) == 1  # el efecto sí se aplicó: queda registrado y no se repite
    otra.close()


def test_fallo_de_evento_ya_muerto_no_cuenta(base: Database) -> None:
    bus = BusConHueco(base, reloj, max_attempts=1)
    sembrar(base)
    bus.register(Efecto(fallos=1))
    otra = Database(base.path)
    otra.open()
    bus.antes_entrega = lambda: otra.execute(
        "UPDATE event_outbox SET status = 'dead', attempts = 1, last_error = 'otra instancia'"
    )

    assert bus.dispatch_pending() == DispatchReport()
    assert filas(base) == [(DEAD, 1, "otra instancia")]
    otra.close()


def test_ya_entregado_antes_del_despacho_no_cuenta(base: Database) -> None:
    bus = EventOutbox(base, reloj)
    sembrar(base)
    base.execute("UPDATE event_outbox SET status = 'delivered'")
    bus.register(Efecto())
    assert bus.dispatch_pending() == DispatchReport()


# Errores de almacenamiento: anotación, memoria del proceso y antigüedad.
def test_error_persistente_se_anota_y_se_olvida_al_entregar(
    base: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    bus = EventOutbox(base, reloj, max_attempts=1)
    sembrar(base)
    consumidor = Efecto()
    bus.register(consumidor)
    # Solo falla la primera transacción (la de la entrega); la anotación sí se puede escribir.
    monkeypatch.setattr(base, "transaction", falla_la_primera_vez(base.transaction))

    assert bus.dispatch_pending() == DispatchReport(aplazados=1)
    assert consumidor.llamadas == 0
    [(estado_evento, intentos, error)] = filas(base)
    assert (estado_evento, intentos) == (PENDING, 0)
    assert error is not None and error.startswith(PREFIJO_PERSISTENTE)
    assert len(bus.errores_de_almacenamiento()) == 1
    assert bus.ultimo_error_persistente() is not None

    # falla_la_primera_vez solo falla una transacción: la siguiente llamada ya funciona.
    assert bus.dispatch_pending() == DispatchReport(delivered=1)
    assert filas(base) == [(DELIVERED, 0, None)]
    assert bus.errores_de_almacenamiento() == []
    assert bus.ultimo_error_persistente() is None


def test_si_la_base_no_admite_la_anotacion_el_error_queda_en_memoria(
    base: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    bus = EventOutbox(base, reloj, max_attempts=1)
    sembrar(base)
    bus.register(Efecto())
    monkeypatch.setattr(base, "transaction", transaccion_rota)

    assert bus.dispatch_pending() == DispatchReport(aplazados=1)
    assert filas(base) == [(PENDING, 0, None)]  # la anotación falló: no hay rastro en el evento
    assert bus.errores_de_almacenamiento() == []
    recordado = bus.ultimo_error_persistente()
    assert recordado is not None and recordado.startswith(PREFIJO_PERSISTENTE)


def test_error_transitorio_no_deja_rastro(base: Database) -> None:
    bus = EventOutbox(base, reloj, max_attempts=1)
    sembrar(base)
    bus.register(Efecto())

    soltar = retener(base.path, "escritura")
    try:
        assert bus.dispatch_pending() == DispatchReport(aplazados=1)
    finally:
        soltar()

    assert filas(base) == [(PENDING, 0, None)]
    assert bus.errores_de_almacenamiento() == []
    assert bus.ultimo_error_persistente() is None


def test_antiguedad_del_pendiente_mas_antiguo_sigue_al_reloj(base: Database) -> None:
    sembrar(base, 2)  # ambos eventos tienen la hora de reloj(): 09:00 UTC
    ahora = [reloj()]
    bus = EventOutbox(base, lambda: ahora[0])

    assert bus.antiguedad_del_pendiente_mas_antiguo() == 0.0
    ahora[0] = reloj().replace(minute=1, second=30)
    assert bus.antiguedad_del_pendiente_mas_antiguo() == 90.0

    base.execute("UPDATE event_outbox SET status = 'delivered'")
    assert bus.antiguedad_del_pendiente_mas_antiguo() is None


def test_un_fallo_bloquea_a_los_posteriores_sin_consumir_sus_intentos(base: Database) -> None:
    bus = EventOutbox(base, reloj, max_attempts=5)
    sembrar(base, 2)
    bus.register(Efecto(fallos=10**6))
    assert bus.dispatch_pending() == DispatchReport(failed=1)
    # El primer evento falla y el segundo no se intenta: el orden de entrega se conserva.
    assert estado(base) == [(PENDING, 1), (PENDING, 0)]
