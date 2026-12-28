"""Outbox con concurrencia: intentos, estado tardío, despacho simultáneo y eventos rezagados.

Cada prueba fija el entrelazado que necesita la carrera con barreras, eventos o un cerrojo de
prueba con ganchos. Ninguna depende del planificador del sistema. La de regresión de contadores
comprueba un resultado que la corrección garantiza en cualquier orden.
"""

import sqlite3
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from natxajo_auditor.core.events import Event
from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.storage.database import Database
from natxajo_auditor.storage.migrations import apply_migrations
from natxajo_auditor.storage.outbox import (
    DEAD,
    DELIVERED,
    DISPATCH_BATCH,
    PENDING,
    DispatchReport,
    EventOutbox,
)

NOW = datetime(2026, 1, 1, 9, 0, tzinfo=UTC)
ESPERA_S = 10.0
ILIMITADO = 10**6


def _reloj() -> datetime:
    return NOW


class Contador:
    """Consumidor de prueba: una fila por entrega. Falla sus primeras `fallos` invocaciones."""

    name = "contador"

    def __init__(self, fallos: int = 0) -> None:
        self.fallos = fallos
        self.invocaciones: Counter[str] = Counter()
        self._cerrojo = threading.Lock()

    def accepts(self, event: Event) -> bool:
        return True

    def handle(self, event: Event, connection: sqlite3.Connection) -> None:
        connection.execute(
            "INSERT INTO pruebas_entregas (consumer, event_id) VALUES (?, ?)",
            (self.name, event.event_id),
        )
        with self._cerrojo:
            self.invocaciones[event.event_id] += 1
            falla = self.invocaciones[event.event_id] <= self.fallos
        if falla:
            raise RuntimeError("fallo simulado")


class _CerrojoDePrueba:
    """Cerrojo con ganchos en los dos puntos de la carrera. Cada gancho actúa una sola vez.

    `al_fallar` se ejecuta cuando un intento no bloqueante no obtiene el cerrojo, antes de que
    el llamador regrese. `antes_de_liberar` se ejecuta justo antes de soltarlo.
    """

    def __init__(
        self,
        *,
        al_fallar: Callable[[], None] | None = None,
        antes_de_liberar: Callable[[], None] | None = None,
    ) -> None:
        self._real = threading.Lock()
        self._al_fallar = al_fallar
        self._antes_de_liberar = antes_de_liberar

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        if self._real.acquire(blocking, timeout):
            return True
        gancho, self._al_fallar = self._al_fallar, None
        if gancho is not None:
            gancho()
        return False

    def release(self) -> None:
        gancho, self._antes_de_liberar = self._antes_de_liberar, None
        if gancho is not None:
            gancho()
        self._real.release()


@pytest.fixture
def base(tmp_path: Path) -> Iterator[Database]:
    db = Database(tmp_path / "bus.db")
    db.open()
    apply_migrations(db)
    db.execute("CREATE TABLE pruebas_entregas (consumer TEXT NOT NULL, event_id TEXT NOT NULL)")
    yield db
    db.close()


def _otra_conexion(base: Database) -> Database:
    """Segunda instancia de base de datos sobre el mismo fichero, como la de otro proceso."""
    otra = Database(base.path)
    otra.open()
    return otra


def _sembrar(db: Database, n: int) -> list[str]:
    """Crea n eventos sin consumidores (quedan entregados) y los devuelve a pendiente."""
    emisor = EventOutbox(db, _reloj)
    ids = [emisor.emit("module.enabled", {"module": f"m{i}"}).event_id for i in range(n)]
    db.execute("UPDATE event_outbox SET status = ?, last_error = NULL", (PENDING,))
    return ids


def _estado(db: Database, event_id: str) -> tuple[str, int, str | None]:
    fila = db.fetchall(
        "SELECT status, attempts, last_error FROM event_outbox WHERE event_id = ?", (event_id,)
    )[0]
    return str(fila[0]), int(fila[1]), None if fila[2] is None else str(fila[2])


def _entregas(db: Database, event_id: str) -> int:
    fila = db.fetchall("SELECT COUNT(*) FROM pruebas_entregas WHERE event_id = ?", (event_id,))
    return int(fila[0][0])


def _pendientes(db: Database) -> int:
    fila = db.fetchall("SELECT COUNT(*) FROM event_outbox WHERE status = ?", (PENDING,))
    return int(fila[0][0])


def _posicion(sentencias: list[str], prefijo: str) -> int:
    for indice, sentencia in enumerate(sentencias):
        if sentencia.startswith(prefijo):
            return indice
    raise AssertionError(f"no se ejecutó {prefijo!r}: {sentencias}")


# --- D1: los incrementos de intentos no se pierden -------------------------------------------


def test_registro_de_fallo_va_en_una_sola_transaccion(base: Database) -> None:
    [evento] = _sembrar(base, 1)
    bus = EventOutbox(base, _reloj, max_attempts=ILIMITADO)
    sentencias: list[str] = []
    conexion = base.connection
    conexion.set_trace_callback(sentencias.append)
    try:
        bus._record_failure(evento, ("contador", RuntimeError("x")))
    finally:
        conexion.set_trace_callback(None)
    orden = [
        _posicion(sentencias, prefijo)
        for prefijo in ("BEGIN", "SELECT attempts", "UPDATE event_outbox", "COMMIT")
    ]
    assert orden == sorted(orden)


def test_otra_instancia_no_escribe_entre_la_lectura_y_la_escritura_del_fallo(
    base: Database,
) -> None:
    [evento] = _sembrar(base, 1)
    otra = _otra_conexion(base)
    bus_a = EventOutbox(base, _reloj, max_attempts=ILIMITADO)
    bus_b = EventOutbox(otra, _reloj, max_attempts=ILIMITADO)
    resultado: dict[str, BaseException | None] = {}

    def otra_instancia_registra() -> None:
        try:
            bus_b._record_failure(evento, ("contador", RuntimeError("y")))
        except StorageError as exc:
            resultado["error"] = exc
        else:
            resultado["error"] = None
        finally:
            otra.cerrar_conexion_del_hilo()

    hilo_b = threading.Thread(target=otra_instancia_registra)
    lanzado = False

    def al_ejecutar(sentencia: str) -> None:
        # Dentro de la transacción de A, justo después de leer `attempts`.
        nonlocal lanzado
        if sentencia.startswith("SELECT attempts") and not lanzado:
            lanzado = True
            hilo_b.start()
            hilo_b.join(ESPERA_S)

    conexion = base.connection
    conexion.set_trace_callback(al_ejecutar)
    try:
        bus_a._record_failure(evento, ("contador", RuntimeError("x")))
    finally:
        conexion.set_trace_callback(None)
    hilo_b.join(ESPERA_S)
    assert not hilo_b.is_alive()
    error = resultado.get("error")
    assert isinstance(error, StorageError), "la otra instancia debía esperar"
    assert isinstance(error.__cause__, sqlite3.OperationalError)
    assert "locked" in str(error)
    assert _estado(base, evento)[1] == 1


def test_dos_instancias_no_pierden_incrementos_de_intentos(base: Database) -> None:
    ids = _sembrar(base, 60)
    otra = _otra_conexion(base)
    consumidor = Contador(fallos=2)
    pares = [
        (base, EventOutbox(base, _reloj, max_attempts=ILIMITADO)),
        (otra, EventOutbox(otra, _reloj, max_attempts=ILIMITADO)),
    ]
    for _, bus in pares:
        bus.register(consumidor)

    def vaciar(db: Database, bus: EventOutbox) -> None:
        limite = time.monotonic() + 60
        while _pendientes(db) > 0 and time.monotonic() < limite:
            bus.dispatch_pending()
            time.sleep(0.0005)
        db.cerrar_conexion_del_hilo()

    with ThreadPoolExecutor(max_workers=4) as pool:
        futuros = [pool.submit(vaciar, db, bus) for db, bus in pares for _ in range(2)]
        for futuro in futuros:
            futuro.result(timeout=90)

    assert _pendientes(base) == 0
    for evento in ids:
        # Tres invocaciones (dos fallos y un éxito) y una sola entrega con efecto. Los fallos
        # registrados mientras el evento seguía pendiente suman intentos; un fallo que llega después
        # de la entrega de otra instancia no suma (no reabre ni altera el evento), así que el número
        # de intentos registrados va de 0 a 2. Ver la prueba de D2 más abajo.
        estado, intentos, error = _estado(base, evento)
        assert estado == DELIVERED
        assert error is None
        assert 0 <= intentos <= 2
        assert _entregas(base, evento) == 1
        assert consumidor.invocaciones[evento] == 3


# --- D2: un fallo tardío no reabre un evento entregado ni fallido ----------------------------


def test_fallo_tardio_no_modifica_un_evento_entregado(base: Database) -> None:
    [evento] = _sembrar(base, 1)
    bus = EventOutbox(base, _reloj)
    bus.register(Contador())
    bus.dispatch_pending()
    assert _estado(base, evento) == (DELIVERED, 0, None)

    assert bus._record_failure(evento, ("contador", RuntimeError("tardío"))) is None
    assert _estado(base, evento) == (DELIVERED, 0, None)


def test_fallo_tardio_no_modifica_un_evento_fallido(base: Database) -> None:
    [evento] = _sembrar(base, 1)
    bus = EventOutbox(base, _reloj, max_attempts=1)
    bus.register(Contador(fallos=ILIMITADO))
    bus.dispatch_pending()
    antes = _estado(base, evento)
    assert antes[0] == DEAD

    assert bus._record_failure(evento, ("contador", RuntimeError("tardío"))) is None
    assert _estado(base, evento) == antes


def test_fallo_que_llega_tras_la_entrega_de_otra_instancia_no_reabre_el_evento(
    base: Database,
) -> None:
    [evento] = _sembrar(base, 1)
    otra = _otra_conexion(base)
    bus_a = EventOutbox(base, _reloj, max_attempts=ILIMITADO)
    bus_a.register(Contador(fallos=ILIMITADO))
    bus_b = EventOutbox(otra, _reloj, max_attempts=ILIMITADO)
    bus_b.register(Contador())

    en_puerta = threading.Event()
    liberar = threading.Event()
    registro_original = bus_a._record_failure

    def retener(event_id: str, failure: tuple[str, Exception]) -> Any:
        # A ya revirtió su transacción; B entrega el evento antes de que A registre su fallo.
        en_puerta.set()
        assert liberar.wait(ESPERA_S)
        return registro_original(event_id, failure)

    bus_a._record_failure = retener  # type: ignore[method-assign]
    with ThreadPoolExecutor(1) as pool:
        fallo = pool.submit(bus_a.dispatch_pending)
        assert en_puerta.wait(ESPERA_S)
        bus_b.dispatch_pending()
        liberar.set()
        fallo.result(timeout=ESPERA_S)

    assert _estado(base, evento)[0] == DELIVERED
    assert _entregas(base, evento) == 1


# --- D3: dos despachos simultáneos en una misma instancia no se ejecutan a la vez ------------


def test_despacho_concurrente_en_la_misma_instancia_vuelve_sin_entrar(base: Database) -> None:
    _sembrar(base, 3)
    bus = EventOutbox(base, _reloj)
    bus.register(Contador())
    dentro = threading.Event()
    liberar = threading.Event()
    llamadas: list[int] = []
    dispatch_original = bus._dispatch

    def dispatch() -> DispatchReport:
        llamadas.append(1)
        if len(llamadas) == 1:
            dentro.set()
            assert liberar.wait(ESPERA_S)
        return dispatch_original()

    bus._dispatch = dispatch  # type: ignore[method-assign]
    with ThreadPoolExecutor(1) as pool:
        titular = pool.submit(bus.dispatch_pending)
        assert dentro.wait(ESPERA_S)
        informe = bus.dispatch_pending()
        assert len(llamadas) == 1, "el segundo despacho entró mientras el primero trabajaba"
        assert informe == DispatchReport()
        liberar.set()
        titular.result(timeout=ESPERA_S)
    assert _pendientes(base) == 0


# --- D4: los eventos confirmados durante un despacho se entregan -----------------------------


def test_evento_confirmado_justo_antes_de_soltar_el_cerrojo_se_entrega(base: Database) -> None:
    bus = EventOutbox(base, _reloj)
    bus.register(Contador())
    confirmados: list[str] = []

    def confirmar_en_la_ventana() -> None:
        confirmados.append(bus.emit("module.enabled", {"module": "ventana"}).event_id)

    bus._cerrojo_despacho = _CerrojoDePrueba(  # type: ignore[assignment]
        antes_de_liberar=confirmar_en_la_ventana
    )
    bus.dispatch_pending()

    assert len(confirmados) == 1
    assert _estado(base, confirmados[0])[0] == DELIVERED
    assert _pendientes(base) == 0


def test_confirmacion_mientras_el_titular_despacha_no_queda_pendiente(base: Database) -> None:
    _sembrar(base, 1)
    bus = EventOutbox(base, _reloj)
    bus.register(Contador())
    en_puerta = threading.Event()
    liberar = threading.Event()
    emisor_bloqueado = threading.Event()
    titular_termino = threading.Event()
    entrega_original = bus._deliver

    def entregar(evento: Event) -> Any:
        # Tras entregar el primer evento el titular ya leyó su lote y no lo volverá a leer.
        resultado = entrega_original(evento)
        if not en_puerta.is_set():
            en_puerta.set()
            assert liberar.wait(ESPERA_S)
        return resultado

    def esperar_al_titular() -> None:
        # El emisor no obtiene el cerrojo: su evento solo se entrega si el titular lo ve.
        emisor_bloqueado.set()
        assert titular_termino.wait(ESPERA_S)

    bus._deliver = entregar  # type: ignore[method-assign]
    bus._cerrojo_despacho = _CerrojoDePrueba(  # type: ignore[assignment]
        al_fallar=esperar_al_titular
    )
    with ThreadPoolExecutor(2) as pool:
        titular = pool.submit(lambda: (bus.dispatch_pending(), titular_termino.set()))
        assert en_puerta.wait(ESPERA_S)
        emisor = pool.submit(bus.emit, "module.enabled", {"module": "tardío"})
        assert emisor_bloqueado.wait(ESPERA_S)
        liberar.set()
        titular.result(timeout=ESPERA_S)
        emitido = emisor.result(timeout=ESPERA_S)

    assert _estado(base, emitido.event_id)[0] == DELIVERED
    assert _pendientes(base) == 0


def test_un_despacho_drena_todos_los_pendientes_aunque_superen_un_lote(base: Database) -> None:
    ids = _sembrar(base, DISPATCH_BATCH + 250)
    bus = EventOutbox(base, _reloj)
    bus.register(Contador())

    informe = bus.dispatch_pending()

    assert informe.delivered == len(ids)
    assert _pendientes(base) == 0


def test_un_fallo_persistente_no_repite_la_pasada_en_bucle(base: Database) -> None:
    _sembrar(base, 3)
    bus = EventOutbox(base, _reloj)
    bus.register(Contador(fallos=ILIMITADO))
    registros: list[str] = []
    registro_original = bus._record_failure

    def contar(event_id: str, failure: tuple[str, Exception]) -> Any:
        registros.append(event_id)
        return registro_original(event_id, failure)

    bus._record_failure = contar  # type: ignore[method-assign]
    informe = bus.dispatch_pending()

    assert len(registros) == 1
    assert informe.failed == 1
    assert _pendientes(base) == 3
