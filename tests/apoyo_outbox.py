"""Apoyo compartido por las pruebas de contención del outbox y de la Fase B.

Los bloqueos de SQLite se provocan con otra conexión que los mantiene hasta que la prueba los
suelta, así que no dependen del tiempo. La espera de SQLite se reduce para que las pruebas sean
rápidas; las invariantes no dependen de ese valor.
"""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

import natxajo_auditor.storage.database as dbmod
from natxajo_auditor.storage.database import Database
from natxajo_auditor.storage.migrations import apply_migrations
from natxajo_auditor.storage.outbox import PENDING, EventOutbox

EVENTO = "module.enabled"
ESPERA_PRUEBA_S = 0.2
SQLITE_IOERR = 10
PREFIJO_PERSISTENTE = "almacenamiento persistente: SQLITE_IOERR"


class ErrorInyectado(sqlite3.OperationalError):
    """Error de SQLite con código SQLITE_IOERR (persistente), lanzado por la prueba."""

    sqlite_errorcode = SQLITE_IOERR


def reloj() -> datetime:
    return datetime(2026, 1, 1, 9, 0, tzinfo=UTC)


def crear_base(carpeta: Path, monkeypatch: pytest.MonkeyPatch) -> Database:
    """Base migrada con la tabla `efectos`, que registra lo que hacen los consumidores de prueba."""
    monkeypatch.setattr(dbmod, "ESPERA_BLOQUEO_S", ESPERA_PRUEBA_S)
    db = Database(carpeta / "bus.db")
    db.open()
    apply_migrations(db)
    db.execute("CREATE TABLE efectos (event_id TEXT NOT NULL)")
    return db


def otra_instancia(base: Database) -> Database:
    """Segunda instancia sobre el mismo fichero, como la de otro proceso."""
    otra = Database(base.path)
    otra.open()
    return otra


class Efecto:
    """Consumidor que deja un efecto en `efectos`. Puede fallar después de escribir."""

    name = "efecto"

    def __init__(self, fallos: int = 0) -> None:
        self.fallos = fallos
        self.llamadas = 0

    def accepts(self, event: Any) -> bool:
        return event.name == EVENTO

    def handle(self, event: Any, connection: sqlite3.Connection) -> None:
        self.llamadas += 1
        connection.execute("INSERT INTO efectos (event_id) VALUES (?)", (event.event_id,))
        if self.llamadas <= self.fallos:
            raise RuntimeError("fallo del consumidor")


class Intruso:
    """Consumidor que intenta escribir en una tabla de la plataforma: el autorizador lo rechaza."""

    name = "intruso"

    def accepts(self, event: Any) -> bool:
        return event.name == EVENTO

    def handle(self, event: Any, connection: sqlite3.Connection) -> None:
        connection.execute(
            "INSERT INTO platform_metadata (key, value) VALUES (?, ?)", (event.event_id, "1")
        )


def retener(ruta: Path, modo: str) -> Callable[[], None]:
    """Mantiene un bloqueo de SQLite en otra conexión. La función devuelta lo suelta.

    modo: "escritura" (RESERVED: bloquea las escrituras), "lectura" (SHARED: bloquea el COMMIT)
    o "exclusiva" (EXCLUSIVE: bloquea también las lecturas).
    """
    listo, liberar = threading.Event(), threading.Event()

    def sostener() -> None:
        conexion = sqlite3.connect(str(ruta), isolation_level=None, timeout=0)
        try:
            if modo == "escritura":
                conexion.execute("BEGIN IMMEDIATE")
            elif modo == "exclusiva":
                conexion.execute("BEGIN EXCLUSIVE")
            else:
                conexion.execute("BEGIN")
                conexion.execute("SELECT COUNT(*) FROM event_outbox").fetchall()
            listo.set()
            liberar.wait(10)
            conexion.execute("ROLLBACK")
        finally:
            conexion.close()

    hilo = threading.Thread(target=sostener)
    hilo.start()
    assert listo.wait(10), "el bloqueo de prueba no se tomó"

    def soltar() -> None:
        liberar.set()
        hilo.join(10)

    return soltar


def sembrar(db: Database, n: int = 1) -> None:
    """Crea n eventos y los deja pendientes.

    Se emiten en una sola transacción para que sea rápido. Al confirmarse, el despacho de la
    instancia auxiliar (sin consumidores) los marca como entregados; después se devuelven a
    pendientes. Las pruebas registran sus consumidores después de esto.
    """
    bus = EventOutbox(db, reloj)
    with db.transaction() as conexion:
        for i in range(n):
            bus.emit(EVENTO, {"module": f"m{i}"}, connection=conexion)
    db.execute("UPDATE event_outbox SET status = ?, attempts = 0, last_error = NULL", (PENDING,))


def estado(db: Database) -> list[tuple[Any, ...]]:
    return db.fetchall("SELECT status, attempts FROM event_outbox ORDER BY seq")


def filas(db: Database) -> list[tuple[Any, ...]]:
    return db.fetchall("SELECT status, attempts, last_error FROM event_outbox ORDER BY seq")


def efectos(db: Database) -> int:
    return int(db.fetchall("SELECT COUNT(*) FROM efectos")[0][0])


def distintos(db: Database) -> int:
    return int(db.fetchall("SELECT COUNT(DISTINCT event_id) FROM efectos")[0][0])


@contextmanager
def transaccion_rota() -> Iterator[sqlite3.Connection]:
    """Sustituto de Database.transaction que falla siempre, antes de abrir la transacción."""
    raise ErrorInyectado("disk I/O error persistente")
    yield  # pragma: no cover


def falla_la_primera_vez(original: Callable[[], Any]) -> Callable[[], Any]:
    """Sustituto de Database.transaction: la primera transacción falla; las siguientes funcionan."""
    pendiente = [True]

    @contextmanager
    def transaccion() -> Iterator[sqlite3.Connection]:
        if pendiente[0]:
            pendiente[0] = False
            raise ErrorInyectado("disk I/O error persistente")
        with original() as conexion:
            yield conexion

    return transaccion


def confirma_y_falla_una_vez(original: Callable[[], Any]) -> Callable[[], Any]:
    """Sustituto de Database.transaction: el COMMIT ocurre, pero la primera vez el llamador
    recibe un error de E/S, como si la confirmación se hubiera reportado mal."""
    pendiente = [True]

    @contextmanager
    def transaccion() -> Iterator[sqlite3.Connection]:
        with original() as conexion:
            yield conexion
        if pendiente[0]:
            pendiente[0] = False
            raise ErrorInyectado("disk I/O error (confirmado pero reportado como fallido)")

    return transaccion
