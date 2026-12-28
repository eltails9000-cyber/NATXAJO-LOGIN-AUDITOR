"""Conexiones SQLite por hilo: cada hilo tiene su conexión, su transacción y sus callbacks, y la cierra.

Las pruebas usan bases temporales. Ninguna toca la base real del proyecto.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, cast

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, StorageError
from natxajo_auditor.pruebas import motor
from natxajo_auditor.pruebas.cliente import ClienteHttp
from natxajo_auditor.pruebas.modelo import Limites
from natxajo_auditor.security.guard import _is_marked
from natxajo_auditor.security.tenancy import Actor
from natxajo_auditor.storage import database as modulo_base
from natxajo_auditor.storage.audit import AuditLog
from natxajo_auditor.storage.database import Database


@pytest.fixture
def base(tmp_path: Path) -> Iterator[Database]:
    db = Database(tmp_path / "natxajo.db")
    db.open()
    db.execute("CREATE TABLE cuentas (usuario TEXT PRIMARY KEY, estado TEXT NOT NULL)")
    db.execute("INSERT INTO cuentas (usuario, estado) VALUES ('operador', 'activa')")
    yield db
    db.close()


def en_hilo(objetivo: Callable[[], Any]) -> Any:
    """Ejecuta objetivo en otro hilo, devuelve su resultado y relanza su excepción con su tipo original."""
    with ThreadPoolExecutor(max_workers=1) as grupo:
        return grupo.submit(objetivo).result()


def test_cada_hilo_tiene_su_conexion_y_la_cierra(base: Database) -> None:
    principal = base.connection

    def leer_y_cerrar() -> tuple[list[tuple[Any, ...]], bool]:
        filas = base.fetchall("SELECT estado FROM cuentas")
        propia = base.connection is not principal
        base.cerrar_conexion_del_hilo()
        return filas, propia

    filas, propia = en_hilo(leer_y_cerrar)
    assert filas == [("activa",)]
    assert propia
    assert base.conexiones_abiertas() == 1
    assert base.connection is principal


def test_no_se_comparte_la_conexion_entre_hilos(base: Database) -> None:
    principal = base.connection
    with pytest.raises(sqlite3.ProgrammingError):
        en_hilo(lambda: principal.execute("SELECT 1"))


def test_no_se_desactiva_la_comprobacion_de_hilo_de_sqlite() -> None:
    assert "check_same_thread" not in Path(modulo_base.__file__).read_text(encoding="utf-8")


def test_transaccion_y_after_commit_son_propios_de_cada_hilo(base: Database) -> None:
    llamados: list[str] = []

    def registrar_en_otro_hilo() -> list[str]:
        # Este hilo no tiene transacción: el callback se ejecuta de inmediato y no entra en la del principal.
        ejecutados: list[str] = []
        base.after_commit(lambda: ejecutados.append("otro hilo"))
        return ejecutados

    with base.transaction():
        base.after_commit(lambda: llamados.append("principal"))
        assert en_hilo(registrar_en_otro_hilo) == ["otro hilo"]
        assert llamados == []
    assert llamados == ["principal"]


def test_lectura_ve_los_cambios_confirmados(base: Database) -> None:
    otra = sqlite3.connect(base.path, isolation_level=None)
    otra.execute("UPDATE cuentas SET estado = 'deshabilitada' WHERE usuario = 'operador'")
    otra.close()
    with base.lectura() as conexion:
        filas = conexion.execute("SELECT estado FROM cuentas").fetchall()
    assert filas == [("deshabilitada",)]


def test_lectura_no_escribe_y_termina_aunque_falle(base: Database) -> None:
    with pytest.raises(StorageError), base.lectura():
        base.execute("UPDATE cuentas SET estado = 'ilegal'")
    assert not base.connection.in_transaction
    assert base.fetchall("SELECT estado FROM cuentas") == [("activa",)]
    with base.transaction() as conexion:
        conexion.execute("UPDATE cuentas SET estado = 'despues'")
    assert base.fetchall("SELECT estado FROM cuentas") == [("despues",)]


def test_lectura_termina_al_lanzar_una_autorizacion(base: Database) -> None:
    with pytest.raises(AuthorizationError), base.lectura():
        raise AuthorizationError("sin permiso: prueba")
    assert not base.connection.in_transaction


def test_transaccion_fallida_revierte_y_deja_la_conexion_libre(base: Database) -> None:
    with pytest.raises(ValueError), base.transaction() as conexion:
        conexion.execute("UPDATE cuentas SET estado = 'parcial'")
        raise ValueError("fallo")
    assert not base.connection.in_transaction
    assert base.fetchall("SELECT estado FROM cuentas") == [("activa",)]


def test_no_hay_transacciones_anidadas(base: Database) -> None:
    with base.transaction():
        with pytest.raises(StorageError), base.transaction():
            pass
        with pytest.raises(StorageError), base.lectura():
            pass
    assert not base.connection.in_transaction


def test_si_no_se_puede_revertir_se_cierra_la_conexion_del_hilo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _ConexionQueNoRevierte:
        def __init__(self) -> None:
            self.in_transaction = False
            self.cerrada = False

        def execute(self, sql: str, params: Any = ()) -> None:
            if sql == "BEGIN IMMEDIATE":
                self.in_transaction = True
            elif sql == "ROLLBACK":
                raise sqlite3.OperationalError("disco lleno")

        def close(self) -> None:
            self.cerrada = True

    db = Database(tmp_path / "natxajo.db")
    db.open()
    falsa = _ConexionQueNoRevierte()
    monkeypatch.setattr(db._estado, "conexion", falsa)
    with pytest.raises(ValueError), db.transaction():
        raise ValueError("fallo")
    assert falsa.cerrada
    assert db._estado.conexion is None
    monkeypatch.undo()
    db.close()


def test_close_cierra_la_base_y_no_abre_conexiones_nuevas(tmp_path: Path) -> None:
    db = Database(tmp_path / "natxajo.db")
    db.open()
    assert db.conexiones_abiertas() == 1
    db.close()
    assert db.conexiones_abiertas() == 0
    with pytest.raises(StorageError):
        en_hilo(lambda: db.connection)
    with pytest.raises(StorageError):
        _ = db.connection


def _contexto(concurrencia: int, cerrar: Callable[[], None]) -> motor.Contexto:
    return motor.Contexto(
        cliente=cast(ClienteHttp, None),  # _caso se sustituye en estas pruebas: no hay cliente
        limites=Limites(concurrencia=concurrencia),
        presupuesto=motor.Presupuesto(1000),
        cancelacion=threading.Event(),
        cerrar_conexion_del_hilo=cerrar,
    )


def test_ejecutar_casos_cierra_la_conexion_de_cada_hilo(
    base: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    hilos: set[int] = set()

    def caso_que_revalida(caso: int, contexto: motor.Contexto) -> int:
        hilos.add(threading.get_ident())
        base.fetchall(
            "SELECT estado FROM cuentas"
        )  # como una revalidación dentro del hilo del grupo
        time.sleep(0.01)
        return caso

    monkeypatch.setattr(motor, "_caso", caso_que_revalida)
    monkeypatch.setattr(motor, "numerar", list)
    resultados = motor.ejecutar_casos(list(range(12)), _contexto(4, base.cerrar_conexion_del_hilo))
    assert resultados == list(range(12))
    assert len(hilos) > 1
    assert base.conexiones_abiertas() == 1


def test_un_error_cancela_los_casos_pendientes(
    base: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    ejecutados: list[int] = []

    def caso_que_falla(caso: int, contexto: motor.Contexto) -> int:
        ejecutados.append(caso)
        if caso == 0:
            raise AuthorizationError("sin permiso: prueba")
        time.sleep(0.2)
        return caso

    monkeypatch.setattr(motor, "_caso", caso_que_falla)
    monkeypatch.setattr(motor, "numerar", list)
    with pytest.raises(AuthorizationError):
        motor.ejecutar_casos(list(range(12)), _contexto(2, base.cerrar_conexion_del_hilo))
    assert len(ejecutados) < 12
    assert base.conexiones_abiertas() == 1


def test_una_auditoria_fallida_no_da_por_registrada_la_denegacion(
    arrancar: Callable[..., Any], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    kernel = arrancar()
    guard = kernel.security.guard

    def auditoria_caida(self: AuditLog, *args: Any, **kwargs: Any) -> None:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(AuditLog, "record", auditoria_caida)
    caplog.set_level(logging.ERROR)
    error = AuthorizationError("sin permiso: prueba")
    guard._registrar_denegacion(
        Actor(username="operador", company_id="empresa", session_id=None),
        "permiso.prueba",
        "sin permiso: prueba",
        None,
        error,
    )
    # Se deshace antes de cerrar el kernel: el cierre también audita y no debe fallar por este parche.
    monkeypatch.undo()
    assert str(error) == "sin permiso: prueba"
    assert not _is_marked(error)
    assert any("no quedó registrada en la auditoría" in nota for nota in error.__notes__)
    assert any(
        registro.levelno == logging.ERROR and "NO registrada" in registro.getMessage()
        for registro in caplog.records
    )


def test_una_base_ocupada_da_un_error_de_la_plataforma_y_no_cambia_nada(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Visto en Windows con una máquina lenta: el error de SQLite salía en bruto y la CLI mostraba una traza."""
    monkeypatch.setattr(modulo_base, "ESPERA_BLOQUEO_S", 0.05)
    base = Database(tmp_path / "ocupada.db")
    base.open()
    base.execute("CREATE TABLE datos (valor INTEGER)")
    otra = sqlite3.connect(tmp_path / "ocupada.db", isolation_level=None)
    try:
        otra.execute("BEGIN IMMEDIATE")
        with pytest.raises(StorageError, match="ocupada") as caso, base.transaction() as conexion:
            conexion.execute("INSERT INTO datos VALUES (1)")
        assert isinstance(caso.value.__cause__, sqlite3.OperationalError)
        otra.execute("ROLLBACK")
        # La conexión queda utilizable en cuanto se libera la base.
        with base.transaction() as conexion:
            conexion.execute("INSERT INTO datos VALUES (2)")
        assert base.fetchall("SELECT valor FROM datos") == [(2,)]
    finally:
        otra.close()
        base.close()
