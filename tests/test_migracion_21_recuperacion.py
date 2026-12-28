"""Migración 21 (solicitudes de recuperación de contraseña): esquema, restricciones y reversión protegida.

Fija: una cuenta tiene como máximo una solicitud abierta; nadie aprueba su propia recuperación; una solicitud
solo pasa a usada después de aprobarse; las cerradas no se modifican ni se borran; y la reversión se niega
mientras haya solicitudes, salvo que se pida descartarlas. Las filas se insertan con las claves foráneas
desactivadas: no hace falta una cuenta real para probar el esquema.
"""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest

from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.storage.database import Database
from natxajo_auditor.storage.migrations import (
    apply_migrations,
    pending_versions,
    rollback_migrations,
)

TABLA = "account_recovery_requests"
DISPARADORES = (
    "account_recovery_cannot_be_deleted",
    "account_recovery_closed_is_final",
    "account_recovery_used_only_after_approval",
)
INDICE_UNICO = "account_recovery_one_open"
MOMENTO = "2026-01-01T09:00:00+00:00"
PLAZO = "2026-01-02T09:00:00+00:00"


@pytest.fixture
def base(tmp_path: Path) -> Iterator[Database]:
    database = Database(tmp_path / "migracion_21.db")
    database.open()
    apply_migrations(database)
    database.execute("PRAGMA foreign_keys = OFF")
    yield database
    database.close()


def _sql(database: Database, sql: str, params: tuple[object, ...] = ()) -> sqlite3.Cursor:
    """Cada escritura va en su propia transacción: así queda confirmada y la reversión no encuentra una abierta."""
    with database.transaction() as conexion:
        return conexion.execute(sql, params)


def _objetos(database: Database, tipo: str) -> set[str]:
    return {
        str(fila[0])
        for fila in database.fetchall("SELECT name FROM sqlite_master WHERE type = ?", (tipo,))
    }


def _insertar(
    database: Database,
    usuario: str,
    estado: str = "pendiente",
    *,
    aprobada_por: str | None = None,
    cierre: str | None = None,
) -> str:
    solicitud = str(uuid.uuid4())
    codigo = "hash-de-prueba" if estado == "aprobada" else None
    vence = PLAZO if estado == "aprobada" else None
    _sql(
        database,
        f"INSERT INTO {TABLA} (id, username, company_id, status, requested_at, request_expires_at, "
        "approved_by, approved_at, code_hash, code_expires_at, closed_at) "
        "VALUES (?, ?, 'acme', ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            solicitud,
            usuario,
            estado,
            MOMENTO,
            PLAZO,
            aprobada_por,
            MOMENTO if aprobada_por else None,
            codigo,
            vence,
            cierre,
        ),
    )
    return solicitud


def test_la_migracion_21_crea_tabla_indice_y_disparadores(base: Database) -> None:
    assert TABLA in _objetos(base, "table")
    assert INDICE_UNICO in _objetos(base, "index")
    assert set(DISPARADORES) <= _objetos(base, "trigger")
    assert pending_versions(base) == []
    assert base.fetchall("PRAGMA integrity_check") == [("ok",)]


def test_una_cuenta_tiene_como_maximo_una_solicitud_abierta(base: Database) -> None:
    _insertar(base, "ana")
    with pytest.raises(sqlite3.IntegrityError):
        _insertar(base, "ana")
    # Cerrada, la anterior ya no cuenta: se puede abrir otra.
    _sql(
        base,
        f"UPDATE {TABLA} SET status = 'rechazada', closed_at = ? WHERE username = 'ana'",
        (MOMENTO,),
    )
    _insertar(base, "ana")


def test_nadie_puede_aprobar_su_propia_recuperacion_aunque_se_escriba_a_mano(
    base: Database,
) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        _insertar(base, "ana", "aprobada", aprobada_por="ana")


def test_una_solicitud_solo_se_usa_despues_de_aprobarse(base: Database) -> None:
    solicitud = _insertar(base, "ana")
    with pytest.raises(sqlite3.IntegrityError):
        _sql(
            base,
            f"UPDATE {TABLA} SET status = 'usada', used_at = ?, closed_at = ? WHERE id = ?",
            (MOMENTO, MOMENTO, solicitud),
        )


def test_una_solicitud_cerrada_no_se_modifica_ni_se_borra(base: Database) -> None:
    solicitud = _insertar(base, "ana", "rechazada", cierre=MOMENTO)
    with pytest.raises(sqlite3.IntegrityError):
        _sql(
            base,
            f"UPDATE {TABLA} SET status = 'pendiente', closed_at = NULL WHERE id = ?",
            (solicitud,),
        )
    with pytest.raises(sqlite3.IntegrityError):
        _sql(base, f"DELETE FROM {TABLA} WHERE id = ?", (solicitud,))


def test_la_reversion_se_niega_con_solicitudes_y_con_descarte_se_revierte(base: Database) -> None:
    _insertar(base, "ana", "rechazada", cierre=MOMENTO)
    with pytest.raises(StorageError):
        rollback_migrations(base, 20)
    assert TABLA in _objetos(base, "table")

    assert rollback_migrations(base, 20, discard_data=True) == [22, 21]
    assert TABLA not in _objetos(base, "table")

    assert apply_migrations(base) == [21, 22]
    assert base.fetchall(f"SELECT COUNT(*) FROM {TABLA}") == [(0,)]
    assert base.fetchall("PRAGMA integrity_check") == [("ok",)]


def test_la_reversion_sin_solicitudes_no_pide_descartar_nada(base: Database) -> None:
    assert rollback_migrations(base, 20) == [22, 21]
    assert TABLA not in _objetos(base, "table")
    assert apply_migrations(base) == [21, 22]
