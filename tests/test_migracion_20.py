"""Migración 20 (registro de caducidad de autorizaciones): reversible, con los datos protegidos y sin modificar.

Fija: la reversión se niega mientras haya caducidades registradas; con discard_data se revierte y se vuelve a
aplicar sin dejar residuos; las filas no se modifican ni se borran; y una declaración solo se anota caducada
una vez (clave primaria). Las filas se insertan con las claves foráneas desactivadas: no hace falta una
declaración real para probar el esquema.
"""

from __future__ import annotations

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

TABLA = "http_authorization_expirations"
DISPARADORES = (
    "http_authorization_expirations_are_immutable",
    "http_authorization_expirations_are_not_deleted",
)


@pytest.fixture
def base(tmp_path: Path) -> Iterator[Database]:
    database = Database(tmp_path / "migracion_20.db")
    database.open()
    apply_migrations(database)
    yield database
    database.close()


def _tablas(database: Database) -> set[str]:
    return {
        str(fila[0])
        for fila in database.fetchall("SELECT name FROM sqlite_master WHERE type = 'table'")
    }


def _disparadores(database: Database) -> set[str]:
    return {
        str(fila[0])
        for fila in database.fetchall("SELECT name FROM sqlite_master WHERE type = 'trigger'")
    }


def _insertar(database: Database, autorizacion_id: str) -> None:
    database.execute("PRAGMA foreign_keys = OFF")
    database.execute(
        f"INSERT INTO {TABLA} (authorization_id, expires_at, observed_by, observed_at) "
        "VALUES (?, '2026-01-01T00:00:00Z', 'operador_prueba', '2026-01-02T00:00:00Z')",
        (autorizacion_id,),
    )


def test_la_migracion_20_se_revierte_y_se_vuelve_a_aplicar_sin_residuos(base: Database) -> None:
    assert rollback_migrations(base, 19) == [22, 21, 20]

    assert TABLA not in _tablas(base)
    assert not (set(DISPARADORES) & _disparadores(base))

    assert pending_versions(base) == [20, 21, 22]
    assert apply_migrations(base) == [20, 21, 22]
    assert TABLA in _tablas(base)
    assert set(DISPARADORES) <= _disparadores(base)
    assert base.fetchall("PRAGMA integrity_check") == [("ok",)]


def test_la_reversion_se_niega_si_hay_caducidades_registradas(base: Database) -> None:
    _insertar(base, "AUT-REVERSION")

    with pytest.raises(StorageError):
        rollback_migrations(base, 19)

    # La negativa no toca nada: la tabla y su fila siguen ahí.
    assert TABLA in _tablas(base)
    assert base.fetchall(f"SELECT COUNT(*) FROM {TABLA}") == [(1,)]


def test_con_discard_data_la_reversion_borra_la_tabla_y_se_puede_reaplicar(base: Database) -> None:
    _insertar(base, "AUT-DESCARTE")

    assert rollback_migrations(base, 19, discard_data=True) == [22, 21, 20]
    assert TABLA not in _tablas(base)

    assert apply_migrations(base) == [20, 21, 22]
    assert base.fetchall(f"SELECT COUNT(*) FROM {TABLA}") == [(0,)]


def test_una_caducidad_registrada_no_se_modifica(base: Database) -> None:
    _insertar(base, "AUT-INMUTABLE")

    with pytest.raises(StorageError, match="no se modifican"):
        base.execute(f"UPDATE {TABLA} SET observed_by = 'otro_operador'")


def test_una_caducidad_registrada_no_se_borra(base: Database) -> None:
    _insertar(base, "AUT-PERMANENTE")

    with pytest.raises(StorageError, match="no se borran"):
        base.execute(f"DELETE FROM {TABLA}")

    assert base.fetchall(f"SELECT COUNT(*) FROM {TABLA}") == [(1,)]


def test_una_declaracion_solo_se_anota_caducada_una_vez(base: Database) -> None:
    _insertar(base, "AUT-UNICA")

    with pytest.raises(StorageError):
        _insertar(base, "AUT-UNICA")

    assert base.fetchall(f"SELECT COUNT(*) FROM {TABLA}") == [(1,)]
