"""Reversión de migraciones: no borra en silencio ni la cola de eventos, ni la auditoría, ni las empresas.

Antes de esta corrección, revertir a la versión 7 borraba event_outbox con sus eventos pendientes y
quitaba las columnas de trazabilidad de audit_events sin pedir confirmación. La migración 6 borraba
las empresas creadas por el administrador por la misma vía. Estas pruebas fijan que:

- una reversión que borraría filas protegidas se niega, y no cambia nada;
- con discard_data=True la reversión sí se aplica;
- toda tabla que una reversión borra está declarada como protegida o como derivada. Así una migración
  futura no puede borrar datos sin decidirlo.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

import pytest

from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.storage.database import Database
from natxajo_auditor.storage.migrations import (
    DERIVED_TABLES,
    MIGRATIONS,
    PROTECTED_BY_MIGRATION,
    apply_migrations,
    rollback_migrations,
)

DROP_TABLE = re.compile(r"DROP\s+TABLE\s+(\w+)", re.IGNORECASE)


@pytest.fixture
def base(tmp_path: Path) -> Iterator[Database]:
    database = Database(tmp_path / "reversion_protegida.db")
    database.open()
    apply_migrations(database)
    yield database
    database.close()


def _version_maxima(database: Database) -> int:
    return int(database.fetchall("SELECT MAX(version) FROM schema_migrations")[0][0])


def _existe(database: Database, tabla: str) -> bool:
    return bool(
        database.fetchall("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (tabla,))
    )


def _evento_pendiente(database: Database) -> None:
    database.execute(
        "INSERT INTO event_outbox (event_id, name, category, occurred_at, payload) "
        "VALUES ('evento-1', 'prueba.evento', 'operativo', '2026-01-01T00:00:00Z', '{}')"
    )


def _auditoria(database: Database) -> None:
    database.execute(
        "INSERT INTO audit_events (event_type, payload) VALUES ('prueba.evento', '{}')"
    )


def test_rolling_back_to_7_refuses_while_the_outbox_holds_pending_events(base: Database) -> None:
    _evento_pendiente(base)
    with pytest.raises(StorageError, match="event_outbox"):
        rollback_migrations(base, 7)
    # Nada ha cambiado: la tabla, su fila y la versión siguen ahí.
    assert _version_maxima(base) == 22
    assert _existe(base, "event_outbox")
    assert base.fetchall("SELECT COUNT(*) FROM event_outbox")[0][0] == 1


def test_discard_data_allows_the_outbox_rollback_and_the_schema_comes_back(base: Database) -> None:
    _evento_pendiente(base)
    revertidas = rollback_migrations(base, 7, discard_data=True)
    assert revertidas == [22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8]
    assert not _existe(base, "event_outbox")
    apply_migrations(base)
    assert _existe(base, "event_outbox")
    assert base.fetchall("SELECT COUNT(*) FROM event_outbox")[0][0] == 0


def test_rolling_back_to_7_refuses_while_the_audit_trail_has_events(base: Database) -> None:
    _auditoria(base)
    with pytest.raises(StorageError, match="audit_events"):
        rollback_migrations(base, 7)
    assert _version_maxima(base) == 22
    # La trazabilidad que añade la migración 8 sigue en su sitio.
    columnas = {row[1] for row in base.fetchall("PRAGMA table_info(audit_events)")}
    assert {"event_id", "category", "company_id", "actor"} <= columnas


def test_rolling_back_to_5_refuses_while_companies_exist(base: Database) -> None:
    base.execute("INSERT INTO companies (id, name) VALUES ('empresa-a', 'Empresa A')")
    with pytest.raises(StorageError, match="companies"):
        rollback_migrations(base, 5)
    assert _version_maxima(base) == 22
    assert base.fetchall("SELECT name FROM companies WHERE id = 'empresa-a'") == [("Empresa A",)]


def test_the_seeded_platform_company_alone_does_not_block_the_rollback(base: Database) -> None:
    # Sin empresas creadas por el administrador, solo queda la fila que siembra la migración 6.
    assert rollback_migrations(base, 5) == [
        22,
        21,
        20,
        19,
        18,
        17,
        16,
        15,
        14,
        13,
        12,
        11,
        10,
        9,
        8,
        7,
        6,
    ]
    assert _version_maxima(base) == 5


def test_every_table_dropped_by_a_reversion_is_protected_or_derived() -> None:
    sin_decision: list[str] = []
    for migration in MIGRATIONS:
        declaradas = set(PROTECTED_BY_MIGRATION.get(migration.version, ())) | set(
            DERIVED_TABLES.get(migration.version, ())
        )
        for statement in migration.down:
            for tabla in DROP_TABLE.findall(statement):
                if tabla not in declaradas:
                    sin_decision.append(f"migración {migration.version}: {tabla}")
    assert sin_decision == []


def test_derived_tables_are_not_also_listed_as_protected() -> None:
    for version, tablas in DERIVED_TABLES.items():
        protegidas = set(PROTECTED_BY_MIGRATION.get(version, ()))
        assert not protegidas & set(tablas), version
