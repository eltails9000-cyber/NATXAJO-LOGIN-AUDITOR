"""Copias de seguridad de bases SQLite: contenido completo y ninguna copia parcial que quede."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.storage import backups
from natxajo_auditor.storage.backups import BackupManager
from natxajo_auditor.storage.database import Database

FILAS = 200


def _base_wal(ruta: Path) -> sqlite3.Connection:
    """Base en modo WAL con filas confirmadas que todavía no están en el archivo principal."""
    conexion = sqlite3.connect(ruta, isolation_level=None)
    conexion.execute("PRAGMA journal_mode=WAL")
    conexion.execute("CREATE TABLE t (valor TEXT)")
    conexion.executemany("INSERT INTO t VALUES (?)", [(f"fila-{i}",) for i in range(FILAS)])
    return conexion


def test_la_copia_de_una_base_wal_incluye_todo_lo_confirmado(tmp_path: Path) -> None:
    # Con copy2 solo se copiaría el archivo principal, y las filas quedarían en el -wal.
    origen = tmp_path / "natxajo.db"
    abierta = _base_wal(origen)
    try:
        manager = BackupManager(tmp_path / "copias")
        copia = manager.create(origen, label="prueba")
    finally:
        abierta.close()
    with closing(sqlite3.connect(copia)) as lectura:
        assert lectura.execute("SELECT COUNT(*) FROM t").fetchone()[0] == FILAS
        assert lectura.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert manager.integrity()["status"] == "healthy"


def test_una_copia_fallida_no_deja_archivos(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    origen = tmp_path / "natxajo.db"
    with closing(sqlite3.connect(origen, isolation_level=None)) as conexion:
        conexion.execute("CREATE TABLE t (valor TEXT)")

    def copia_a_medias(_origen: Path, destino: Path) -> None:
        with closing(sqlite3.connect(destino, isolation_level=None)) as copia:
            copia.execute("CREATE TABLE parcial (valor TEXT)")
        raise sqlite3.OperationalError("fallo simulado")

    monkeypatch.setattr(backups, "_copiar_sqlite", copia_a_medias)
    manager = BackupManager(tmp_path / "copias")
    with pytest.raises(StorageError, match="No se pudo crear la copia"):
        manager.create(origen, label="prueba")
    assert list(manager.backup_dir.iterdir()) == []


def test_una_copia_de_la_base_fallida_no_deja_archivo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = Database(tmp_path / "natxajo.db")
    base.open()

    class _ConexionQueFalla:
        in_transaction = False

        def backup(self, destino: sqlite3.Connection) -> None:
            destino.execute("CREATE TABLE parcial (valor TEXT)")
            raise sqlite3.OperationalError("fallo simulado")

    destino = tmp_path / "previa.db"
    # La conexión es propia del hilo: se sustituye la del hilo de esta prueba.
    monkeypatch.setattr(base._estado, "conexion", _ConexionQueFalla())
    try:
        with pytest.raises(StorageError, match="No se pudo copiar la base de datos"):
            base.snapshot(destino)
    finally:
        monkeypatch.undo()
        base.close()
    assert not destino.exists()
