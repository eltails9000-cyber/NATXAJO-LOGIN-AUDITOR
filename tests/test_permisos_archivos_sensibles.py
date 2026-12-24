"""Permisos de los archivos sensibles en POSIX: base nueva, snapshots, copias y temporal de restauración.

Las copias contienen hashes de contraseñas y registros de sesión. En POSIX deben quedar solo para el
propietario, con independencia del umask del proceso. En Windows el modo POSIX se ignora y se aplican
las ACL heredadas de la carpeta: estas pruebas se omiten allí y no se afirma nada sobre ese sistema.
"""

from __future__ import annotations

import os
import sqlite3
import stat
from collections.abc import Iterator
from pathlib import Path

import pytest

from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.core.utilities import create_private_exclusive
from natxajo_auditor.storage.backups import MANIFEST_SUFFIX, BackupManager
from natxajo_auditor.storage.database import Database
from natxajo_auditor.storage.restauracion import _copiar_sincronizado

pytestmark = pytest.mark.skipif(os.name == "nt", reason="los permisos POSIX no existen en Windows")


@pytest.fixture
def umask_abierto() -> Iterator[None]:
    """Umask de un sistema con permisos abiertos (0022): la prueba no depende del entorno."""
    anterior = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(anterior)


def _modo(ruta: Path) -> int:
    return stat.S_IMODE(ruta.stat().st_mode)


def _base_con_datos(ruta: Path) -> None:
    conexion = sqlite3.connect(ruta)
    try:
        conexion.execute("CREATE TABLE t (x TEXT)")
        conexion.execute("INSERT INTO t VALUES ('a')")
        conexion.commit()
    finally:
        conexion.close()


def test_create_private_exclusive_crea_solo_para_el_propietario(
    tmp_path: Path, umask_abierto: None
) -> None:
    ruta = tmp_path / "nuevo.bin"
    with create_private_exclusive(ruta) as handle:
        handle.write(b"contenido")
    assert _modo(ruta) == 0o600
    assert ruta.read_bytes() == b"contenido"


def test_create_private_exclusive_nunca_sobrescribe(tmp_path: Path, umask_abierto: None) -> None:
    ruta = tmp_path / "existente.bin"
    ruta.write_bytes(b"previo")
    with pytest.raises(FileExistsError):
        create_private_exclusive(ruta)
    assert ruta.read_bytes() == b"previo"


def test_base_nueva_nace_solo_para_el_propietario(tmp_path: Path, umask_abierto: None) -> None:
    ruta = tmp_path / "natxajo.db"
    base = Database(ruta)
    base.open()
    try:
        assert _modo(ruta) == 0o600
    finally:
        base.close()


def test_abrir_base_existente_no_cambia_su_modo(tmp_path: Path, umask_abierto: None) -> None:
    ruta = tmp_path / "natxajo.db"
    _base_con_datos(ruta)
    os.chmod(ruta, 0o644)
    base = Database(ruta)
    base.open()
    base.close()
    # El archivo existente no se toca: quien lo creó decide sus permisos.
    assert _modo(ruta) == 0o644


def test_snapshot_de_migracion_nace_solo_para_el_propietario(
    tmp_path: Path, umask_abierto: None
) -> None:
    base = Database(tmp_path / "natxajo.db")
    base.open()
    try:
        base.connection.execute("CREATE TABLE t (x TEXT)")
        destino = tmp_path / "copias" / "previa.db"
        base.snapshot(destino)
        assert _modo(destino) == 0o600
        with pytest.raises(StorageError):
            base.snapshot(destino)
    finally:
        base.close()


def test_copia_de_base_queda_solo_para_el_propietario(tmp_path: Path, umask_abierto: None) -> None:
    origen = tmp_path / "natxajo.db"
    _base_con_datos(origen)
    copia = BackupManager(tmp_path / "copias").create(origen, "prueba")
    assert _modo(copia) == 0o600
    assert _modo(copia.with_name(copia.name + MANIFEST_SUFFIX)) == 0o600


def test_copia_de_archivo_no_sqlite_no_hereda_modo_abierto(
    tmp_path: Path, umask_abierto: None
) -> None:
    # copy2 conserva el modo del origen; la copia debe quedar cerrada aunque el origen sea legible.
    origen = tmp_path / "config.json"
    origen.write_text("{}", encoding="utf-8")
    os.chmod(origen, 0o644)
    copia = BackupManager(tmp_path / "copias").create(origen, "config")
    assert _modo(copia) == 0o600


def test_temporal_de_restauracion_queda_solo_para_el_propietario(
    tmp_path: Path, umask_abierto: None
) -> None:
    # El temporal sustituye a la base viva con os.replace: hereda este modo.
    origen = tmp_path / "origen.db"
    origen.write_bytes(b"contenido")
    temporal = tmp_path / ".natxajo.db.temporal.tmp"
    _copiar_sincronizado(origen, temporal)
    assert temporal.read_bytes() == b"contenido"
    assert _modo(temporal) == 0o600
    with pytest.raises(FileExistsError):
        _copiar_sincronizado(origen, temporal)
