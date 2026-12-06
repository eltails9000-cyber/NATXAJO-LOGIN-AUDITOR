"""Versiones de migración en la restauración.

Una copia de versión anterior es admisible y no se migra durante la comprobación. Una de versión
posterior, con migraciones desconocidas, con nombres distintos o con huecos se rechaza sin cambiar
la base actual ni la copia. Todo se prueba en carpetas temporales.
"""

from __future__ import annotations

import contextlib
import shutil
import sqlite3
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from natxajo_auditor.core.contracts import BACKUP_RESTORE_CONFIRMATION
from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.core.utilities import sha256_file
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.storage.database import Database
from natxajo_auditor.storage.migrations import MIGRATIONS, apply_migrations
from natxajo_auditor.storage.restauracion import EVENTO_FALLIDO
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER

CONFIRMACION = BACKUP_RESTORE_CONFIRMATION
# Tablas que contienen datos de negocio. La auditoría y el outbox se excluyen porque cada rechazo
# deja en ellas su constancia, que es lo único que debe cambiar.
TABLAS_NEGOCIO = (
    "accounts",
    "roles",
    "role_grants",
    "role_parents",
    "account_roles",
    "permission_grants",
    "module_states",
    "platform_metadata",
    "schema_migrations",
)
VERSION_ACTUAL = MIGRATIONS[-1].version


@pytest.fixture
def sesion(kernel: Kernel, admin: tuple[str, str]) -> Iterator[str]:
    token = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(token, ADMIN_PASSWORD)
    yield token


def _base(kernel: Kernel) -> Path:
    return kernel.context.storage_dir / "natxajo.db"


def _copia_editada(
    kernel: Kernel,
    tmp_path: Path,
    etiqueta: str,
    editar: Callable[[sqlite3.Connection], None],
) -> Path:
    """Copia de la base actual con su control de versiones editado. El manifiesto es válido."""
    origen = tmp_path / f"{etiqueta}.db"
    copia_base = kernel.backups.create(_base(kernel), label="base")
    shutil.copy2(copia_base, origen)
    with contextlib.closing(sqlite3.connect(origen)) as conexion:
        editar(conexion)
        conexion.commit()
    return kernel.backups.create(origen, label=etiqueta)


def _copia_antigua(kernel: Kernel, tmp_path: Path) -> Path:
    """Base creada solo con las migraciones anteriores a la última, como la de una versión previa."""
    origen = tmp_path / "antigua.db"
    base = Database(origen)
    base.open()
    try:
        apply_migrations(base, MIGRATIONS[:-1])
    finally:
        base.close()
    return kernel.backups.create(origen, label="antigua")


def _versiones(ruta: Path) -> list[int]:
    uri = f"{ruta.resolve().as_uri()}?mode=ro"
    with contextlib.closing(sqlite3.connect(uri, uri=True)) as conexion:
        filas = conexion.execute(
            "SELECT version FROM schema_migrations ORDER BY version"
        ).fetchall()
    return [int(fila[0]) for fila in filas]


def _datos_de_negocio(ruta: Path) -> dict[str, list[tuple[object, ...]]]:
    uri = f"{ruta.resolve().as_uri()}?mode=ro"
    datos: dict[str, list[tuple[object, ...]]] = {}
    with contextlib.closing(sqlite3.connect(uri, uri=True)) as conexion:
        for tabla in TABLAS_NEGOCIO:
            filas = conexion.execute(f"SELECT * FROM {tabla}").fetchall()
            datos[tabla] = sorted(filas, key=repr)
    return datos


def _tipos_de_auditoria(ruta: Path) -> list[str]:
    uri = f"{ruta.resolve().as_uri()}?mode=ro"
    with contextlib.closing(sqlite3.connect(uri, uri=True)) as conexion:
        filas = conexion.execute("SELECT event_type FROM audit_events ORDER BY id").fetchall()
    return [str(fila[0]) for fila in filas]


def _comprobar_rechazo(kernel: Kernel, sesion: str, copia: Path, fragmento: str) -> None:
    """La copia se rechaza en el plan y en la restauración, y la base actual no cambia en sus datos."""
    base = _base(kernel)
    datos_antes = _datos_de_negocio(base)
    auditoria_antes = _tipos_de_auditoria(base)
    sha_copia = sha256_file(copia)

    plan = kernel.restauracion.plan(sesion, copia)
    assert not plan.valida
    assert plan.motivo is not None
    assert fragmento in plan.motivo

    with pytest.raises(StorageError, match=fragmento):
        kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)

    assert _datos_de_negocio(base) == datos_antes
    # La copia no se migra ni se modifica durante la comprobación.
    assert sha256_file(copia) == sha_copia
    # El único cambio en la base es la constancia del fallo.
    assert _tipos_de_auditoria(base) == [*auditoria_antes, EVENTO_FALLIDO]
    assert (
        kernel.audit.events_of_type(EVENTO_FALLIDO)[-1]["payload"]["fase"] == "verificacion_copia"
    )
    carpeta = kernel.context.storage_dir / "backups"
    assert not any("previa-restauracion" in ruta.name for ruta in carpeta.iterdir())


def test_una_copia_de_version_anterior_se_admite_y_no_se_migra_al_restaurar(
    kernel: Kernel, admin: tuple[str, str], sesion: str, tmp_path: Path
) -> None:
    antigua = _copia_antigua(kernel, tmp_path)
    sha_antes = sha256_file(antigua)

    plan = kernel.restauracion.plan(sesion, antigua)
    assert plan.valida, plan.motivo

    resultado = kernel.restauracion.restaurar(sesion, antigua, confirmacion=CONFIRMACION)

    assert resultado.archivo == antigua.name
    assert sha256_file(antigua) == sha_antes
    # La base restaurada conserva su versión: la migración pendiente la aplicará el próximo arranque.
    assert _versiones(_base(kernel)) == [version for version in range(1, VERSION_ACTUAL)]


def test_una_copia_de_la_version_actual_se_admite(
    kernel: Kernel, admin: tuple[str, str], sesion: str
) -> None:
    copia = kernel.backups.create(_base(kernel), label="actual")
    assert kernel.restauracion.plan(sesion, copia).valida


def test_una_copia_de_version_futura_se_rechaza_sin_cambiar_nada(
    kernel: Kernel, admin: tuple[str, str], sesion: str, tmp_path: Path
) -> None:
    futura = _copia_editada(
        kernel,
        tmp_path,
        "futura",
        lambda conexion: conexion.execute(
            "INSERT INTO schema_migrations (version, name) VALUES (?, ?)", (99, "futura")
        ),
    )
    _comprobar_rechazo(kernel, sesion, futura, "posterior a esta instalación")


def test_una_migracion_con_otro_nombre_se_rechaza(
    kernel: Kernel, admin: tuple[str, str], sesion: str, tmp_path: Path
) -> None:
    incoherente = _copia_editada(
        kernel,
        tmp_path,
        "nombre",
        lambda conexion: conexion.execute(
            "UPDATE schema_migrations SET name = 'otra' WHERE version = 3"
        ),
    )
    _comprobar_rechazo(kernel, sesion, incoherente, "la migración 3 no coincide")


def test_un_hueco_en_las_migraciones_aplicadas_se_rechaza(
    kernel: Kernel, admin: tuple[str, str], sesion: str, tmp_path: Path
) -> None:
    con_hueco = _copia_editada(
        kernel,
        tmp_path,
        "hueco",
        lambda conexion: conexion.execute("DELETE FROM schema_migrations WHERE version = 5"),
    )
    _comprobar_rechazo(kernel, sesion, con_hueco, "migraciones intermedias sin aplicar")


def test_un_control_de_versiones_vacio_se_rechaza(
    kernel: Kernel, admin: tuple[str, str], sesion: str, tmp_path: Path
) -> None:
    vacia = _copia_editada(
        kernel,
        tmp_path,
        "vacio",
        lambda conexion: conexion.execute("DELETE FROM schema_migrations"),
    )
    _comprobar_rechazo(kernel, sesion, vacia, "está vacío")


def test_una_copia_sin_control_de_versiones_no_es_una_base_de_natxajo(
    kernel: Kernel, admin: tuple[str, str], sesion: str, tmp_path: Path
) -> None:
    sin_control = _copia_editada(
        kernel,
        tmp_path,
        "sincontrol",
        lambda conexion: conexion.execute("DROP TABLE schema_migrations"),
    )
    _comprobar_rechazo(kernel, sesion, sin_control, "faltan tablas")
