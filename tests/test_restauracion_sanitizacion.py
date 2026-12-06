"""Constancia sin rutas locales ni nombre de cuenta: los motivos se sanean antes de persistirse.

Los errores simulados llevan rutas de Windows, POSIX y UNC con un usuario ficticio. El error original
sigue saliendo tal cual hacia quien ejecuta la restauración; solo cambia lo que se persiste. Todo se
prueba en una instalación temporal. Ninguna prueba toca la base real.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from natxajo_auditor.core.contracts import BACKUP_RESTORE_CONFIRMATION
from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.storage import restauracion
from natxajo_auditor.storage.restauracion import (
    EVENTO_COMPLETADO,
    EVENTO_FALLIDO,
    EVENTO_INICIO,
    NOMBRE_DIARIO,
)
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER

CONFIRMACION = BACKUP_RESTORE_CONFIRMATION
WINDOWS = r"C:\Users\ana.perez\AppData\Local\NATXAJO\storage\natxajo.db"
POSIX = "/home/ana.perez/natxajo/storage/natxajo.db"
UNC = r"\\servidor-ana\compartido\natxajo.db"


@pytest.fixture
def sesion(kernel: Kernel, admin: tuple[str, str]) -> Iterator[str]:
    token = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(token, ADMIN_PASSWORD)
    yield token


def _base(kernel: Kernel) -> Path:
    return kernel.context.storage_dir / "natxajo.db"


def _constancia(kernel: Kernel) -> str:
    """Todo lo que queda persistido de la restauración: payloads de auditoría y diario."""
    payloads = [
        json.dumps(evento["payload"], ensure_ascii=False)
        for tipo in (EVENTO_INICIO, EVENTO_COMPLETADO, EVENTO_FALLIDO)
        for evento in kernel.audit.events_of_type(tipo)
    ]
    diario = kernel.context.storage_dir / NOMBRE_DIARIO
    if diario.exists():
        payloads.append(diario.read_text(encoding="utf-8"))
    return "\n".join(payloads)


def _ultimo_fallo(kernel: Kernel) -> dict[str, str]:
    return kernel.audit.events_of_type(EVENTO_FALLIDO)[-1]["payload"]


def test_la_ruta_del_error_de_copia_previa_no_llega_a_la_constancia(
    kernel: Kernel, admin: tuple[str, str], sesion: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    copia = kernel.backups.create(_base(kernel), label="antes")
    ruta_base = _base(kernel)

    def falla_al_crear(_origen: Path, label: str) -> Path:
        raise StorageError(f"No existe el archivo a copiar: {ruta_base}")

    monkeypatch.setattr(kernel.backups, "create", falla_al_crear)
    # El error original sale sin cambios: la ruta es el mensaje que ve quien restaura.
    with pytest.raises(StorageError, match="No existe el archivo a copiar"):
        kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)

    fallo = _ultimo_fallo(kernel)
    assert fallo["fase"] == "copia_previa"
    assert fallo["motivo"] == "No existe el archivo a copiar: <ruta>"
    texto = _constancia(kernel)
    assert str(ruta_base) not in texto
    assert str(kernel.context.storage_dir) not in texto


def test_un_error_de_sqlite_conserva_su_tipo_y_su_mensaje_sin_la_ruta(
    kernel: Kernel, admin: tuple[str, str], sesion: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    copia = kernel.backups.create(_base(kernel), label="antes")

    def falla_al_copiar(_origen: Path, _destino: Path) -> None:
        raise sqlite3.OperationalError(f"unable to open database file {WINDOWS}")

    monkeypatch.setattr(restauracion, "_copiar_sincronizado", falla_al_copiar)
    with pytest.raises(sqlite3.OperationalError):
        kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)

    fallo = _ultimo_fallo(kernel)
    assert fallo["fase"] == "temporal"
    # Se conserva el tipo y el mensaje, que sirven para diagnosticar; la ruta no.
    assert fallo["motivo"] == "OperationalError: unable to open database file <ruta>"
    texto = _constancia(kernel)
    assert "ana.perez" not in texto
    assert "AppData" not in texto


def test_un_error_del_sistema_no_muestra_el_nombre_del_archivo(
    kernel: Kernel, admin: tuple[str, str], sesion: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    copia = kernel.backups.create(_base(kernel), label="antes")

    def acceso_denegado(_origen: Path, _destino: Path) -> None:
        raise OSError(13, "Acceso denegado", WINDOWS)

    monkeypatch.setattr(restauracion, "_copiar_sincronizado", acceso_denegado)
    with pytest.raises(OSError, match="Acceso denegado"):
        kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)

    fallo = _ultimo_fallo(kernel)
    assert fallo["fase"] == "temporal"
    assert fallo["motivo"] == "Acceso denegado"
    assert "ana.perez" not in _constancia(kernel)


def test_una_restauracion_correcta_no_deja_rutas_en_la_constancia(
    kernel: Kernel, admin: tuple[str, str], sesion: str
) -> None:
    copia = kernel.backups.create(_base(kernel), label="antes")
    kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)

    texto = _constancia(kernel)
    assert str(kernel.context.storage_dir) not in texto
    assert copia.name in texto


@pytest.mark.parametrize(
    ("texto", "esperado"),
    [
        (f"No existe: {WINDOWS}", "No existe: <ruta>"),
        (f"falla en {POSIX} hoy", "falla en <ruta> hoy"),
        (f"red {UNC}", "red <ruta>"),
        ("cociente 1/2 de 3", "cociente 1/2 de 3"),
    ],
)
def test_sanear_quita_las_rutas_locales_y_respeta_el_resto(texto: str, esperado: str) -> None:
    assert restauracion._sanear(texto, ()) == esperado


def test_sanear_quita_el_nombre_de_la_cuenta_solo_como_palabra(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(restauracion, "_cuenta_del_sistema", lambda: "ana.perez")
    assert restauracion._sanear("usuario ana.perez en uso", ()) == "usuario <usuario> en uso"
    assert restauracion._sanear("ana.perezoso", ()) == "ana.perezoso"


def test_sanear_sustituye_primero_las_rutas_conocidas() -> None:
    base = Path("/datos/natxajo/storage/natxajo.db")
    texto = f"copia {base} y carpeta {base.parent}"
    assert restauracion._sanear(texto, (base, base.parent)) == "copia <ruta> y carpeta <ruta>"
