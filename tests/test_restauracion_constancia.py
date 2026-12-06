"""Constancia de la restauración: persistencia de la auditoría, diario y dos restauraciones seguidas.

Todo se prueba en una instalación temporal. Ninguna prueba toca la base real.
"""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from natxajo_auditor.core.contracts import BACKUP_RESTORE_CONFIRMATION
from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.core.utilities import sha256_file
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.storage import backups as backups_modulo
from natxajo_auditor.storage import restauracion
from natxajo_auditor.storage.restauracion import (
    EVENTO_COMPLETADO,
    EVENTO_FALLIDO,
    EVENTO_INICIO,
    NOMBRE_DIARIO,
)
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER

CONFIRMACION = BACKUP_RESTORE_CONFIRMATION
MARCA = "tras-copia"
INSTANTE = "20260101T000000000000Z"


@pytest.fixture
def sesion(kernel: Kernel, admin: tuple[str, str]) -> Iterator[str]:
    token = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(token, ADMIN_PASSWORD)
    yield token


def _base(kernel: Kernel) -> Path:
    return kernel.context.storage_dir / "natxajo.db"


def _copia_de_la_base(kernel: Kernel) -> Path:
    copia = kernel.backups.create(_base(kernel), label="antes")
    kernel.audit.record("kernel.started", {"version": MARCA})
    return copia


def _filas_con_marca(ruta: Path) -> int:
    uri = f"{ruta.resolve().as_uri()}?mode=ro"
    with contextlib.closing(sqlite3.connect(uri, uri=True)) as conexion:
        fila = conexion.execute(
            "SELECT COUNT(*) FROM audit_events WHERE payload LIKE ?", (f"%{MARCA}%",)
        ).fetchone()
    return int(fila[0])


def _diario(kernel: Kernel) -> list[dict[str, str]]:
    ruta = kernel.context.storage_dir / NOMBRE_DIARIO
    if not ruta.exists():
        return []
    return [json.loads(linea) for linea in ruta.read_text(encoding="utf-8").splitlines()]


def _previas(kernel: Kernel) -> list[Path]:
    carpeta = kernel.context.storage_dir / "backups"
    return sorted(carpeta.glob("*-previa-restauracion-*.db"))


def _falla_al_sustituir(kernel: Kernel, monkeypatch: pytest.MonkeyPatch) -> None:
    base = _base(kernel)
    sustituir = os.replace

    def fallo_al_sustituir(origen: str, destino: str) -> None:
        if Path(destino) == base:
            raise OSError(28, "disco lleno")
        sustituir(origen, destino)

    monkeypatch.setattr(os, "replace", fallo_al_sustituir)


def test_el_inicio_persiste_aunque_falle_la_sustitucion(
    kernel: Kernel, admin: tuple[str, str], sesion: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    copia = _copia_de_la_base(kernel)
    _falla_al_sustituir(kernel, monkeypatch)
    with pytest.raises(OSError, match="disco lleno"):
        kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)

    # La base no se sustituyó: el inicio queda registrado en ella, junto al fallo.
    inicios = kernel.audit.events_of_type(EVENTO_INICIO)
    assert len(inicios) == 1
    assert kernel.audit.events_of_type(EVENTO_FALLIDO)[-1]["payload"]["fase"] == "sustitucion"
    assert kernel.audit.events_of_type(EVENTO_COMPLETADO) == []


def test_el_inicio_persiste_si_se_recupera_la_base_previa(
    kernel: Kernel, admin: tuple[str, str], sesion: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = _base(kernel)
    copia = _copia_de_la_base(kernel)
    verificar = restauracion._verificar_sqlite

    def fallo_tras_sustituir(ruta: Path) -> str | None:
        if Path(ruta) == base:
            return "fallo simulado"
        return verificar(ruta)

    monkeypatch.setattr(restauracion, "_verificar_sqlite", fallo_tras_sustituir)
    with pytest.raises(StorageError, match="no supera la verificación"):
        kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)

    # La base previa se recupera con el inicio ya registrado.
    assert len(kernel.audit.events_of_type(EVENTO_INICIO)) == 1
    assert _filas_con_marca(base) == 1


def test_el_diario_del_fallo_localiza_la_copia_previa_y_el_origen(
    kernel: Kernel, admin: tuple[str, str], sesion: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    copia = _copia_de_la_base(kernel)
    _falla_al_sustituir(kernel, monkeypatch)
    with pytest.raises(OSError):
        kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)

    previa = _previas(kernel)[0]
    fallos = [linea for linea in _diario(kernel) if linea["evento"] == EVENTO_FALLIDO]
    assert len(fallos) == 1
    assert fallos[0]["fase"] == "sustitucion"
    assert fallos[0]["copia_previa"] == previa.name
    assert fallos[0]["sha256"] == sha256_file(copia)


def test_la_constancia_no_guarda_contrasenas_ni_secretos(
    kernel: Kernel, admin: tuple[str, str], sesion: str
) -> None:
    copia = _copia_de_la_base(kernel)
    kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)

    textos = [
        json.dumps(evento["payload"], ensure_ascii=False)
        for tipo in (EVENTO_INICIO, EVENTO_COMPLETADO)
        for evento in kernel.audit.events_of_type(tipo)
    ]
    textos.append((kernel.context.storage_dir / NOMBRE_DIARIO).read_text(encoding="utf-8"))
    assert all(ADMIN_PASSWORD not in texto for texto in textos)


def test_dos_restauraciones_en_el_mismo_instante_conservan_cada_copia_previa(
    kernel: Kernel, admin: tuple[str, str], sesion: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(backups_modulo, "utc_stamp", lambda: INSTANTE)
    copia = _copia_de_la_base(kernel)

    primera = kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)
    segunda = kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)

    assert primera.copia_previa != segunda.copia_previa
    carpeta = kernel.context.storage_dir / "backups"
    previa_1 = carpeta / primera.copia_previa
    previa_2 = carpeta / segunda.copia_previa
    assert kernel.backups.problem(previa_1) is None
    assert kernel.backups.problem(previa_2) is None
    # La primera previa tiene el cambio posterior a la copia; la segunda, no.
    assert _filas_con_marca(previa_1) == 1
    assert _filas_con_marca(previa_2) == 0
    assert kernel.backups.problem(copia) is None
