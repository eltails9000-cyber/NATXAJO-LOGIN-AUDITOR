"""Restauración de la base desde una copia: verificación, copia previa, constancia y fallos.

Todas las pruebas trabajan con una instalación temporal (tmp_path). Ninguna toca la base real.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path

import pytest

from natxajo_auditor.core.contracts import BACKUP_RESTORE_CONFIRMATION, BACKUP_RESTORE_PERMISSION
from natxajo_auditor.core.exceptions import AuthorizationError, StorageError
from natxajo_auditor.core.utilities import sha256_file
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.storage import restauracion
from natxajo_auditor.storage.restauracion import (
    ETIQUETA_COPIA_PREVIA,
    EVENTO_COMPLETADO,
    EVENTO_FALLIDO,
    EVENTO_INICIO,
    NOMBRE_DIARIO,
)
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER

MARCA = "tras-copia"
CONTRASENA_AUDITORA = "contraseña-de-prueba-2"
CONFIRMACION = BACKUP_RESTORE_CONFIRMATION


@pytest.fixture
def sesion(kernel: Kernel, admin: tuple[str, str]) -> Iterator[str]:
    """Sesión del administrador ya reautenticada: lo que exige la restauración."""
    token = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(token, ADMIN_PASSWORD)
    yield token


def _base(kernel: Kernel) -> Path:
    return kernel.context.storage_dir / "natxajo.db"


def _copia_de_la_base(kernel: Kernel) -> Path:
    """Copia de la base tal como está, y después un cambio que la copia no tiene."""
    copia = kernel.backups.create(_base(kernel), label="antes")
    kernel.audit.record("kernel.started", {"version": MARCA})
    return copia


def _filas_con_marca(ruta: Path) -> int:
    """Eventos de la auditoría que contienen la marca. Se lee en solo lectura."""
    uri = f"{ruta.resolve().as_uri()}?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conexion:
        fila = conexion.execute(
            "SELECT COUNT(*) FROM audit_events WHERE payload LIKE ?", (f"%{MARCA}%",)
        ).fetchone()
    return int(fila[0])


def _diario(kernel: Kernel) -> list[str]:
    """Eventos del diario de restauraciones, en orden."""
    ruta = kernel.context.storage_dir / NOMBRE_DIARIO
    if not ruta.exists():
        return []
    registros = [json.loads(linea) for linea in ruta.read_text(encoding="utf-8").splitlines()]
    return [str(registro["evento"]) for registro in registros]


def _ultimo_fallo(kernel: Kernel) -> dict[str, object]:
    fallos = kernel.audit.events_of_type(EVENTO_FALLIDO)
    assert fallos, "debe quedar constancia del fallo en la auditoría"
    return fallos[-1]["payload"]


def _copias_previas(kernel: Kernel) -> list[Path]:
    carpeta = kernel.context.storage_dir / "backups"
    if not carpeta.is_dir():
        return []
    return sorted(carpeta.glob(f"*-{ETIQUETA_COPIA_PREVIA}-*.db"))


def _temporales(kernel: Kernel) -> list[Path]:
    return sorted(kernel.context.storage_dir.glob("*.tmp"))


# --- Plan y verificación de la copia -----------------------------------------------------------


def test_el_plan_describe_la_restauracion_sin_cambiar_nada(
    kernel: Kernel, admin: tuple[str, str], sesion: str
) -> None:
    copia = _copia_de_la_base(kernel)
    plan = kernel.restauracion.plan(sesion, copia)
    assert plan.valida
    assert plan.motivo is None
    assert plan.archivo == copia.name
    assert plan.tamano_bytes == copia.stat().st_size
    assert len(plan.pasos) == 7
    assert _filas_con_marca(_base(kernel)) == 1
    assert _diario(kernel) == []
    assert kernel.audit.events_of_type(EVENTO_INICIO) == []
    assert _copias_previas(kernel) == []


def test_una_copia_fuera_de_la_carpeta_de_copias_no_se_restaura(
    kernel: Kernel, admin: tuple[str, str], sesion: str, tmp_path: Path
) -> None:
    copia = _copia_de_la_base(kernel)
    externa = tmp_path / "fuera" / copia.name
    externa.parent.mkdir()
    shutil.copy2(copia, externa)
    plan = kernel.restauracion.plan(sesion, externa)
    assert not plan.valida
    assert plan.motivo is not None
    assert "carpeta de copias" in plan.motivo
    with pytest.raises(StorageError, match="carpeta de copias"):
        kernel.restauracion.restaurar(sesion, externa, confirmacion=CONFIRMACION)
    assert _filas_con_marca(_base(kernel)) == 1


def test_la_base_activa_no_se_acepta_como_copia(
    kernel: Kernel, admin: tuple[str, str], sesion: str
) -> None:
    base = _base(kernel)
    assert not kernel.restauracion.plan(sesion, base).valida
    with pytest.raises(StorageError):
        kernel.restauracion.restaurar(sesion, base, confirmacion=CONFIRMACION)
    assert _copias_previas(kernel) == []


def test_una_copia_alterada_no_se_restaura_y_la_base_no_cambia(
    kernel: Kernel, admin: tuple[str, str], sesion: str
) -> None:
    copia = _copia_de_la_base(kernel)
    with copia.open("ab") as salida:
        salida.write(b"alterada")
    with pytest.raises(StorageError, match="el hash no coincide"):
        kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)
    assert _filas_con_marca(_base(kernel)) == 1
    assert _copias_previas(kernel) == []
    assert _ultimo_fallo(kernel)["fase"] == "verificacion_copia"
    assert _diario(kernel) == [EVENTO_FALLIDO]


# --- Autorización ------------------------------------------------------------------------------


def test_sin_la_palabra_de_confirmacion_no_se_restaura(
    kernel: Kernel, admin: tuple[str, str], sesion: str
) -> None:
    copia = _copia_de_la_base(kernel)
    with pytest.raises(AuthorizationError, match="se requiere confirmación"):
        kernel.restauracion.restaurar(sesion, copia, confirmacion="restaurar")
    assert _filas_con_marca(_base(kernel)) == 1
    denegaciones = kernel.audit.events_of_type("operation.denied")
    assert denegaciones[-1]["payload"]["permission"] == BACKUP_RESTORE_PERMISSION


def test_sin_reautenticacion_reciente_no_se_restaura(
    kernel: Kernel, admin: tuple[str, str]
) -> None:
    token = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    copia = _copia_de_la_base(kernel)
    with pytest.raises(AuthorizationError, match="reautentique"):
        kernel.restauracion.restaurar(token, copia, confirmacion=CONFIRMACION)
    assert _filas_con_marca(_base(kernel)) == 1


def test_un_auditor_puede_leer_el_plan_pero_no_restaurar(
    kernel: Kernel, admin: tuple[str, str]
) -> None:
    kernel.security.create_account("auditora", CONTRASENA_AUDITORA, ["auditor"])
    token = kernel.security.login("auditora", CONTRASENA_AUDITORA)
    kernel.security.reauthenticate(token, CONTRASENA_AUDITORA)
    copia = _copia_de_la_base(kernel)
    assert kernel.restauracion.plan(token, copia).valida
    with pytest.raises(AuthorizationError):
        kernel.restauracion.restaurar(token, copia, confirmacion=CONFIRMACION)
    assert _filas_con_marca(_base(kernel)) == 1
    assert _copias_previas(kernel) == []


# --- Restauración correcta ---------------------------------------------------------------------


def test_restaurar_devuelve_la_base_a_la_copia_y_deja_constancia(
    kernel: Kernel, admin: tuple[str, str], sesion: str
) -> None:
    copia = _copia_de_la_base(kernel)
    assert _filas_con_marca(_base(kernel)) == 1

    resultado = kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)

    assert resultado.archivo == copia.name
    assert resultado.sha256 == sha256_file(copia)
    # La base vuelve al estado de la copia: sin el cambio posterior.
    assert _filas_con_marca(_base(kernel)) == 0
    # La copia previa guarda lo que había antes de restaurar y pasa su propia verificación.
    previa = kernel.context.storage_dir / "backups" / resultado.copia_previa
    assert previa.is_file()
    assert kernel.backups.problem(previa) is None
    assert _filas_con_marca(previa) == 1
    assert _copias_previas(kernel) == [previa]
    # Constancia en el diario y en la auditoría de la base restaurada.
    assert _diario(kernel) == [EVENTO_INICIO, EVENTO_COMPLETADO]
    completados = kernel.audit.events_of_type(EVENTO_COMPLETADO)
    assert len(completados) == 1
    assert completados[0]["payload"] == {
        "archivo": copia.name,
        "sha256": resultado.sha256,
        "copia_previa": previa.name,
    }
    assert len(kernel.audit.events_of_type(EVENTO_INICIO)) == 1
    # El diario nunca guarda la contraseña.
    texto_diario = (kernel.context.storage_dir / NOMBRE_DIARIO).read_text(encoding="utf-8")
    assert ADMIN_PASSWORD not in texto_diario
    assert not _temporales(kernel)
    # La base restaurada sigue aceptando eventos.
    kernel.audit.record("kernel.started", {"version": "posterior"})


# --- Fallos: la base queda como estaba o se recupera desde la copia previa ---------------------


def test_un_fallo_al_preparar_el_temporal_no_toca_la_base(
    kernel: Kernel, admin: tuple[str, str], sesion: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    copia = _copia_de_la_base(kernel)

    def sin_espacio(_origen: Path, _destino: Path) -> None:
        raise OSError(28, "sin espacio")

    monkeypatch.setattr(restauracion, "_copiar_sincronizado", sin_espacio)
    with pytest.raises(OSError, match="sin espacio"):
        kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)
    assert _filas_con_marca(_base(kernel)) == 1
    assert _ultimo_fallo(kernel)["fase"] == "temporal"
    assert not _temporales(kernel)
    assert _diario(kernel) == [EVENTO_INICIO, EVENTO_FALLIDO]


def test_un_fallo_al_sustituir_deja_la_base_como_estaba(
    kernel: Kernel, admin: tuple[str, str], sesion: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = _base(kernel)
    copia = _copia_de_la_base(kernel)
    sustituir = restauracion.os.replace

    def fallo_al_sustituir(origen: str, destino: str) -> None:
        if Path(destino) == base:
            raise OSError(28, "disco lleno")
        sustituir(origen, destino)

    monkeypatch.setattr(restauracion.os, "replace", fallo_al_sustituir)
    with pytest.raises(OSError, match="disco lleno"):
        kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)
    assert _filas_con_marca(base) == 1
    assert len(_copias_previas(kernel)) == 1
    assert _ultimo_fallo(kernel)["fase"] == "sustitucion"
    assert not _temporales(kernel)


def test_si_la_comprobacion_posterior_falla_se_recupera_la_base_previa(
    kernel: Kernel, admin: tuple[str, str], sesion: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = _base(kernel)
    copia = _copia_de_la_base(kernel)
    verificar = restauracion._verificar_sqlite

    def fallo_tras_sustituir(ruta: Path) -> str | None:
        # Solo falla la comprobación de la base ya sustituida. Las demás siguen siendo reales.
        if Path(ruta) == base:
            return "fallo simulado"
        return verificar(ruta)

    monkeypatch.setattr(restauracion, "_verificar_sqlite", fallo_tras_sustituir)
    with pytest.raises(StorageError, match="no supera la verificación"):
        kernel.restauracion.restaurar(sesion, copia, confirmacion=CONFIRMACION)
    # La base vuelve a ser la anterior, la que tenía el cambio posterior a la copia.
    assert _filas_con_marca(base) == 1
    fallo = _ultimo_fallo(kernel)
    assert fallo["fase"] == "verificacion_posterior"
    assert "no se pudo recuperar" not in str(fallo["motivo"])
