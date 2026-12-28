"""Arrendamientos de las ejecuciones: la recuperación no cierra lo que otro proceso sigue ejecutando.

Regresión: antes, una ejecución se consideraba viva solo dentro del proceso que la ejecutaba. Desde
la GUI o la terminal, `requests recover` en otro proceso podía cerrar una ejecución en marcha.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from natxajo_auditor.core.utilities import to_iso
from natxajo_auditor.kernel.composition import DATABASE
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas import servicio
from natxajo_auditor.pruebas.repositorio import RepositorioPruebas
from natxajo_auditor.pruebas.servicio import _EJECUCIONES_VIVAS, ARRENDAMIENTO_SEGUNDOS
from natxajo_auditor.storage.migrations import apply_migrations, rollback_migrations
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator
from tests.laboratorio_http import (
    LIMITES_PRUEBA,
    Escenario,
    LaboratorioHttp,
    entorno_de_prueba,
    escribir_configuracion,
)

INICIO = datetime(2026, 11, 29, 9, 0, tzinfo=UTC)


def _id(nombre: str) -> str:
    """Identificador de ejecución (UUID) estable para cada nombre de prueba."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, nombre))


@pytest.fixture
def mundo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[Kernel, dict[str, object]]]:
    for nombre, valor in entorno_de_prueba().items():
        monkeypatch.setenv(nombre, valor)
    contexto = RuntimeContext(project_root=tmp_path / "proyecto")
    escribir_configuracion(contexto.config_dir, limites={**LIMITES_PRUEBA})
    # El reloj avanza un segundo por cada lectura cuando "avanza" está activo; si no, es fijo.
    ahora: dict[str, object] = {"t": INICIO, "avanza": False}

    def reloj() -> datetime:
        instante = ahora["t"]
        assert isinstance(instante, datetime)
        if ahora["avanza"]:
            ahora["t"] = instante + timedelta(seconds=1)
        return instante

    kernel = Kernel(contexto, password_iterations=1_000, clock=reloj)
    kernel.start()
    install_administrator(kernel)
    yield kernel, ahora
    kernel.stop()


def _token(kernel: Kernel) -> str:
    token = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(token, ADMIN_PASSWORD)
    return token


ORIGEN_SIN_SOLICITUDES = "http://127.0.0.1:9"


def _preparar(kernel: Kernel) -> str:
    """Sesión de administrador con el origen de estas ejecuciones ya autorizado."""
    token = _token(kernel)
    kernel.pruebas.registrar_objetivo(
        token,
        ORIGEN_SIN_SOLICITUDES,
        confirmed=True,
        autorizacion="Laboratorio local: propietario de prueba",
    )
    return token


def _en_curso(kernel: Kernel, run_id: str, *, con_arrendamiento: bool, instante: datetime) -> None:
    """Inserta una ejecución en curso como la dejaría otro proceso (o una interrupción)."""
    base = kernel.services.fetch(DATABASE)
    repo = RepositorioPruebas(base)
    with base.transaction() as conexion:
        repo.abrir_ejecucion(
            conexion,
            run_id=run_id,
            suite="validation",
            origen=ORIGEN_SIN_SOLICITUDES,
            esquema_sha256="0" * 64,
            usuario=ADMIN_USER,
            iniciado_en=to_iso(instante),
            casos=6,
        )
        if con_arrendamiento:
            repo.renovar_arrendamiento(conexion, run_id=run_id, instante=to_iso(instante))


def _estado(kernel: Kernel, run_id: str) -> tuple[str, str | None]:
    filas = kernel.services.fetch(DATABASE).fetchall(
        "SELECT status, close_reason FROM http_runs WHERE id = ?", (run_id,)
    )
    return str(filas[0][0]), (None if filas[0][1] is None else str(filas[0][1]))


def test_un_arrendamiento_vigente_de_otro_proceso_impide_la_recuperacion(
    mundo: tuple[Kernel, dict[str, object]],
) -> None:
    kernel, ahora = mundo
    token = _preparar(kernel)
    _en_curso(kernel, _id("ej-viva-en-otro-proceso"), con_arrendamiento=True, instante=INICIO)
    ahora["t"] = INICIO + timedelta(seconds=ARRENDAMIENTO_SEGUNDOS - 60)
    token = _token(kernel)

    recuperadas = kernel.pruebas.recuperar_interrumpidas(token, confirmed=True)

    assert recuperadas == []
    assert _estado(kernel, _id("ej-viva-en-otro-proceso")) == ("en_curso", None)


def test_un_arrendamiento_caducado_se_recupera_sin_borrar_nada(
    mundo: tuple[Kernel, dict[str, object]],
) -> None:
    kernel, ahora = mundo
    token = _preparar(kernel)
    _en_curso(kernel, _id("ej-interrumpida"), con_arrendamiento=True, instante=INICIO)
    ahora["t"] = INICIO + timedelta(seconds=ARRENDAMIENTO_SEGUNDOS + 1)
    token = _token(kernel)

    recuperadas = kernel.pruebas.recuperar_interrumpidas(token, confirmed=True)

    assert [r["run_id"] for r in recuperadas] == [_id("ej-interrumpida")]
    assert _estado(kernel, _id("ej-interrumpida")) == ("cancelada", "interrumpida_recuperada")
    eventos = kernel.audit.events_of_type("pruebas.ejecucion_recuperada")
    assert [e["payload"]["run_id"] for e in eventos] == [_id("ej-interrumpida")]


def test_una_ejecucion_sin_arrendamiento_de_una_version_anterior_se_recupera(
    mundo: tuple[Kernel, dict[str, object]],
) -> None:
    kernel, ahora = mundo
    token = _preparar(kernel)
    _en_curso(kernel, _id("ej-antigua"), con_arrendamiento=False, instante=INICIO)
    ahora["t"] = INICIO + timedelta(seconds=1)
    token = _token(kernel)

    recuperadas = kernel.pruebas.recuperar_interrumpidas(token, confirmed=True)

    assert [r["run_id"] for r in recuperadas] == [_id("ej-antigua")]


def test_una_ejecucion_viva_en_este_proceso_no_se_recupera_aunque_su_arrendamiento_caduque(
    mundo: tuple[Kernel, dict[str, object]],
) -> None:
    kernel, ahora = mundo
    token = _preparar(kernel)
    _en_curso(kernel, _id("ej-en-este-proceso"), con_arrendamiento=True, instante=INICIO)
    ahora["t"] = INICIO + timedelta(hours=2)
    token = _token(kernel)
    _EJECUCIONES_VIVAS.add(_id("ej-en-este-proceso"))
    try:
        recuperadas = kernel.pruebas.recuperar_interrumpidas(token, confirmed=True)
    finally:
        _EJECUCIONES_VIVAS.discard(_id("ej-en-este-proceso"))

    assert recuperadas == []
    assert _estado(kernel, _id("ej-en-este-proceso")) == ("en_curso", None)


def test_el_latido_renueva_el_arrendamiento_mientras_la_ejecucion_esta_en_curso(
    mundo: tuple[Kernel, dict[str, object]], monkeypatch: pytest.MonkeyPatch
) -> None:
    kernel, ahora = mundo
    token = _token(kernel)
    base = kernel.services.fetch(DATABASE)
    monkeypatch.setattr(servicio, "ARRENDAMIENTO_LATIDO_SEGUNDOS", 0.01)
    ahora["avanza"] = True
    with LaboratorioHttp(Escenario(retardo_s=0.05)) as lab:
        kernel.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        ejecucion = kernel.pruebas.ejecutar_suite(
            token,
            suite="validation",
            objetivo=lab.origen,
            formulario_id="login",
            cuentas=["a"],
            confirmed=True,
        )
    iniciado = base.fetchall("SELECT started_at FROM http_runs WHERE id = ?", (ejecucion["id"],))
    renovado = base.fetchall(
        "SELECT renewed_at FROM http_run_leases WHERE run_id = ?", (ejecucion["id"],)
    )
    assert renovado, "la ejecución no dejó ningún arrendamiento"
    # El latido escribe mientras dura la ejecución: el último instante es posterior al inicio.
    assert str(renovado[0][0]) > str(iniciado[0][0])
    # El hilo de latido termina con la ejecución: no queda ninguno vivo.
    assert not [h for h in threading.enumerate() if h.name.startswith("latido-")]


def test_la_migracion_del_arrendamiento_se_revierte_y_se_vuelve_a_aplicar(
    mundo: tuple[Kernel, dict[str, object]],
) -> None:
    kernel, _ = mundo
    base = kernel.services.fetch(DATABASE)

    assert rollback_migrations(base, 15) == [22, 21, 20, 19, 18, 17, 16]
    assert base.fetchall("SELECT name FROM sqlite_master WHERE name = 'http_run_leases'") == []
    apply_migrations(base)
    assert base.fetchall("SELECT name FROM sqlite_master WHERE name = 'http_run_leases'")
