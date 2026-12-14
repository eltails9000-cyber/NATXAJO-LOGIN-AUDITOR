"""`natxajo requests recover`: la CLI recupera ejecuciones interrumpidas con la misma regla que la terminal y la GUI."""

from __future__ import annotations

import io
import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime

import pytest

from natxajo_auditor.core.utilities import to_iso
from natxajo_auditor.interfaces.cli.app import ejecutar_cli
from natxajo_auditor.kernel.composition import DATABASE
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas.repositorio import RepositorioPruebas
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator
from tests.laboratorio_http import LIMITES_PRUEBA, entorno_de_prueba, escribir_configuracion

ORIGEN = "http://127.0.0.1:9"


@pytest.fixture
def kernel_cli(context: RuntimeContext, monkeypatch: pytest.MonkeyPatch) -> Iterator[Kernel]:
    for nombre, valor in entorno_de_prueba().items():
        monkeypatch.setenv(nombre, valor)
    escribir_configuracion(context.config_dir, limites={**LIMITES_PRUEBA})
    kernel = Kernel(context, password_iterations=1_000)
    kernel.start()
    install_administrator(kernel)
    token = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(token, ADMIN_PASSWORD)
    kernel.pruebas.registrar_objetivo(
        token, ORIGEN, confirmed=True, autorizacion="Laboratorio local: propietario de prueba"
    )
    kernel.security.logout(token)
    yield kernel
    kernel.stop()


def _interrumpida(kernel: Kernel, *, instante: str, con_arrendamiento: bool) -> str:
    """Deja una ejecución en curso como la dejaría un proceso que se detuvo."""
    run_id = str(uuid.uuid4())
    base = kernel.services.fetch(DATABASE)
    repo = RepositorioPruebas(base)
    with base.transaction() as conexion:
        repo.abrir_ejecucion(
            conexion,
            run_id=run_id,
            suite="validation",
            origen=ORIGEN,
            esquema_sha256="0" * 64,
            usuario=ADMIN_USER,
            iniciado_en=instante,
            casos=6,
        )
        if con_arrendamiento:
            repo.renovar_arrendamiento(conexion, run_id=run_id, instante=instante)
    return run_id


def _cli(kernel: Kernel, *argv: str) -> tuple[int, str, str]:
    salida = io.StringIO()
    errores = io.StringIO()
    codigo = ejecutar_cli(
        kernel,
        [*argv, "--usuario", ADMIN_USER],
        salida=salida,
        errores=errores,
        entrada=io.StringIO(""),
        leer_contrasena=lambda _pregunta: ADMIN_PASSWORD,
    )
    return codigo, salida.getvalue(), errores.getvalue()


def _estado(kernel: Kernel, run_id: str) -> str:
    filas = kernel.services.fetch(DATABASE).fetchall(
        "SELECT status FROM http_runs WHERE id = ?", (run_id,)
    )
    return str(filas[0][0])


def test_recover_sin_confirmar_no_cambia_nada(kernel_cli: Kernel) -> None:
    run_id = _interrumpida(kernel_cli, instante="2020-01-01T00:00:00+00:00", con_arrendamiento=True)

    codigo, _, errores = _cli(kernel_cli, "requests", "recover")

    assert codigo == 2
    assert "--confirmar" in errores
    assert _estado(kernel_cli, run_id) == "en_curso"


def test_recover_con_confirmacion_cierra_la_ejecucion_caducada(kernel_cli: Kernel) -> None:
    run_id = _interrumpida(kernel_cli, instante="2020-01-01T00:00:00+00:00", con_arrendamiento=True)

    codigo, salida, _ = _cli(kernel_cli, "requests", "recover", "--confirmar", "--json")

    assert codigo == 0
    datos = json.loads(salida)
    assert [d["run_id"] for d in datos] == [run_id]
    assert _estado(kernel_cli, run_id) == "cancelada"


def test_recover_respeta_una_ejecucion_con_arrendamiento_vigente(kernel_cli: Kernel) -> None:
    run_id = _interrumpida(kernel_cli, instante=to_iso(_ahora()), con_arrendamiento=True)

    codigo, salida, _ = _cli(kernel_cli, "requests", "recover", "--confirmar")

    assert codigo == 0
    assert "No hay ejecuciones interrumpidas" in salida
    assert _estado(kernel_cli, run_id) == "en_curso"


def _ahora() -> datetime:
    return datetime.now(UTC)
