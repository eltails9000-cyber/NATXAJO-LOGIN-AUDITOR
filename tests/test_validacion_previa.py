"""Validación previa de planes: el permiso se comprueba antes que el contenido del plan.

Regresión: antes, el nombre de suite y de procedimiento se comprobaba fuera del guardián, así que
una cuenta sin permiso recibía un ValidationError que revelaba si el plan era válido. Además, la GUI
no validaba el origen ni las cuentas antes de crear el trabajo en segundo plano.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.kernel.composition import DATABASE
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator
from tests.laboratorio_http import (
    LIMITES_PRUEBA,
    LaboratorioHttp,
    entorno_de_prueba,
    escribir_configuracion,
)

OPERADOR = "operador-validacion"
CLAVE_OPERADOR = "contraseña-de-operador-2"


@pytest.fixture
def plataforma(context: RuntimeContext, monkeypatch: pytest.MonkeyPatch) -> Iterator[Kernel]:
    for nombre, valor in entorno_de_prueba().items():
        monkeypatch.setenv(nombre, valor)
    escribir_configuracion(context.config_dir, limites={**LIMITES_PRUEBA})
    kernel = Kernel(context, password_iterations=1_000)
    kernel.start()
    install_administrator(kernel)
    kernel.security.companies.create("acme", "Acme S.A.")
    kernel.security.accounts.create(OPERADOR, CLAVE_OPERADOR, roles=["operador"])
    yield kernel
    kernel.stop()


def _admin(kernel: Kernel) -> str:
    token = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(token, ADMIN_PASSWORD)
    return token


def _operador(kernel: Kernel) -> str:
    token = kernel.security.login(OPERADOR, CLAVE_OPERADOR)
    kernel.security.reauthenticate(token, CLAVE_OPERADOR)
    return token


def _ejecuciones(kernel: Kernel) -> int:
    base = kernel.services.fetch(DATABASE)
    return int(base.fetchall("SELECT COUNT(*) FROM http_runs")[0][0])


def test_una_cuenta_sin_permiso_recibe_denegacion_y_no_validacion(plataforma: Kernel) -> None:
    token = _operador(plataforma)

    with pytest.raises(AuthorizationError):
        plataforma.pruebas.ejecutar_suite(
            token,
            suite="suite-que-no-existe",
            objetivo="http://127.0.0.1:9",
            formulario_id="no-existe",
            cuentas=["no-existe"],
            confirmed=True,
        )
    with pytest.raises(AuthorizationError):
        plataforma.pruebas.ejecutar_procedimiento(
            token,
            nombre="procedimiento-que-no-existe",
            objetivo="http://127.0.0.1:9",
            formulario_id="no-existe",
            cuenta="no-existe",
            confirmed=True,
        )
    assert _ejecuciones(plataforma) == 0


def test_validar_plan_sin_permiso_no_revela_nada(plataforma: Kernel) -> None:
    token = _operador(plataforma)

    with pytest.raises(AuthorizationError):
        plataforma.pruebas.validar_plan(
            token,
            tipo="suite",
            nombre="suite-que-no-existe",
            objetivo="http://127.0.0.1:9",
            formulario_id="login",
            cuentas=["a"],
            confirmed=True,
        )


def test_validar_plan_sin_confirmacion_se_rechaza(plataforma: Kernel) -> None:
    token = _admin(plataforma)

    with pytest.raises(AuthorizationError, match="confirmación"):
        plataforma.pruebas.validar_plan(
            token,
            tipo="suite",
            nombre="validation",
            objetivo="http://127.0.0.1:9",
            formulario_id="login",
            cuentas=["a"],
            confirmed=False,
        )


def test_validar_plan_valido_no_abre_ejecucion_ni_envia_solicitudes(plataforma: Kernel) -> None:
    token = _admin(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )

        resumen = plataforma.pruebas.validar_plan(
            token,
            tipo="suite",
            nombre="validation",
            objetivo=lab.origen,
            formulario_id="login",
            cuentas=["a"],
            confirmed=True,
        )
        peticiones = lab.peticiones

    assert resumen["origen"] == lab.origen
    assert resumen["formulario"] == "login"
    assert resumen["cuentas"] == ["a"]
    assert resumen["casos"] == 6
    assert peticiones == 0
    assert _ejecuciones(plataforma) == 0


@pytest.mark.parametrize(
    ("argumentos", "mensaje"),
    [
        ({"tipo": "inventado", "nombre": "validation", "cuentas": ["a"]}, "tipo de plan"),
        ({"tipo": "suite", "nombre": "inventada", "cuentas": ["a"]}, "suite no conocida"),
        (
            {"tipo": "procedimiento", "nombre": "inventado", "cuentas": ["a"]},
            "procedimiento no conocido",
        ),
        ({"tipo": "suite", "nombre": "validation", "cuentas": []}, "al menos una cuenta"),
        ({"tipo": "suite", "nombre": "validation", "cuentas": ["fantasma"]}, "no configurada"),
        (
            {"tipo": "procedimiento", "nombre": "csrf", "cuentas": ["a", "b"]},
            "una sola cuenta",
        ),
    ],
)
def test_un_plan_invalido_se_rechaza_sin_abrir_nada(
    plataforma: Kernel, argumentos: dict[str, object], mensaje: str
) -> None:
    token = _admin(plataforma)
    with LaboratorioHttp() as lab:
        plataforma.pruebas.registrar_objetivo(
            token,
            lab.origen,
            confirmed=True,
            autorizacion="Laboratorio local: propietario de prueba",
        )
        cuentas = argumentos["cuentas"]
        assert isinstance(cuentas, list)
        with pytest.raises(ValidationError, match=mensaje):
            plataforma.pruebas.validar_plan(
                token,
                tipo=str(argumentos["tipo"]),
                nombre=str(argumentos["nombre"]),
                objetivo=lab.origen,
                formulario_id="login",
                cuentas=[str(c) for c in cuentas],
                confirmed=True,
            )
        peticiones = lab.peticiones

    assert peticiones == 0
    assert _ejecuciones(plataforma) == 0


def test_un_origen_no_registrado_es_denegacion_de_alcance(plataforma: Kernel) -> None:
    token = _admin(plataforma)

    with pytest.raises(AuthorizationError, match="no está registrado"):
        plataforma.pruebas.validar_plan(
            token,
            tipo="suite",
            nombre="validation",
            objetivo="http://127.0.0.1:9",
            formulario_id="login",
            cuentas=["a"],
            confirmed=True,
        )
    assert _ejecuciones(plataforma) == 0
