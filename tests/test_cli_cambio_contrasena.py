"""`natxajo accounts password change`: cambio de la contraseña propia desde la CLI (fase 7).

Fija el flujo de la CLI: sesión válida con la contraseña actual, nueva y repetición, confirmación
obligatoria, cierre de las sesiones de la cuenta, y que ningún dato sensible aparece en la salida. Los
fallos (confirmación, repetición distinta, contraseña actual incorrecta, bloqueo, política) no cambian la
contraseña. El comando solo actúa sobre la cuenta con la que se entra: no hay forma de elegir otra.
"""

from __future__ import annotations

import io
import json
from collections.abc import Iterator
from dataclasses import dataclass, field

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, SessionError, ValidationError
from natxajo_auditor.interfaces.cli import comandos as c
from natxajo_auditor.interfaces.cli.app import (
    PREGUNTA_CONTRASENA_ACTUAL,
    PREGUNTA_CONTRASENA_NUEVA,
    PREGUNTA_CONTRASENA_REPETIDA,
    PREGUNTA_USUARIO,
    ejecutar_cli,
)
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.security.accounts import MAX_FAILED_ATTEMPTS
from tests.conftest import install_administrator

OPERADOR = "operador_propio"
OTRO = "otro_operador"
CLAVE_ACTUAL = "clave-actual-2026"
CLAVE_NUEVA = "clave-nueva-2026"
COMUN = "contraseña1234"  # está en la lista de contraseñas comunes: la política la rechaza
ARGV = ["accounts", "password", "change", "--contrasena-desde-entrada", "--confirmar"]


@pytest.fixture
def cli_kernel(kernel: Kernel) -> Iterator[Kernel]:
    install_administrator(kernel)
    kernel.security.create_account(OPERADOR, CLAVE_ACTUAL, ["operador"])
    kernel.security.create_account(OTRO, CLAVE_ACTUAL, ["operador"])
    yield kernel


@dataclass
class Lectura:
    """Lector de contraseñas de prueba: devuelve valores en orden y registra las preguntas."""

    valores: list[str]
    preguntas: list[str] = field(default_factory=list)

    def __call__(self, pregunta: str) -> str:
        self.preguntas.append(pregunta)
        return self.valores.pop(0)


def _ejecuta(
    kernel: Kernel,
    argv: list[str],
    entrada: str = "",
    lectura: Lectura | None = None,
) -> tuple[int, str, str]:
    salida, errores = io.StringIO(), io.StringIO()
    codigo = ejecutar_cli(
        kernel,
        argv,
        salida=salida,
        errores=errores,
        entrada=io.StringIO(entrada),
        leer_contrasena=lectura or (lambda _pregunta: ""),
    )
    return codigo, salida.getvalue(), errores.getvalue()


def _entra(kernel: Kernel, usuario: str, clave: str) -> str:
    return kernel.security.login(usuario, clave)


def _entra_con(kernel: Kernel, usuario: str, clave: str) -> bool:
    try:
        _entra(kernel, usuario, clave)
    except AuthorizationError:
        return False
    return True


def _valida(kernel: Kernel, token: str) -> bool:
    try:
        kernel.security.sessions.validate(token)
    except SessionError:
        return False
    return True


def _entrada(usuario: str, actual: str, nueva: str, repetida: str) -> str:
    return f"{usuario}\n{actual}\n{nueva}\n{repetida}\n"


# ----- Flujo correcto --------------------------------------------------------------------------


def test_cambia_la_contrasena_propia_desde_la_entrada_estandar(cli_kernel: Kernel) -> None:
    codigo, salida, errores = _ejecuta(
        cli_kernel,
        ARGV,
        entrada=_entrada(OPERADOR, CLAVE_ACTUAL, CLAVE_NUEVA, CLAVE_NUEVA),
    )

    assert codigo == c.CODIGO_OK
    assert "Contraseña cambiada" in salida
    # Lo único que va a los avisos es la pregunta de usuario, nunca una contraseña.
    assert errores == PREGUNTA_USUARIO
    assert CLAVE_ACTUAL not in salida + errores
    assert _entra_con(cli_kernel, OPERADOR, CLAVE_NUEVA)
    assert not _entra_con(cli_kernel, OPERADOR, CLAVE_ACTUAL)


def test_pide_actual_nueva_y_repeticion_con_sus_preguntas(cli_kernel: Kernel) -> None:
    lectura = Lectura([CLAVE_ACTUAL, CLAVE_NUEVA, CLAVE_NUEVA])

    codigo, _salida, _errores = _ejecuta(
        cli_kernel,
        ["accounts", "password", "change", "--usuario", OPERADOR, "--confirmar"],
        lectura=lectura,
    )

    assert codigo == c.CODIGO_OK
    assert lectura.preguntas == [
        PREGUNTA_CONTRASENA_ACTUAL,
        PREGUNTA_CONTRASENA_NUEVA,
        PREGUNTA_CONTRASENA_REPETIDA,
    ]
    assert _entra_con(cli_kernel, OPERADOR, CLAVE_NUEVA)


def test_el_cambio_cierra_las_sesiones_de_la_cuenta_y_no_las_de_otra(cli_kernel: Kernel) -> None:
    abierta = _entra(cli_kernel, OPERADOR, CLAVE_ACTUAL)
    ajena = _entra(cli_kernel, OTRO, CLAVE_ACTUAL)

    codigo, salida, _errores = _ejecuta(
        cli_kernel,
        ARGV,
        entrada=_entrada(OPERADOR, CLAVE_ACTUAL, CLAVE_NUEVA, CLAVE_NUEVA),
    )

    assert codigo == c.CODIGO_OK
    assert "entre de nuevo" in salida
    assert not _valida(cli_kernel, abierta)
    assert _valida(cli_kernel, ajena)


def test_no_cambia_la_contrasena_de_otra_cuenta(cli_kernel: Kernel) -> None:
    codigo, _salida, _errores = _ejecuta(
        cli_kernel,
        ARGV,
        entrada=_entrada(OPERADOR, CLAVE_ACTUAL, CLAVE_NUEVA, CLAVE_NUEVA),
    )

    assert codigo == c.CODIGO_OK
    assert _entra_con(cli_kernel, OTRO, CLAVE_ACTUAL)
    assert not _entra_con(cli_kernel, OTRO, CLAVE_NUEVA)


def test_la_salida_json_no_contiene_contrasenas(cli_kernel: Kernel) -> None:
    codigo, salida, errores = _ejecuta(
        cli_kernel,
        [*ARGV, "--json"],
        entrada=_entrada(OPERADOR, CLAVE_ACTUAL, CLAVE_NUEVA, CLAVE_NUEVA),
    )

    assert codigo == c.CODIGO_OK
    datos = json.loads(salida)
    assert datos["cambiada"] is True
    for texto in (salida, errores):
        assert CLAVE_ACTUAL not in texto
        assert CLAVE_NUEVA not in texto


def test_el_cambio_queda_auditado_con_la_propia_cuenta_como_actor(cli_kernel: Kernel) -> None:
    _ejecuta(
        cli_kernel,
        ARGV,
        entrada=_entrada(OPERADOR, CLAVE_ACTUAL, CLAVE_NUEVA, CLAVE_NUEVA),
    )

    eventos = cli_kernel.audit.events_of_type("account.password_changed")
    assert eventos
    assert eventos[-1]["actor"] == OPERADOR


# ----- Fallos que no cambian nada --------------------------------------------------------------


def test_sin_confirmar_se_rechaza_y_no_cambia_nada(cli_kernel: Kernel) -> None:
    codigo, _salida, errores = _ejecuta(
        cli_kernel,
        ["accounts", "password", "change", "--contrasena-desde-entrada"],
        entrada=_entrada(OPERADOR, CLAVE_ACTUAL, CLAVE_NUEVA, CLAVE_NUEVA),
    )

    assert codigo == c.CODIGO_USO
    assert "--confirmar" in errores
    assert _entra_con(cli_kernel, OPERADOR, CLAVE_ACTUAL)


def test_repeticion_distinta_se_rechaza_sin_intentar_entrar(cli_kernel: Kernel) -> None:
    codigo, _salida, errores = _ejecuta(
        cli_kernel,
        ARGV,
        entrada=_entrada(OPERADOR, CLAVE_ACTUAL, CLAVE_NUEVA, "otra-clave-2026"),
    )

    assert codigo == c.CODIGO_USO
    assert "no coinciden" in errores
    assert _entra_con(cli_kernel, OPERADOR, CLAVE_ACTUAL)


def test_repeticiones_distintas_no_cuentan_como_intentos_fallidos(cli_kernel: Kernel) -> None:
    for _ in range(MAX_FAILED_ATTEMPTS + 2):
        _ejecuta(cli_kernel, ARGV, entrada=_entrada(OPERADOR, CLAVE_ACTUAL, "a", "b"))

    codigo, _salida, _errores = _ejecuta(
        cli_kernel,
        ARGV,
        entrada=_entrada(OPERADOR, CLAVE_ACTUAL, CLAVE_NUEVA, CLAVE_NUEVA),
    )
    assert codigo == c.CODIGO_OK


def test_contrasena_actual_incorrecta_no_cambia_y_da_el_mensaje_generico(
    cli_kernel: Kernel,
) -> None:
    codigo, _salida, errores = _ejecuta(
        cli_kernel,
        ARGV,
        entrada=_entrada(OPERADOR, "no-es-la-actual-2026", CLAVE_NUEVA, CLAVE_NUEVA),
    )

    assert codigo == c.CODIGO_AUTORIZACION
    assert "credenciales no válidas" in errores
    assert _entra_con(cli_kernel, OPERADOR, CLAVE_ACTUAL)


def test_varias_actuales_incorrectas_bloquean_la_cuenta_tambien_para_la_correcta(
    cli_kernel: Kernel,
) -> None:
    for _ in range(MAX_FAILED_ATTEMPTS):
        _ejecuta(
            cli_kernel,
            ARGV,
            entrada=_entrada(OPERADOR, "incorrecta-2026", CLAVE_NUEVA, CLAVE_NUEVA),
        )

    codigo, _salida, errores = _ejecuta(
        cli_kernel,
        ARGV,
        entrada=_entrada(OPERADOR, CLAVE_ACTUAL, CLAVE_NUEVA, CLAVE_NUEVA),
    )

    assert codigo == c.CODIGO_AUTORIZACION
    assert "credenciales no válidas" in errores
    assert _entra_con(cli_kernel, OPERADOR, CLAVE_ACTUAL) is False


def test_la_contrasena_nueva_igual_a_la_actual_se_rechaza(cli_kernel: Kernel) -> None:
    codigo, _salida, errores = _ejecuta(
        cli_kernel,
        ARGV,
        entrada=_entrada(OPERADOR, CLAVE_ACTUAL, CLAVE_ACTUAL, CLAVE_ACTUAL),
    )

    assert codigo == c.CODIGO_USO
    assert "distinta de la actual" in errores
    assert _entra_con(cli_kernel, OPERADOR, CLAVE_ACTUAL)


def test_una_contrasena_comun_se_rechaza_por_la_politica(cli_kernel: Kernel) -> None:
    codigo, _salida, _errores = _ejecuta(
        cli_kernel,
        ARGV,
        entrada=_entrada(OPERADOR, CLAVE_ACTUAL, COMUN, COMUN),
    )

    assert codigo == c.CODIGO_USO
    assert _entra_con(cli_kernel, OPERADOR, CLAVE_ACTUAL)


def test_la_entrada_cortada_no_cambia_nada(cli_kernel: Kernel) -> None:
    codigo, _salida, _errores = _ejecuta(
        cli_kernel,
        ARGV,
        entrada=f"{OPERADOR}\n{CLAVE_ACTUAL}\n",
    )

    assert codigo != c.CODIGO_OK
    assert _entra_con(cli_kernel, OPERADOR, CLAVE_ACTUAL)


def test_un_fallo_del_cierre_de_sesiones_no_deja_la_contrasena_a_medias(
    cli_kernel: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    def falla(*_args: object, **_kwargs: object) -> None:
        raise ValidationError("fallo simulado al cerrar sesiones")

    monkeypatch.setattr(cli_kernel.security.sessions, "close_all", falla)

    codigo, _salida, errores = _ejecuta(
        cli_kernel,
        ARGV,
        entrada=_entrada(OPERADOR, CLAVE_ACTUAL, CLAVE_NUEVA, CLAVE_NUEVA),
    )

    assert codigo == c.CODIGO_USO
    assert "fallo simulado" in errores
    assert _entra_con(cli_kernel, OPERADOR, CLAVE_ACTUAL)
    assert not _entra_con(cli_kernel, OPERADOR, CLAVE_NUEVA)


def test_el_comando_no_acepta_una_cuenta_destino(cli_kernel: Kernel) -> None:
    codigo, _salida, errores = _ejecuta(
        cli_kernel,
        ["accounts", "password", "change", "--cuenta", OTRO, "--confirmar"],
        entrada=_entrada(OPERADOR, CLAVE_ACTUAL, CLAVE_NUEVA, CLAVE_NUEVA),
    )

    assert codigo == c.CODIGO_USO
    assert "--cuenta" in errores
    assert _entra_con(cli_kernel, OTRO, CLAVE_ACTUAL)
