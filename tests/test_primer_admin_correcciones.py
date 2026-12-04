"""Correcciones de la entrada del primer administrador: longitud recibida, nombre de usuario, cierre
incompleto y CRLF en la CLI. Datos sintéticos y base temporal; ningún secreto se imprime.
"""

from __future__ import annotations

import io
from collections.abc import Callable, Iterable

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, ValidationError
from natxajo_auditor.interfaces.cli.app import ejecutar_cli
from natxajo_auditor.interfaces.terminal.app import run_terminal
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.security.accounts import MAX_FAILED_ATTEMPTS
from natxajo_auditor.security.passwords import MAX_LENGTH, validate_policy
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator

ADMIN = "natxajo_admin"
CLAVE = "prueba-12chr"
CLAVE_CORTA = "prueba-11ch"


def _codigo_de(lines: list[str]) -> str:
    return [line for line in lines if line.startswith("  código: ")][-1].split(": ", 1)[1]


class Entradas:
    """Respuestas en orden; el código de instalación se toma de la salida y el final es EOF."""

    def __init__(self, respuestas: Iterable[str], codigo: Callable[[], str] | None = None) -> None:
        self._restantes = iter(respuestas)
        self._codigo = codigo

    def __call__(self, prompt: str) -> str:
        if prompt.startswith("Código de instalación") and self._codigo is not None:
            return self._codigo()
        try:
            return next(self._restantes)
        except StopIteration:
            raise EOFError from None


def _instalar(kernel: Kernel) -> None:
    lines: list[str] = []
    codigo = run_terminal(
        kernel,
        read=Entradas([ADMIN, ADMIN, "0"]),
        write=lines.append,
        read_secret=Entradas([CLAVE, CLAVE, CLAVE], codigo=lambda: _codigo_de(lines)),
    )
    assert codigo == 0


def test_el_mensaje_de_longitud_indica_cuantos_caracteres_llegaron() -> None:
    with pytest.raises(ValidationError, match=r"al menos 12 caracteres \(se recibieron 11\)"):
        validate_policy(CLAVE_CORTA, ADMIN)


def test_el_mensaje_de_longitud_maxima_tambien_indica_la_longitud_recibida() -> None:
    demasiado_larga = "Ab1-" * 64 + "x"
    with pytest.raises(ValidationError, match=rf"\(se recibieron {MAX_LENGTH + 1}\)"):
        validate_policy(demasiado_larga, ADMIN)


def test_una_entrada_cerrada_durante_la_instalacion_devuelve_error(kernel: Kernel) -> None:
    lines: list[str] = []
    codigo = run_terminal(
        kernel,
        read=Entradas([]),
        write=lines.append,
        read_secret=Entradas([], codigo=lambda: _codigo_de(lines)),
    )
    assert codigo == 1
    assert kernel.security.installer.is_pending()
    assert not kernel.security.has_accounts()


def test_el_inicio_de_sesion_ignora_mayusculas_y_la_sesion_es_de_la_cuenta(kernel: Kernel) -> None:
    _instalar(kernel)
    token = kernel.security.login("  NATXAJO_ADMIN ", CLAVE)
    assert kernel.security.sessions.validate(token).username == ADMIN


def test_los_fallos_con_mayusculas_cuentan_para_la_misma_cuenta(kernel: Kernel) -> None:
    _instalar(kernel)
    for _ in range(MAX_FAILED_ATTEMPTS):
        with pytest.raises(AuthorizationError):
            kernel.security.login("NATXAJO_ADMIN", "clave-erronea-x")
    with pytest.raises(AuthorizationError):
        kernel.security.login(ADMIN, CLAVE)


def test_la_cli_quita_el_fin_de_linea_crlf_de_la_contrasena(kernel: Kernel) -> None:
    install_administrator(kernel)
    salida = io.StringIO()
    errores = io.StringIO()
    codigo = ejecutar_cli(
        kernel,
        ["accounts", "list", "--usuario", ADMIN_USER],
        salida=salida,
        errores=errores,
        leer_contrasena=lambda _pregunta: ADMIN_PASSWORD + "\r\n",
    )
    assert codigo == 0, errores.getvalue()
