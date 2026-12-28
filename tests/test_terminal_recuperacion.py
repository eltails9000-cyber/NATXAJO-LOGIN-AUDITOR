"""Recuperación de contraseña desde la terminal: acceso sin sesión, autorización del administrador de su
empresa y alcance. Las entradas son guiones: ninguna prueba toca storage/natxajo.db.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable

import pytest

from natxajo_auditor.interfaces.terminal.app import run_terminal
from natxajo_auditor.kernel.kernel import Kernel
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator

PASSWORD = "contraseña-de-prueba-terminal-1"
NUEVA = "nueva-contraseña-terminal-9"
OPERADOR = "operador_acme"
ADMIN_EMPRESA = "admin_acme"
CODIGO_LINEA = re.compile(r"Código de recuperación para \S+: (\S+)")


def _scripted(answers: Iterable[str]) -> Callable[[str], str]:
    iterator = iter(answers)

    def read(prompt: str) -> str:
        try:
            return next(iterator)
        except StopIteration:
            raise EOFError from None

    return read


@pytest.fixture
def world(kernel: Kernel) -> Kernel:
    install_administrator(kernel)
    security = kernel.security
    security.companies.create("acme", "Acme S.A.")
    security.create_account(OPERADOR, PASSWORD, ["operador"], "acme")
    security.create_account(ADMIN_EMPRESA, PASSWORD, ["administrador"], "acme")
    return kernel


def _ejecutar(kernel: Kernel, respuestas: list[str], secretos: list[str]) -> list[str]:
    lineas: list[str] = []
    run_terminal(
        kernel,
        read=_scripted(respuestas),
        write=lineas.append,
        read_secret=_scripted(secretos),
    )
    return lineas


def _solicitar_desde_terminal(kernel: Kernel, cuenta: str) -> None:
    _ejecutar(kernel, ["", cuenta, "no"], [])


def test_el_acceso_con_usuario_vacio_no_cuenta_como_intento_fallido(world: Kernel) -> None:
    # Cuatro veces: usuario vacío y cuenta vacía. Más que MAX_LOGIN_ATTEMPTS: si contaran como intentos,
    # la terminal diría que hay demasiados intentos. Ninguna solicitud se registra.
    lineas = _ejecutar(world, ["", ""] * 4, [])
    assert lineas.count("Operación cancelada") == 4
    assert not any("Demasiados intentos" in linea for linea in lineas)
    assert world.security.recovery.pendientes(None) == []


def test_una_solicitud_desde_el_acceso_responde_igual_exista_o_no(world: Kernel) -> None:
    existente = _ejecutar(world, ["", OPERADOR, "no"], [])
    inexistente = _ejecutar(world, ["", "no_existe_nadie", "no"], [])
    assert existente == inexistente


def test_la_recuperacion_completa_desde_la_terminal(world: Kernel) -> None:
    _solicitar_desde_terminal(world, OPERADOR)
    solicitud = world.security.recovery.pendientes(None)[0].id

    # El administrador de la plataforma reautentica y autoriza. El código aparece una sola vez.
    lineas_admin = _ejecutar(
        world,
        [ADMIN_USER, "17", "37", "sí", solicitud, "a", "", "0"],
        [ADMIN_PASSWORD, ADMIN_PASSWORD],
    )
    emitida = [CODIGO_LINEA.search(linea) for linea in lineas_admin]
    codigos = [m.group(1) for m in emitida if m is not None]
    assert len(codigos) == 1
    codigo = codigos[0]

    # El operador usa el código y elige la nueva contraseña, en lectura oculta.
    lineas_operador = _ejecutar(world, ["", OPERADOR, "sí"], [codigo, NUEVA, NUEVA])
    assert "Contraseña cambiada. Inicie sesión con la nueva contraseña." in lineas_operador
    assert codigo not in "\n".join(lineas_operador)
    assert world.security.login(OPERADOR, NUEVA)


def test_las_contrasenas_nuevas_distintas_no_cambian_nada(world: Kernel) -> None:
    _solicitar_desde_terminal(world, OPERADOR)
    solicitud = world.security.recovery.pendientes(None)[0].id
    lineas_admin = _ejecutar(
        world,
        [ADMIN_USER, "17", "37", "sí", solicitud, "a", "", "0"],
        [ADMIN_PASSWORD, ADMIN_PASSWORD],
    )
    codigo = next(m.group(1) for linea in lineas_admin if (m := CODIGO_LINEA.search(linea)))
    lineas = _ejecutar(world, ["", OPERADOR, "sí"], [codigo, NUEVA, "otra-contraseña-terminal-3"])
    assert "Error: las contraseñas nuevas no coinciden" in lineas
    assert world.security.login(OPERADOR, PASSWORD)


def test_el_operador_no_ve_la_opcion_de_autorizar(world: Kernel) -> None:
    lineas = _ejecutar(world, [OPERADOR, "0"], [PASSWORD])
    menu = "\n".join(lineas)
    assert "Autorizar recuperaciones de contraseña" not in menu


def test_el_administrador_de_empresa_solo_ve_las_solicitudes_de_su_empresa(world: Kernel) -> None:
    _solicitar_desde_terminal(world, OPERADOR)
    _solicitar_desde_terminal(world, ADMIN_USER)
    lineas = _ejecutar(world, [ADMIN_EMPRESA, "17", "37", "sí", "", "0"], [PASSWORD, PASSWORD])
    listado = "\n".join(lineas)
    assert OPERADOR in listado
    assert ADMIN_USER not in listado


def test_autorizar_sin_reautenticar_no_muestra_el_codigo(world: Kernel) -> None:
    _solicitar_desde_terminal(world, OPERADOR)
    solicitud = world.security.recovery.pendientes(None)[0].id
    lineas = _ejecutar(world, [ADMIN_USER, "37", "sí", solicitud, "a", "", "0"], [ADMIN_PASSWORD])
    assert not any(CODIGO_LINEA.search(linea) for linea in lineas)
    assert world.security.recovery.pendientes(None)[0].status == "pendiente"
