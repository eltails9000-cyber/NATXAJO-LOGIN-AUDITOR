"""Recuperación de contraseña desde la CLI: comandos públicos sin sesión, aprobación crítica con código de
un solo uso y lectura oculta de los secretos. Ningún secreto aparece en argumentos ni en la salida de error.
"""

from __future__ import annotations

import argparse
import io
import json
import re
from collections.abc import Iterator

import pytest

from natxajo_auditor.interfaces.cli import comandos
from natxajo_auditor.interfaces.cli.app import (
    GRUPOS,
    construir_parser,
    ejecutar_cli,
)
from natxajo_auditor.interfaces.cli.comandos import (
    MENSAJE_CONTRASENA_RECUPERADA,
    MENSAJE_SOLICITUD_RECUPERACION,
    SECRETO_ALTERADO,
)
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.main import main
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator

OPERADOR = "operador_cli"
PASS_OPERADOR = "contraseña-operador-cli-1"
NUEVA = "nueva-contraseña-cli-9"
# Por la entrada estándar, solo ASCII: así las mismas pruebas valen en Windows (ver SECRETO_ALTERADO).
NUEVA_ASCII = "nueva-clave-cli-ascii-9"
CODIGO_CODE = re.compile(r"Código de recuperación para \S+: (\S+)")


@pytest.fixture
def plataforma(kernel: Kernel) -> Iterator[Kernel]:
    install_administrator(kernel)
    kernel.security.create_account(OPERADOR, PASS_OPERADOR, ["operador"])
    yield kernel


def _ejecutar(
    kernel: Kernel,
    argv: list[str],
    *,
    secretos: list[str] | None = None,
    entrada: str = "",
) -> tuple[int, str, str]:
    salida = io.StringIO()
    errores = io.StringIO()
    pendientes = list(secretos or [])

    def leer(_pregunta: str) -> str:
        if not pendientes:
            raise AssertionError("la operación pidió más secretos de los previstos")
        return pendientes.pop(0)

    codigo = ejecutar_cli(
        kernel,
        argv,
        salida=salida,
        errores=errores,
        entrada=io.StringIO(entrada),
        leer_contrasena=leer,
    )
    return codigo, salida.getvalue(), errores.getvalue()


def _solicitud_abierta(kernel: Kernel) -> str:
    abiertas = kernel.security.recovery.pendientes(None)
    assert len(abiertas) == 1
    return abiertas[0].id


# --- comandos públicos ---------------------------------------------------------------------------


def test_solicitar_no_pide_contrasena_y_responde_siempre_igual(plataforma: Kernel) -> None:
    codigo, salida, errores = _ejecutar(
        plataforma, ["recuperacion", "solicitar", "--usuario", OPERADOR]
    )
    assert codigo == 0, errores
    assert MENSAJE_SOLICITUD_RECUPERACION in salida
    codigo_inexistente, salida_inexistente, _ = _ejecutar(
        plataforma, ["recuperacion", "solicitar", "--usuario", "no_existe_nadie"]
    )
    assert codigo_inexistente == 0
    assert salida_inexistente == salida


def test_solicitar_sin_usuario_pregunta_por_la_entrada(plataforma: Kernel) -> None:
    codigo, salida, errores = _ejecutar(
        plataforma, ["recuperacion", "solicitar"], entrada=f"{OPERADOR}\n"
    )
    assert codigo == 0, errores
    assert MENSAJE_SOLICITUD_RECUPERACION in salida
    assert len(plataforma.security.recovery.pendientes(None)) == 1


def test_aprobar_sin_confirmar_se_rechaza_con_uso_incorrecto(plataforma: Kernel) -> None:
    _ejecutar(plataforma, ["recuperacion", "solicitar", "--usuario", OPERADOR])
    solicitud = _solicitud_abierta(plataforma)
    codigo, _, errores = _ejecutar(
        plataforma,
        ["recuperacion", "aprobar", "--usuario", ADMIN_USER, "--solicitud", solicitud],
        secretos=[ADMIN_PASSWORD],
    )
    assert codigo == 2
    assert "--confirmar" in errores
    assert plataforma.security.recovery.find(solicitud).status == "pendiente"  # type: ignore[union-attr]


# --- flujo completo -----------------------------------------------------------------------------


def test_el_flujo_completo_por_consola_cambia_la_contrasena(plataforma: Kernel) -> None:
    _ejecutar(plataforma, ["recuperacion", "solicitar", "--usuario", OPERADOR])
    solicitud = _solicitud_abierta(plataforma)

    codigo_aprobar, salida, errores = _ejecutar(
        plataforma,
        [
            "recuperacion",
            "aprobar",
            "--usuario",
            ADMIN_USER,
            "--solicitud",
            solicitud,
            "--minutos",
            "10",
            "--confirmar",
        ],
        secretos=[ADMIN_PASSWORD],
    )
    assert codigo_aprobar == 0, errores
    emitido = CODIGO_CODE.search(salida)
    assert emitido is not None
    codigo_recuperacion = emitido.group(1)
    assert ADMIN_PASSWORD not in salida
    assert ADMIN_PASSWORD not in errores

    codigo_completar, salida_completar, errores_completar = _ejecutar(
        plataforma,
        ["recuperacion", "completar", "--usuario", OPERADOR],
        secretos=[codigo_recuperacion, NUEVA, NUEVA],
    )
    assert codigo_completar == 0, errores_completar
    assert MENSAJE_CONTRASENA_RECUPERADA in salida_completar
    assert codigo_recuperacion not in salida_completar

    assert plataforma.security.login(OPERADOR, NUEVA)


def test_completar_desde_la_entrada_estandar_con_la_opcion_dedicada(plataforma: Kernel) -> None:
    _ejecutar(plataforma, ["recuperacion", "solicitar", "--usuario", OPERADOR])
    solicitud = _solicitud_abierta(plataforma)
    _, salida, _ = _ejecutar(
        plataforma,
        [
            "recuperacion",
            "aprobar",
            "--usuario",
            ADMIN_USER,
            "--solicitud",
            solicitud,
            "--confirmar",
        ],
        secretos=[ADMIN_PASSWORD],
    )
    codigo_recuperacion = CODIGO_CODE.search(salida)
    assert codigo_recuperacion is not None

    codigo, _, errores = _ejecutar(
        plataforma,
        ["recuperacion", "completar", "--usuario", OPERADOR, "--contrasena-desde-entrada"],
        entrada=f"{codigo_recuperacion.group(1)}\n{NUEVA_ASCII}\n{NUEVA_ASCII}\n",
    )
    assert codigo == 0, errores
    assert plataforma.security.login(OPERADOR, NUEVA_ASCII)


def test_en_windows_una_tuberia_que_altera_los_secretos_no_gasta_el_codigo(
    plataforma: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PowerShell 5.1 convierte «ñ» y las tildes en «?» en una tubería. Las dos copias de la contraseña llegan
    iguales y alteradas: sin este control, la cuenta quedaba con una contraseña que nadie había escrito."""
    monkeypatch.setattr(comandos, "EN_WINDOWS", True)
    plataforma.security.request_recovery(OPERADOR)
    token = plataforma.security.login(ADMIN_USER, ADMIN_PASSWORD)
    plataforma.security.reauthenticate(token, ADMIN_PASSWORD)
    solicitud = _solicitud_abierta(plataforma)
    valido = plataforma.security.approve_recovery(token, solicitud, minutos=15, confirmed=True)
    orden = ["recuperacion", "completar", "--usuario", OPERADOR, "--contrasena-desde-entrada"]

    alterada = "Clave-ñandú-nueva-88".encode("ascii", "replace").decode("ascii")
    for codigo, nueva in (
        (valido.codigo, alterada),  # valor por defecto de PowerShell 5.1
        (
            valido.codigo,
            "Clave-ñandú-nueva-88".encode().decode("cp1252"),
        ),  # UTF-8 leído como cp1252
        ("\ufeff" + valido.codigo, NUEVA_ASCII),  # marca de orden de bytes delante del código
    ):
        salida, _, errores = _ejecutar(plataforma, orden, entrada=f"{codigo}\n{nueva}\n{nueva}\n")
        assert salida == 2
        assert SECRETO_ALTERADO in errores
        assert valido.codigo not in errores and nueva not in errores
    pendiente = plataforma.security.recovery.find(solicitud)
    assert pendiente is not None
    assert (pendiente.status, pendiente.failed_attempts) == ("aprobada", 0)

    entrada = f"{valido.codigo}\r\n{NUEVA_ASCII}\r\n{NUEVA_ASCII}\r\n"
    salida, _, errores = _ejecutar(plataforma, orden, entrada=entrada)
    assert salida == 0, errores
    assert plataforma.security.login(OPERADOR, NUEVA_ASCII)


def test_contrasenas_nuevas_distintas_no_cambian_nada(plataforma: Kernel) -> None:
    _ejecutar(plataforma, ["recuperacion", "solicitar", "--usuario", OPERADOR])
    solicitud = _solicitud_abierta(plataforma)
    _, salida, _ = _ejecutar(
        plataforma,
        [
            "recuperacion",
            "aprobar",
            "--usuario",
            ADMIN_USER,
            "--solicitud",
            solicitud,
            "--confirmar",
        ],
        secretos=[ADMIN_PASSWORD],
    )
    codigo_recuperacion = CODIGO_CODE.search(salida)
    assert codigo_recuperacion is not None

    codigo, _, errores = _ejecutar(
        plataforma,
        ["recuperacion", "completar", "--usuario", OPERADOR],
        secretos=[codigo_recuperacion.group(1), NUEVA, "otra-contraseña-cli-3"],
    )
    assert codigo == 2
    assert "no coinciden" in errores
    assert plataforma.security.login(OPERADOR, PASS_OPERADOR)


def test_un_codigo_erroneo_sale_con_autorizacion_y_no_repite_el_secreto(plataforma: Kernel) -> None:
    _ejecutar(plataforma, ["recuperacion", "solicitar", "--usuario", OPERADOR])
    codigo, salida, errores = _ejecutar(
        plataforma,
        ["recuperacion", "completar", "--usuario", OPERADOR],
        secretos=["codigo-erroneo-cli", NUEVA, NUEVA],
    )
    assert codigo == 3
    assert "codigo-erroneo-cli" not in errores + salida
    assert NUEVA not in errores + salida


def test_rechazar_cierra_la_solicitud_desde_la_consola(plataforma: Kernel) -> None:
    _ejecutar(plataforma, ["recuperacion", "solicitar", "--usuario", OPERADOR])
    solicitud = _solicitud_abierta(plataforma)
    codigo, _salida, errores = _ejecutar(
        plataforma,
        [
            "recuperacion",
            "rechazar",
            "--usuario",
            ADMIN_USER,
            "--solicitud",
            solicitud,
            "--confirmar",
        ],
        secretos=[ADMIN_PASSWORD],
    )
    assert codigo == 0, errores
    assert plataforma.security.recovery.pendientes(None) == []


def test_pendientes_lista_las_solicitudes_en_texto_y_en_json(plataforma: Kernel) -> None:
    _ejecutar(plataforma, ["recuperacion", "solicitar", "--usuario", OPERADOR])
    solicitud = _solicitud_abierta(plataforma)
    codigo, texto, errores = _ejecutar(
        plataforma,
        ["recuperacion", "pendientes", "--usuario", ADMIN_USER],
        secretos=[ADMIN_PASSWORD],
    )
    assert codigo == 0, errores
    assert solicitud in texto
    _, salida_json, _ = _ejecutar(
        plataforma,
        ["recuperacion", "pendientes", "--usuario", ADMIN_USER, "--json"],
        secretos=[ADMIN_PASSWORD],
    )
    datos = json.loads(salida_json)
    assert [fila["solicitud"] for fila in datos] == [solicitud]
    assert all("codigo" not in fila for fila in datos)


# --- entrada real del programa ---------------------------------------------------------------------
# `python main.py` y `natxajo` pasan por main(), que decide con GRUPOS si el primer argumento es un comando.
# Las pruebas anteriores llaman a ejecutar_cli y no ven un grupo que falte en esa lista.


def _principal(
    context: RuntimeContext,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    entrada: str = "",
) -> tuple[int, str, str]:
    monkeypatch.setattr("sys.stdin", io.StringIO(entrada))
    codigo = main(argv, project_root=context.project_root)
    salida = capsys.readouterr()
    return codigo, salida.out, salida.err


def test_todos_los_grupos_del_analizador_son_comandos_reconocidos() -> None:
    grupos: set[str] = set()
    for accion in construir_parser()._actions:
        if isinstance(accion, argparse._SubParsersAction):
            grupos.update(accion.choices)
    assert grupos == set(GRUPOS)


def test_el_flujo_completo_funciona_desde_el_punto_de_entrada(
    context: RuntimeContext,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    kernel = Kernel(context, password_iterations=1_000)
    kernel.start()
    install_administrator(kernel)
    kernel.security.create_account(OPERADOR, PASS_OPERADOR, ["operador"])
    kernel.stop()

    def natxajo(argv: list[str], entrada: str = "") -> tuple[int, str, str]:
        return _principal(context, monkeypatch, capsys, ["recuperacion", *argv], entrada)

    como_admin = ["--usuario", ADMIN_USER, "--contrasena-desde-entrada"]
    codigo, salida, errores = natxajo(["solicitar", "--usuario", OPERADOR])
    assert (codigo, salida.strip()) == (0, MENSAJE_SOLICITUD_RECUPERACION), errores

    codigo, salida, errores = natxajo(["pendientes", *como_admin], f"{ADMIN_PASSWORD}\n")
    assert codigo == 0, errores
    encontrada = re.search(r"[0-9a-f-]{36}", salida)
    assert encontrada is not None

    codigo, salida, errores = natxajo(
        ["aprobar", *como_admin, "--solicitud", encontrada.group(0), "--confirmar"],
        f"{ADMIN_PASSWORD}\n",
    )
    assert codigo == 0, errores
    emitido = CODIGO_CODE.search(salida)
    assert emitido is not None

    codigo, salida, errores = natxajo(
        ["completar", "--usuario", OPERADOR, "--contrasena-desde-entrada"],
        f"{emitido.group(1)}\n{NUEVA_ASCII}\n{NUEVA_ASCII}\n",
    )
    assert (codigo, salida.strip()) == (0, MENSAJE_CONTRASENA_RECUPERADA), errores

    codigo, _salida, errores = natxajo(
        ["pendientes", "--usuario", OPERADOR, "--contrasena-desde-entrada"], f"{NUEVA_ASCII}\n"
    )
    assert codigo == 0, errores
