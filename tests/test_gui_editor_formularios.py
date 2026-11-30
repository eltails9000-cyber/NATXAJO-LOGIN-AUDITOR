"""Editor de formularios a través de la GUI: lecturas, vista previa y guardado con sus controles.

Usa el cliente HTTP real de la aplicación (tests/gui_cliente.py). Las comprobaciones se hacen sobre
las respuestas que recibe el navegador y sobre el archivo de configuración.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from natxajo_auditor.interfaces.gui.app import GuiApp
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.pruebas.esquema import cargar_formularios
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator
from tests.gui_cliente import PORT, ClienteGui
from tests.laboratorio_http import CLAVE_A, CLAVE_B, FORMULARIOS_PRUEBA, escribir_configuracion

OPERADOR = "operador-gui-editor"
CLAVE_OPERADOR = "contraseña-de-operador-gui-1"


@pytest.fixture
def mundo(kernel: Kernel) -> Kernel:
    install_administrator(kernel)
    kernel.security.accounts.create(OPERADOR, CLAVE_OPERADOR, roles=["operador"])
    escribir_configuracion(kernel.context.config_dir, formularios=FORMULARIOS_PRUEBA)
    return kernel


@pytest.fixture
def admin(mundo: Kernel) -> Iterator[ClienteGui]:
    cliente = ClienteGui(GuiApp(mundo, PORT))
    assert cliente.entrar(ADMIN_USER, ADMIN_PASSWORD).estado == 200
    assert (
        cliente.pedir(
            "POST", "/api/sesion/reautenticar", datos={"contrasena": ADMIN_PASSWORD}
        ).estado
        == 200
    )
    yield cliente


def _archivo(kernel: Kernel) -> Path:
    return kernel.context.config_dir / "pruebas" / "formularios.json"


def _formulario(**cambios: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "nuevo-gui",
        "tipo": "usuario_contrasena",
        "ruta": "/nuevo-gui",
        "campos": {"identidad": "usuario", "contrasena": "clave"},
        "longitudes": {"identidad": [2, 32], "contrasena": [1, 64]},
        "extra": {},
        "respuesta": {
            "exito": ["Bienvenido"],
            "fallo": ["Credenciales incorrectas"],
            "bloqueo": [],
            "ruta_login": "/nuevo-gui",
        },
    }
    base.update(cambios)
    return base


# ----- Lectura del detalle ---------------------------------------------------------------------


def test_el_detalle_de_un_formulario_mfa_incluye_su_marcador(admin: ClienteGui) -> None:
    respuesta = admin.pedir("GET", "/api/pruebas/formulario?id=mfa")

    assert respuesta.estado == 200
    formulario = respuesta.datos["formulario"]
    assert formulario["mfa"]["marcador"] == "Introduzca el código de verificación"


def test_un_formulario_inexistente_no_se_muestra(admin: ClienteGui) -> None:
    respuesta = admin.pedir("GET", "/api/pruebas/formulario?id=no-existe")
    assert respuesta.estado in (404, 422)


def test_un_identificador_con_marcado_se_rechaza(admin: ClienteGui) -> None:
    respuesta = admin.pedir("GET", "/api/pruebas/formulario?id=%3Cimg%20src%3Dx%3E")
    assert respuesta.estado == 422


# ----- Vista previa ----------------------------------------------------------------------------


def test_la_vista_previa_responde_sin_enviar_ni_mostrar_contrasenas(admin: ClienteGui) -> None:
    respuesta = admin.pedir(
        "POST",
        "/api/acciones/pruebas/formulario/previsualizar",
        datos={"formulario": _formulario()},
    )

    assert respuesta.estado == 200
    assert respuesta.datos["sin_envio"] is True
    cuerpo = json.dumps(respuesta.datos)
    assert CLAVE_A not in cuerpo
    assert CLAVE_B not in cuerpo
    assert "vista-sin-envio" not in cuerpo


def test_la_vista_previa_rechaza_un_formulario_invalido(admin: ClienteGui) -> None:
    respuesta = admin.pedir(
        "POST",
        "/api/acciones/pruebas/formulario/previsualizar",
        datos={"formulario": _formulario(tipo="inventado")},
    )
    assert respuesta.estado == 422
    assert respuesta.codigo == "validacion"


def test_un_campo_de_nivel_superior_desconocido_se_rechaza(admin: ClienteGui) -> None:
    respuesta = admin.pedir(
        "POST",
        "/api/acciones/pruebas/formulario/previsualizar",
        datos={"formulario": _formulario(), "extra_no_previsto": 1},
    )
    assert respuesta.estado == 422


def test_el_formulario_debe_ser_un_objeto(admin: ClienteGui) -> None:
    respuesta = admin.pedir(
        "POST", "/api/acciones/pruebas/formulario/previsualizar", datos={"formulario": "texto"}
    )
    assert respuesta.estado == 422
    assert respuesta.codigo == "validacion"


# ----- Guardado: controles y permisos ----------------------------------------------------------


def test_guardar_sin_reautenticar_se_rechaza(mundo: Kernel) -> None:
    cliente = ClienteGui(GuiApp(mundo, PORT))
    assert cliente.entrar(ADMIN_USER, ADMIN_PASSWORD).estado == 200
    antes = _archivo(mundo).read_bytes()

    respuesta = cliente.pedir(
        "POST",
        "/api/acciones/pruebas/formulario/guardar",
        datos={"formulario": _formulario(), "modo": "crear", "confirmado": True},
    )

    assert respuesta.estado == 403
    assert respuesta.codigo == "reautenticacion_requerida"
    assert _archivo(mundo).read_bytes() == antes


def test_guardar_sin_confirmar_se_rechaza(admin: ClienteGui, mundo: Kernel) -> None:
    antes = _archivo(mundo).read_bytes()

    respuesta = admin.pedir(
        "POST",
        "/api/acciones/pruebas/formulario/guardar",
        datos={"formulario": _formulario(), "modo": "crear", "confirmado": False},
    )

    assert respuesta.estado == 403
    assert respuesta.codigo == "confirmacion_requerida"
    assert _archivo(mundo).read_bytes() == antes


def test_un_operador_no_puede_guardar(mundo: Kernel) -> None:
    cliente = ClienteGui(GuiApp(mundo, PORT))
    assert cliente.entrar(OPERADOR, CLAVE_OPERADOR).estado == 200
    assert (
        cliente.pedir(
            "POST", "/api/sesion/reautenticar", datos={"contrasena": CLAVE_OPERADOR}
        ).estado
        == 200
    )
    antes = _archivo(mundo).read_bytes()

    respuesta = cliente.pedir(
        "POST",
        "/api/acciones/pruebas/formulario/guardar",
        datos={"formulario": _formulario(), "modo": "crear", "confirmado": True},
    )

    assert respuesta.estado == 403
    assert _archivo(mundo).read_bytes() == antes


def test_un_modo_desconocido_se_rechaza_sin_tocar_el_archivo(
    admin: ClienteGui, mundo: Kernel
) -> None:
    antes = _archivo(mundo).read_bytes()

    respuesta = admin.pedir(
        "POST",
        "/api/acciones/pruebas/formulario/guardar",
        datos={"formulario": _formulario(), "modo": "borrar", "confirmado": True},
    )

    assert respuesta.estado == 422
    assert _archivo(mundo).read_bytes() == antes


# ----- Guardado: resultado ---------------------------------------------------------------------


def test_guardar_crea_el_formulario_y_queda_cargable(admin: ClienteGui, mundo: Kernel) -> None:
    respuesta = admin.pedir(
        "POST",
        "/api/acciones/pruebas/formulario/guardar",
        datos={"formulario": _formulario(), "modo": "crear", "confirmado": True},
    )

    assert respuesta.estado == 200
    assert respuesta.datos["accion"] == "creado"
    assert respuesta.datos["respaldo"] is not None
    cargados = cargar_formularios(mundo.context.config_dir / "pruebas")
    assert "nuevo-gui" in cargados


def test_guardar_un_formulario_invalido_no_modifica_el_archivo(
    admin: ClienteGui, mundo: Kernel
) -> None:
    antes = _archivo(mundo).read_bytes()

    respuesta = admin.pedir(
        "POST",
        "/api/acciones/pruebas/formulario/guardar",
        datos={
            "formulario": _formulario(longitudes={"identidad": [30, 2], "contrasena": [1, 64]}),
            "modo": "crear",
            "confirmado": True,
        },
    )

    assert respuesta.estado == 422
    assert respuesta.codigo == "validacion"
    assert _archivo(mundo).read_bytes() == antes


def test_los_errores_no_revelan_el_contenido_del_archivo(admin: ClienteGui, mundo: Kernel) -> None:
    respuesta = admin.pedir(
        "POST",
        "/api/acciones/pruebas/formulario/guardar",
        datos={"formulario": _formulario(id="login"), "modo": "crear", "confirmado": True},
    )

    assert respuesta.estado == 422
    cuerpo = json.dumps(respuesta.datos or {}) + (respuesta.mensaje or "")
    assert CLAVE_A not in cuerpo
    assert "Credenciales incorrectas" not in cuerpo
