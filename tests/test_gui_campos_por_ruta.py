"""Lista blanca de campos por ruta de la GUI: un campo no previsto se rechaza antes del manejador.

Fija tres cosas: la tabla CAMPOS_POR_RUTA cubre exactamente las rutas de la aplicación (ni huecos ni
entradas huérfanas); toda ruta rechaza un campo que no admite con 422 `validacion`, sin ejecutar nada;
y los envíos reales de la interfaz (los que hace pages.js, app.js y core.js) siguen aceptándose.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from natxajo_auditor.interfaces.gui.app import CAMPOS_POR_RUTA, GuiApp
from natxajo_auditor.kernel.kernel import Kernel
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER
from tests.gui_cliente import PORT, ClienteGui
from tests.test_gui_acciones import admin, mundo  # noqa: F401

CAMPO_INVENTADO = "campo_que_no_existe"


def _rutas(kernel: Kernel) -> set[tuple[str, str]]:
    return set(GuiApp(kernel, PORT)._routes)


@pytest.fixture
def todas_las_rutas(mundo: Kernel) -> Iterator[list[tuple[str, str]]]:  # noqa: F811
    yield sorted(_rutas(mundo))


def test_the_field_table_covers_exactly_the_application_routes(mundo: Kernel) -> None:  # noqa: F811
    rutas = _rutas(mundo)
    assert set(CAMPOS_POR_RUTA) - rutas == set(), "entradas sin ruta"
    assert rutas - set(CAMPOS_POR_RUTA) == set(), "rutas sin lista de campos"


def test_every_route_rejects_an_unknown_field_before_running_anything(
    admin: ClienteGui,  # noqa: F811
    todas_las_rutas: list[tuple[str, str]],
) -> None:
    for metodo, ruta in todas_las_rutas:
        if metodo == "GET":
            respuesta = admin.pedir("GET", f"{ruta}?{CAMPO_INVENTADO}=1")
        else:
            respuesta = admin.pedir(metodo, ruta, datos={CAMPO_INVENTADO: 1})
        assert respuesta.estado == 422, (metodo, ruta, respuesta.estado)
        assert respuesta.codigo == "validacion", (metodo, ruta)


def test_the_login_route_rejects_an_unknown_field_as_well(mundo: Kernel) -> None:  # noqa: F811
    cliente = ClienteGui(GuiApp(mundo, PORT))
    # Como la interfaz: primero una lectura para obtener la ficha CSRF de la sesión anónima.
    cliente.pedir("GET", "/api/sesion")
    respuesta = cliente.pedir(
        "POST",
        "/api/sesion/entrar",
        datos={"usuario": ADMIN_USER, "contrasena": ADMIN_PASSWORD, CAMPO_INVENTADO: 1},
    )
    assert respuesta.estado == 422
    assert respuesta.codigo == "validacion"
    # El acceso no se llegó a intentar: la sesión sigue anónima.
    assert cliente.pedir("GET", "/api/sesion").datos.get("autenticado") is False


def test_the_preferences_payload_the_interface_sends_is_accepted(
    admin: ClienteGui,  # noqa: F811
) -> None:
    # Las mismas claves que envía pages.js al guardar preferencias.
    cuerpo = {
        "tema": "oscuro",
        "densidad": "comoda",
        "movimiento": "normal",
        "pagina_inicio": "panel",
        "actualizacion_segundos": 0,
        "filas_por_pagina": 25,
        "notificaciones": True,
    }
    respuesta = admin.pedir("POST", "/api/preferencias", datos=cuerpo)
    assert respuesta.estado == 200, respuesta.datos


def test_the_export_and_recovery_payloads_the_interface_sends_are_accepted(
    admin: ClienteGui,  # noqa: F811
) -> None:
    # Clave real de pages.js al recuperar ejecuciones. Sin confirmación el servicio responde, pero no
    # debe rechazar el campo como desconocido.
    respuesta = admin.pedir("POST", "/api/acciones/pruebas/recuperar", datos={"confirmado": False})
    assert respuesta.estado != 422, respuesta.datos
    assert respuesta.codigo != "validacion"


def test_the_events_query_the_interface_sends_is_accepted(admin: ClienteGui) -> None:  # noqa: F811
    respuesta = admin.pedir(
        "GET", "/api/auditoria/eventos?categoria=&gravedad=&tipo=&empresa=&limite=200"
    )
    assert respuesta.estado == 200, respuesta.datos
