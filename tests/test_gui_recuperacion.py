"""Recuperación de contraseña en la interfaz: solicitud pública sin enumeración, código de un solo uso,
autorización administrativa con confirmación, alcance por empresa y límites de frecuencia.

Cada prueba usa una plataforma temporal. Nunca toca storage/natxajo.db.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from natxajo_auditor.core.limites import LIMITE_RECUPERACION_USUARIO
from natxajo_auditor.interfaces.gui.app import (
    MENSAJE_CODIGO_NO_VALIDO,
    MENSAJE_CONTRASENA_RECUPERADA,
    MENSAJE_SOLICITUD_RECUPERACION,
    GuiApp,
)
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator
from tests.gui_cliente import PORT, ClienteGui

OPERADOR = "operador_acme"
PASS_OPERADOR = "contraseña-operador-gui-1"
GESTOR = "gestor_acme"
PASS_GESTOR = "contraseña-gestor-gui-1"
NUEVA = "nueva-contraseña-gui-9"
GESTION = "seguridad:nucleo:cuenta:administrar"
LECTURA = "seguridad:nucleo:cuenta:leer"
SOLICITAR = "/api/sesion/recuperacion/solicitar"
COMPLETAR = "/api/sesion/recuperacion/completar"
APROBAR = "/api/acciones/recuperaciones/aprobar"
RECHAZAR = "/api/acciones/recuperaciones/rechazar"


@pytest.fixture
def mundo(tmp_path: Path) -> Iterator[Kernel]:
    kernel = Kernel(RuntimeContext(project_root=tmp_path), password_iterations=1_000)
    kernel.start()
    install_administrator(kernel)
    security = kernel.security
    security.companies.create("acme", "Acme S.A.")
    security.create_account(OPERADOR, PASS_OPERADOR, ["operador"], company_id="acme")
    permisos = frozenset(security.authorizer.effective(ADMIN_USER))
    security.roles.create_custom("gestor_cuentas", [GESTION, LECTURA], [], actor=permisos)
    security.create_account(GESTOR, PASS_GESTOR, ["gestor_cuentas"], company_id="acme")
    yield kernel
    kernel.stop()


def _anonimo(mundo: Kernel) -> ClienteGui:
    cliente = ClienteGui(GuiApp(mundo, PORT))
    cliente.pedir("GET", "/api/sesion")
    return cliente


def _entrado(mundo: Kernel, usuario: str, clave: str) -> ClienteGui:
    """Sesión reautenticada: las acciones críticas no aceptan el inicio de sesión como reautenticación."""
    cliente = ClienteGui(GuiApp(mundo, PORT))
    assert cliente.entrar(usuario, clave).estado == 200
    reautenticada = cliente.pedir("POST", "/api/sesion/reautenticar", datos={"contrasena": clave})
    assert reautenticada.estado == 200
    return cliente


def _solicitar(cliente: ClienteGui, usuario: str) -> None:
    assert cliente.pedir("POST", SOLICITAR, datos={"usuario": usuario}).estado == 200


def _solicitud_id(mundo: Kernel) -> str:
    abiertas = mundo.security.recovery.pendientes(None)
    assert len(abiertas) == 1
    return abiertas[0].id


# --- solicitud pública ------------------------------------------------------------------------------


def test_la_solicitud_responde_igual_exista_o_no_la_cuenta(mundo: Kernel) -> None:
    cliente = _anonimo(mundo)
    existente = cliente.pedir("POST", SOLICITAR, datos={"usuario": OPERADOR})
    inexistente = cliente.pedir("POST", SOLICITAR, datos={"usuario": "no_existe_nadie"})
    assert existente.estado == inexistente.estado == 200
    assert existente.datos == {"mensaje": MENSAJE_SOLICITUD_RECUPERACION}
    assert existente.cuerpo == inexistente.cuerpo


def test_la_solicitud_rechaza_campos_que_no_pertenecen_a_la_ruta(mundo: Kernel) -> None:
    cliente = _anonimo(mundo)
    respuesta = cliente.pedir(
        "POST", SOLICITAR, datos={"usuario": OPERADOR, "rol": "administrador"}
    )
    assert respuesta.estado == 422
    assert respuesta.codigo == "validacion"
    assert mundo.security.recovery.pendientes(None) == []


def test_un_codigo_erroneo_responde_igual_exista_o_no_la_solicitud(mundo: Kernel) -> None:
    cliente = _anonimo(mundo)
    _solicitar(cliente, OPERADOR)
    con_solicitud = cliente.pedir(
        "POST", COMPLETAR, datos={"usuario": OPERADOR, "codigo": "codigo-malo", "nueva": NUEVA}
    )
    sin_solicitud = cliente.pedir(
        "POST",
        COMPLETAR,
        datos={"usuario": "no_existe_nadie", "codigo": "codigo-malo", "nueva": NUEVA},
    )
    for respuesta in (con_solicitud, sin_solicitud):
        assert respuesta.estado == 422
        assert respuesta.codigo == "recuperacion"
        assert respuesta.mensaje == MENSAJE_CODIGO_NO_VALIDO
    assert con_solicitud.cuerpo == sin_solicitud.cuerpo


def test_la_recuperacion_tiene_limite_de_frecuencia_por_cuenta(mundo: Kernel) -> None:
    cliente = _anonimo(mundo)
    estados = [
        cliente.pedir("POST", SOLICITAR, datos={"usuario": OPERADOR}).estado
        for _ in range(LIMITE_RECUPERACION_USUARIO + 1)
    ]
    assert estados[:-1] == [200] * LIMITE_RECUPERACION_USUARIO
    assert estados[-1] == 429


def test_la_pantalla_de_acceso_ofrece_la_recuperacion(mundo: Kernel) -> None:
    cliente = _anonimo(mundo)
    script = cliente.pedir("GET", "/static/app.js")
    assert script.estado == 200
    assert "¿Olvidaste tu contraseña?".encode() in script.cuerpo


# --- flujo completo desde la interfaz ----------------------------------------------------------------


def test_la_recuperacion_completa_desde_la_interfaz(mundo: Kernel) -> None:
    cliente = _anonimo(mundo)
    _solicitar(cliente, OPERADOR)
    admin = _entrado(mundo, ADMIN_USER, ADMIN_PASSWORD)

    listado = admin.pedir("GET", "/api/recuperaciones")
    assert listado.estado == 200
    solicitud = listado.datos["solicitudes"][0]
    assert solicitud["usuario"] == OPERADOR
    assert "codigo" not in solicitud

    aprobada = admin.pedir(
        "POST",
        APROBAR,
        datos={"solicitud": solicitud["solicitud"], "minutos": 15, "confirmado": True},
    )
    assert aprobada.estado == 200
    assert dict(aprobada.cabeceras).get("Cache-Control") == "no-store"
    assert aprobada.datos["usuario"] == OPERADOR
    codigo = aprobada.datos["codigo"]

    completada = cliente.pedir(
        "POST", COMPLETAR, datos={"usuario": OPERADOR, "codigo": codigo, "nueva": NUEVA}
    )
    assert completada.estado == 200
    assert completada.datos == {"mensaje": MENSAJE_CONTRASENA_RECUPERADA}

    assert _anonimo(mundo).entrar(OPERADOR, NUEVA).estado == 200
    assert _anonimo(mundo).entrar(OPERADOR, PASS_OPERADOR).estado == 401

    # El código se usó: no vuelve a servir.
    reutilizado = cliente.pedir(
        "POST",
        COMPLETAR,
        datos={"usuario": OPERADOR, "codigo": codigo, "nueva": "otra-contraseña-gui-2"},
    )
    assert reutilizado.codigo == "recuperacion"


def test_el_codigo_no_llega_a_la_auditoria_ni_a_los_listados(mundo: Kernel) -> None:
    cliente = _anonimo(mundo)
    _solicitar(cliente, OPERADOR)
    admin = _entrado(mundo, ADMIN_USER, ADMIN_PASSWORD)
    aprobada = admin.pedir(
        "POST",
        APROBAR,
        datos={"solicitud": _solicitud_id(mundo), "minutos": 15, "confirmado": True},
    )
    codigo = aprobada.datos["codigo"]
    eventos = json.dumps(mundo.audit.events_of_type("recovery.approved"), default=str)
    assert codigo not in eventos
    listado = admin.pedir("GET", "/api/recuperaciones")
    assert codigo not in json.dumps(listado.datos)


# --- autorización ------------------------------------------------------------------------------------


def test_aprobar_sin_confirmacion_se_rechaza(mundo: Kernel) -> None:
    _solicitar(_anonimo(mundo), OPERADOR)
    admin = _entrado(mundo, ADMIN_USER, ADMIN_PASSWORD)
    respuesta = admin.pedir(
        "POST", APROBAR, datos={"solicitud": _solicitud_id(mundo), "minutos": 15}
    )
    assert respuesta.estado == 403
    assert respuesta.codigo == "confirmacion_requerida"
    assert mundo.security.recovery.pendientes(None)[0].status == "pendiente"


def test_un_usuario_sin_permiso_de_gestion_no_puede_aprobar_ni_rechazar(mundo: Kernel) -> None:
    _solicitar(_anonimo(mundo), ADMIN_USER)
    solicitud = _solicitud_id(mundo)
    operador = _entrado(mundo, OPERADOR, PASS_OPERADOR)
    aprobar = operador.pedir(
        "POST", APROBAR, datos={"solicitud": solicitud, "minutos": 15, "confirmado": True}
    )
    rechazar = operador.pedir("POST", RECHAZAR, datos={"solicitud": solicitud, "confirmado": True})
    assert aprobar.estado == 403
    assert rechazar.estado == 403


def test_un_gestor_de_empresa_no_ve_ni_decide_sobre_la_plataforma(mundo: Kernel) -> None:
    _solicitar(_anonimo(mundo), ADMIN_USER)
    solicitud = _solicitud_id(mundo)
    gestor = _entrado(mundo, GESTOR, PASS_GESTOR)
    listado = gestor.pedir("GET", "/api/recuperaciones")
    assert listado.estado == 200
    assert listado.datos["solicitudes"] == []
    aprobar = gestor.pedir(
        "POST", APROBAR, datos={"solicitud": solicitud, "minutos": 15, "confirmado": True}
    )
    assert aprobar.estado == 403


def test_los_minutos_de_caducidad_deben_ser_un_entero_dentro_del_rango(mundo: Kernel) -> None:
    _solicitar(_anonimo(mundo), OPERADOR)
    solicitud = _solicitud_id(mundo)
    admin = _entrado(mundo, ADMIN_USER, ADMIN_PASSWORD)
    texto = admin.pedir(
        "POST", APROBAR, datos={"solicitud": solicitud, "minutos": "15", "confirmado": True}
    )
    fuera = admin.pedir(
        "POST", APROBAR, datos={"solicitud": solicitud, "minutos": 2, "confirmado": True}
    )
    assert texto.estado == 422
    assert texto.codigo == "validacion"
    assert fuera.estado == 422
    assert fuera.codigo == "validacion"
    assert mundo.security.recovery.pendientes(None)[0].status == "pendiente"


def test_rechazar_desde_la_interfaz_cierra_la_solicitud(mundo: Kernel) -> None:
    _solicitar(_anonimo(mundo), OPERADOR)
    solicitud = _solicitud_id(mundo)
    admin = _entrado(mundo, ADMIN_USER, ADMIN_PASSWORD)
    respuesta = admin.pedir("POST", RECHAZAR, datos={"solicitud": solicitud, "confirmado": True})
    assert respuesta.estado == 200
    assert mundo.security.recovery.pendientes(None) == []


def test_las_rutas_de_recuperacion_rechazan_campos_ajenos(mundo: Kernel) -> None:
    _solicitar(_anonimo(mundo), OPERADOR)
    solicitud = _solicitud_id(mundo)
    admin = _entrado(mundo, ADMIN_USER, ADMIN_PASSWORD)
    extra = admin.pedir(
        "POST",
        APROBAR,
        datos={"solicitud": solicitud, "minutos": 15, "confirmado": True, "usuario": OPERADOR},
    )
    assert extra.estado == 422
    assert extra.codigo == "validacion"
    completar = _anonimo(mundo).pedir(
        "POST",
        COMPLETAR,
        datos={"usuario": OPERADOR, "codigo": "x", "nueva": NUEVA, "rol": "administrador"},
    )
    assert completar.estado == 422
    assert completar.codigo == "validacion"
