"""Cambio de la contraseña propia desde la GUI (fase 7).

Llama a la ruta POST /api/sesion/contrasena con peticiones construidas a mano, como las demás pruebas de
la capa HTTP. Fija: sesión y ficha CSRF obligatorias, confirmación explícita, contraseña actual verificada
por el servicio, repetición de la nueva, cierre de la sesión web tras el cambio, mensaje genérico ante
una contraseña actual incorrecta, y ninguna contraseña en las respuestas.
"""

from __future__ import annotations

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, SessionError
from natxajo_auditor.interfaces.gui.app import (
    CREDENTIALS_MESSAGE,
    PASSWORD_CHANGE_REFUSED,
    GuiApp,
)
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.security.accounts import MAX_FAILED_ATTEMPTS
from tests.conftest import install_administrator
from tests.gui_cliente import PORT, ClienteGui

OPERADOR = "operador_propio"
OTRO = "otro_operador"
CLAVE_ACTUAL = "clave-actual-2026"
CLAVE_NUEVA = "clave-nueva-2026"
RUTA = "/api/sesion/contrasena"


@pytest.fixture
def mundo(kernel: Kernel) -> Kernel:
    install_administrator(kernel)
    kernel.security.create_account(OPERADOR, CLAVE_ACTUAL, ["operador"])
    kernel.security.create_account(OTRO, CLAVE_ACTUAL, ["operador"])
    return kernel


@pytest.fixture
def app(mundo: Kernel) -> GuiApp:
    return GuiApp(mundo, PORT)


@pytest.fixture
def cliente(app: GuiApp) -> ClienteGui:
    return ClienteGui(app)


def _entra_operador(cliente: ClienteGui) -> ClienteGui:
    respuesta = cliente.entrar(OPERADOR, CLAVE_ACTUAL)
    assert respuesta.estado == 200
    return cliente


def _cuerpo(
    actual: str = CLAVE_ACTUAL,
    nueva: str = CLAVE_NUEVA,
    repetida: str = CLAVE_NUEVA,
    confirmado: bool = True,
) -> dict[str, object]:
    return {
        "contrasena_actual": actual,
        "contrasena_nueva": nueva,
        "contrasena_repetida": repetida,
        "confirmado": confirmado,
    }


def _entra_con(kernel: Kernel, usuario: str, clave: str) -> bool:
    try:
        kernel.security.login(usuario, clave)
    except AuthorizationError:
        return False
    return True


# ----- Flujo correcto --------------------------------------------------------------------------


def test_el_cambio_devuelve_el_acceso_y_cierra_la_sesion_web(
    cliente: ClienteGui, mundo: Kernel
) -> None:
    _entra_operador(cliente)

    respuesta = cliente.pedir("POST", RUTA, datos=_cuerpo())

    assert respuesta.estado == 200
    assert respuesta.datos["contrasena_cambiada"] is True
    assert respuesta.datos["autenticado"] is False
    # La sesión web ya no sirve: una lectura protegida responde 401.
    assert cliente.pedir("GET", "/api/panel").estado == 401
    assert _entra_con(mundo, OPERADOR, CLAVE_NUEVA)
    assert not _entra_con(mundo, OPERADOR, CLAVE_ACTUAL)


def test_el_cambio_no_muestra_contrasenas_en_la_respuesta(
    cliente: ClienteGui,
) -> None:
    _entra_operador(cliente)

    respuesta = cliente.pedir("POST", RUTA, datos=_cuerpo())

    texto = repr(respuesta.datos) + respuesta.cuerpo.decode("utf-8", errors="replace")
    assert CLAVE_ACTUAL not in texto
    assert CLAVE_NUEVA not in texto


def test_el_cambio_cierra_las_sesiones_de_la_cuenta_y_no_las_de_otra(
    cliente: ClienteGui, mundo: Kernel
) -> None:
    _entra_operador(cliente)
    otra_de_la_cuenta = mundo.security.login(OPERADOR, CLAVE_ACTUAL)
    ajena = mundo.security.login(OTRO, CLAVE_ACTUAL)

    cliente.pedir("POST", RUTA, datos=_cuerpo())

    with pytest.raises(SessionError):
        mundo.security.sessions.validate(otra_de_la_cuenta)
    mundo.security.sessions.validate(ajena)


def test_el_cambio_queda_auditado_con_la_propia_cuenta(cliente: ClienteGui, mundo: Kernel) -> None:
    _entra_operador(cliente)

    cliente.pedir("POST", RUTA, datos=_cuerpo())

    eventos = mundo.audit.events_of_type("account.password_changed")
    assert eventos[-1]["actor"] == OPERADOR


# ----- Validación y confirmación ---------------------------------------------------------------


def test_sin_confirmacion_no_cambia_nada(cliente: ClienteGui, mundo: Kernel) -> None:
    _entra_operador(cliente)

    respuesta = cliente.pedir("POST", RUTA, datos=_cuerpo(confirmado=False))

    assert respuesta.estado == 403
    assert respuesta.codigo == "confirmacion_requerida"
    assert _entra_con(mundo, OPERADOR, CLAVE_ACTUAL)


def test_la_confirmacion_debe_ser_booleana(cliente: ClienteGui) -> None:
    _entra_operador(cliente)
    cuerpo = _cuerpo()
    cuerpo["confirmado"] = "sí"

    respuesta = cliente.pedir("POST", RUTA, datos=cuerpo)

    assert respuesta.estado == 422


def test_repeticion_distinta_se_rechaza_sin_tocar_la_contrasena(
    cliente: ClienteGui, mundo: Kernel
) -> None:
    _entra_operador(cliente)

    respuesta = cliente.pedir("POST", RUTA, datos=_cuerpo(repetida="otra-clave-2026"))

    assert respuesta.estado == 422
    assert "no coinciden" in respuesta.mensaje
    assert _entra_con(mundo, OPERADOR, CLAVE_ACTUAL)


def test_un_campo_no_admitido_se_rechaza(cliente: ClienteGui, mundo: Kernel) -> None:
    _entra_operador(cliente)
    cuerpo = _cuerpo()
    cuerpo["cuenta"] = OTRO

    respuesta = cliente.pedir("POST", RUTA, datos=cuerpo)

    assert respuesta.estado == 422
    assert _entra_con(mundo, OTRO, CLAVE_ACTUAL)


def test_la_misma_contrasena_se_rechaza(cliente: ClienteGui, mundo: Kernel) -> None:
    _entra_operador(cliente)

    respuesta = cliente.pedir(
        "POST", RUTA, datos=_cuerpo(nueva=CLAVE_ACTUAL, repetida=CLAVE_ACTUAL)
    )

    assert respuesta.estado == 422
    assert _entra_con(mundo, OPERADOR, CLAVE_ACTUAL)


# ----- Autenticación del cambio ----------------------------------------------------------------


def test_la_contrasena_actual_incorrecta_da_el_mensaje_generico(
    cliente: ClienteGui, mundo: Kernel
) -> None:
    _entra_operador(cliente)

    respuesta = cliente.pedir("POST", RUTA, datos=_cuerpo(actual="no-es-la-actual-2026"))

    assert respuesta.estado == 401
    assert respuesta.codigo == "credenciales"
    assert respuesta.mensaje == PASSWORD_CHANGE_REFUSED
    assert respuesta.mensaje != CREDENTIALS_MESSAGE
    # La sesión sigue abierta para reintentar.
    assert cliente.pedir("GET", "/api/sesion").datos["autenticado"] is True
    assert _entra_con(mundo, OPERADOR, CLAVE_ACTUAL)


def test_el_mensaje_no_revela_si_la_cuenta_esta_bloqueada(
    cliente: ClienteGui, mundo: Kernel
) -> None:
    _entra_operador(cliente)
    for _ in range(MAX_FAILED_ATTEMPTS):
        cliente.pedir("POST", RUTA, datos=_cuerpo(actual="incorrecta-2026"))

    respuesta = cliente.pedir("POST", RUTA, datos=_cuerpo())

    assert respuesta.estado == 401
    assert respuesta.mensaje == PASSWORD_CHANGE_REFUSED
    assert _entra_con(mundo, OPERADOR, CLAVE_ACTUAL) is False


def test_sin_sesion_la_ruta_responde_401(cliente: ClienteGui, mundo: Kernel) -> None:
    cliente.pedir("GET", "/api/sesion")

    respuesta = cliente.pedir("POST", RUTA, datos=_cuerpo())

    assert respuesta.estado == 401
    assert _entra_con(mundo, OPERADOR, CLAVE_ACTUAL)


def test_sin_ficha_csrf_la_ruta_se_rechaza(cliente: ClienteGui, mundo: Kernel) -> None:
    _entra_operador(cliente)
    cliente.csrf = "ficha-falsa"

    respuesta = cliente.pedir("POST", RUTA, datos=_cuerpo())

    assert respuesta.estado == 403
    assert respuesta.codigo == "csrf"
    assert _entra_con(mundo, OPERADOR, CLAVE_ACTUAL)


def test_un_origen_ajeno_se_rechaza(cliente: ClienteGui, mundo: Kernel) -> None:
    _entra_operador(cliente)

    respuesta = cliente.pedir(
        "POST", RUTA, datos=_cuerpo(), cabeceras={"origin": "http://evil.example"}
    )

    assert respuesta.estado == 403
    assert _entra_con(mundo, OPERADOR, CLAVE_ACTUAL)


def test_la_ruta_del_cambio_admite_solo_post(cliente: ClienteGui) -> None:
    _entra_operador(cliente)

    respuesta = cliente.pedir("GET", RUTA)

    assert respuesta.estado == 404
