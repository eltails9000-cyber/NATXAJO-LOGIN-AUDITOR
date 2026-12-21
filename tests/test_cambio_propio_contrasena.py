"""Cambio de la contraseña propia (fase 6, F6-4).

Fija el modelo de permisos: quien tiene una sesión cambia su propia contraseña con la contraseña actual y
confirmación; no puede elegir otra cuenta; el permiso administrativo de cambiar contraseñas ajenas sigue
separado; el cambio cierra todas las sesiones de la cuenta y auditado. Un fallo a mitad no cambia nada.
"""

from __future__ import annotations

import inspect

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, SessionError, ValidationError
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.security.accounts import MAX_FAILED_ATTEMPTS
from natxajo_auditor.security.service import SecurityService
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator

OPERADOR = "operador_propio"
CLAVE_ACTUAL = "clave-actual-2026"
CLAVE_NUEVA = "clave-nueva-2026"
COMUN = "contraseña1234"  # está en la lista de contraseñas comunes: la política la rechaza


@pytest.fixture
def mundo(kernel: Kernel) -> Kernel:
    install_administrator(kernel)
    kernel.security.create_account(OPERADOR, CLAVE_ACTUAL, ["operador"])
    kernel.security.create_account("otro_operador", CLAVE_ACTUAL, ["operador"])
    return kernel


def _valida(kernel: Kernel, token: str) -> bool:
    try:
        kernel.security.sessions.validate(token)
    except SessionError:
        return False
    return True


def _entra(kernel: Kernel, usuario: str, clave: str) -> str:
    return kernel.security.login(usuario, clave)


def test_un_operador_cambia_su_contrasena_con_la_actual_y_confirmacion(mundo: Kernel) -> None:
    token = _entra(mundo, OPERADOR, CLAVE_ACTUAL)

    mundo.security.change_own_password(token, CLAVE_ACTUAL, CLAVE_NUEVA, confirmed=True)

    assert _entra(mundo, OPERADOR, CLAVE_NUEVA)
    with pytest.raises(AuthorizationError):
        _entra(mundo, OPERADOR, CLAVE_ACTUAL)


def test_el_cambio_cierra_todas_las_sesiones_de_la_cuenta_y_no_las_de_otra(mundo: Kernel) -> None:
    token = _entra(mundo, OPERADOR, CLAVE_ACTUAL)
    otra = _entra(mundo, OPERADOR, CLAVE_ACTUAL)
    ajena = _entra(mundo, "otro_operador", CLAVE_ACTUAL)

    mundo.security.change_own_password(token, CLAVE_ACTUAL, CLAVE_NUEVA, confirmed=True)

    assert not _valida(mundo, token)
    assert not _valida(mundo, otra)
    assert _valida(mundo, ajena)


def test_sin_confirmacion_no_cambia_nada(mundo: Kernel) -> None:
    token = _entra(mundo, OPERADOR, CLAVE_ACTUAL)

    with pytest.raises(AuthorizationError, match="confirmación"):
        mundo.security.change_own_password(token, CLAVE_ACTUAL, CLAVE_NUEVA, confirmed=False)

    assert _valida(mundo, token)
    assert _entra(mundo, OPERADOR, CLAVE_ACTUAL)


def test_con_una_contrasena_actual_incorrecta_no_cambia_nada(mundo: Kernel) -> None:
    token = _entra(mundo, OPERADOR, CLAVE_ACTUAL)

    with pytest.raises(AuthorizationError):
        mundo.security.change_own_password(token, "no-es-esta-clave", CLAVE_NUEVA, confirmed=True)

    assert _valida(mundo, token)
    assert _entra(mundo, OPERADOR, CLAVE_ACTUAL)


def test_los_intentos_con_la_contrasena_actual_equivocada_bloquean_la_cuenta(mundo: Kernel) -> None:
    # Quien roba una sesión no puede probar contraseñas sin límite: la actual cuenta como intento fallido.
    token = _entra(mundo, OPERADOR, CLAVE_ACTUAL)
    for _ in range(MAX_FAILED_ATTEMPTS):
        with pytest.raises(AuthorizationError):
            mundo.security.change_own_password(token, "mal-intento", CLAVE_NUEVA, confirmed=True)

    with pytest.raises(AuthorizationError):
        mundo.security.change_own_password(token, CLAVE_ACTUAL, CLAVE_NUEVA, confirmed=True)

    assert _entra_o_none(mundo, OPERADOR, CLAVE_ACTUAL) is None


def _entra_o_none(kernel: Kernel, usuario: str, clave: str) -> str | None:
    try:
        return kernel.security.login(usuario, clave)
    except AuthorizationError:
        return None


def test_la_contrasena_nueva_debe_ser_distinta_de_la_actual(mundo: Kernel) -> None:
    token = _entra(mundo, OPERADOR, CLAVE_ACTUAL)

    with pytest.raises(ValidationError, match="distinta"):
        mundo.security.change_own_password(token, CLAVE_ACTUAL, CLAVE_ACTUAL, confirmed=True)

    assert _valida(mundo, token)


def test_una_contrasena_comun_se_rechaza_sin_cerrar_sesiones(mundo: Kernel) -> None:
    token = _entra(mundo, OPERADOR, CLAVE_ACTUAL)

    with pytest.raises(ValidationError):
        mundo.security.change_own_password(token, CLAVE_ACTUAL, COMUN, confirmed=True)

    assert _valida(mundo, token)
    assert _entra(mundo, OPERADOR, CLAVE_ACTUAL)


def test_un_fallo_al_cerrar_sesiones_no_deja_el_cambio_a_medias(
    mundo: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _entra(mundo, OPERADOR, CLAVE_ACTUAL)

    def cierre_fallido(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("base de datos no disponible")

    monkeypatch.setattr(mundo.security.sessions, "close_all", cierre_fallido)
    with pytest.raises(RuntimeError):
        mundo.security.change_own_password(token, CLAVE_ACTUAL, CLAVE_NUEVA, confirmed=True)
    monkeypatch.undo()

    # La contraseña no cambió: el cambio y el cierre van en la misma transacción.
    assert _entra(mundo, OPERADOR, CLAVE_ACTUAL)
    assert _valida(mundo, token)


def test_el_cambio_queda_auditado_con_la_propia_cuenta_como_actor(mundo: Kernel) -> None:
    token = _entra(mundo, OPERADOR, CLAVE_ACTUAL)

    mundo.security.change_own_password(token, CLAVE_ACTUAL, CLAVE_NUEVA, confirmed=True)

    eventos = mundo.audit.events_of_type("account.password_changed")
    assert eventos[-1]["actor"] == OPERADOR
    assert eventos[-1]["payload"]["username"] == OPERADOR
    assert mundo.audit.events_of_type("session.closed_all")


def test_un_token_invalido_no_cambia_nada(mundo: Kernel) -> None:
    with pytest.raises(SessionError):
        mundo.security.change_own_password(
            "token-inventado", CLAVE_ACTUAL, CLAVE_NUEVA, confirmed=True
        )

    assert _entra(mundo, OPERADOR, CLAVE_ACTUAL)


def test_el_metodo_propio_no_recibe_ninguna_cuenta_destino() -> None:
    # Modelo de permisos: la única cuenta que puede cambiar es la de la sesión. Si alguien añadiera un
    # parámetro de cuenta, esta prueba fallaría y habría que revisar el modelo.
    parametros = set(inspect.signature(SecurityService.change_own_password).parameters)
    assert parametros == {"self", "token", "current_password", "new_password", "confirmed"}


def test_un_operador_sigue_sin_poder_cambiar_la_contrasena_de_otra_cuenta(mundo: Kernel) -> None:
    # El permiso administrativo sigue separado: el cambio propio no lo concede.
    token = _entra(mundo, OPERADOR, CLAVE_ACTUAL)

    with pytest.raises(AuthorizationError):
        mundo.security.change_password(token, "otro_operador", CLAVE_NUEVA, confirmed=True)

    assert _entra(mundo, "otro_operador", CLAVE_ACTUAL)


def test_el_administrador_sigue_pudiendo_cambiar_la_de_otra_cuenta(mundo: Kernel) -> None:
    admin = mundo.security.login(ADMIN_USER, ADMIN_PASSWORD)
    mundo.security.reauthenticate(admin, ADMIN_PASSWORD)

    mundo.security.change_password(admin, "otro_operador", CLAVE_NUEVA, confirmed=True)

    assert _entra(mundo, "otro_operador", CLAVE_NUEVA)
