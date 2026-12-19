"""Cambio de contraseña: cierra todas las sesiones de la cuenta, en la misma transacción, y queda auditado.

Antes del cambio, una sesión abierta con la contraseña anterior seguía válida: el cambio no tenía
ningún camino de servicio que la cerrara. Estas pruebas fijan el comportamiento nuevo.
"""

from __future__ import annotations

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, SessionError, ValidationError
from natxajo_auditor.kernel.kernel import Kernel
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator

NUEVA = "contraseña-nueva-2026"
COMUN = "contraseña1234"  # está en la lista de contraseñas comunes: la política la rechaza
MENSAJE_COMUN = "la contraseña es demasiado común"


def _admin(kernel: Kernel) -> str:
    token = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    kernel.security.reauthenticate(token, ADMIN_PASSWORD)
    return token


def _valida(kernel: Kernel, token: str) -> bool:
    try:
        kernel.security.sessions.validate(token)
    except SessionError:
        return False
    return True


def test_cambiar_la_contrasena_cierra_todas_las_sesiones_de_la_cuenta(kernel: Kernel) -> None:
    install_administrator(kernel)
    actual = _admin(kernel)
    otra = kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    assert _valida(kernel, actual) and _valida(kernel, otra)

    kernel.security.change_password(actual, ADMIN_USER, NUEVA, confirmed=True)

    assert not _valida(kernel, actual)
    assert not _valida(kernel, otra)
    assert kernel.security.login(ADMIN_USER, NUEVA)
    with pytest.raises(AuthorizationError):
        kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)


def test_el_cambio_solo_cierra_las_sesiones_de_esa_cuenta(kernel: Kernel) -> None:
    install_administrator(kernel)
    kernel.security.create_account("auditor_prueba", NUEVA, ["auditor"])
    ajena = kernel.security.login("auditor_prueba", NUEVA)
    actual = _admin(kernel)

    kernel.security.change_password(actual, ADMIN_USER, NUEVA, confirmed=True)

    assert _valida(kernel, ajena)


def test_sin_confirmacion_no_cambia_la_contrasena_ni_cierra_sesiones(kernel: Kernel) -> None:
    install_administrator(kernel)
    actual = _admin(kernel)

    with pytest.raises(AuthorizationError):
        kernel.security.change_password(actual, ADMIN_USER, NUEVA, confirmed=False)

    assert _valida(kernel, actual)
    assert kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)


def test_una_contrasena_rechazada_no_cierra_sesiones_ni_cambia_la_actual(kernel: Kernel) -> None:
    install_administrator(kernel)
    actual = _admin(kernel)

    with pytest.raises(ValidationError, match=MENSAJE_COMUN):
        kernel.security.change_password(actual, ADMIN_USER, COMUN, confirmed=True)

    assert _valida(kernel, actual)
    assert kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)


def test_si_falla_el_cierre_la_contrasena_tampoco_cambia(
    kernel: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    # El cambio y el cierre comparten transacción: un fallo en el segundo deshace el primero.
    install_administrator(kernel)
    actual = _admin(kernel)

    def fallo(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("fallo simulado al cerrar sesiones")

    monkeypatch.setattr(kernel.security.sessions, "_close_all_in", fallo)
    with pytest.raises(RuntimeError, match="fallo simulado"):
        kernel.security.change_password(actual, ADMIN_USER, NUEVA, confirmed=True)
    monkeypatch.undo()

    assert kernel.security.login(ADMIN_USER, ADMIN_PASSWORD)
    with pytest.raises(AuthorizationError):
        kernel.security.login(ADMIN_USER, NUEVA)


def test_el_cambio_queda_auditado_con_su_actor_y_el_cierre_de_sesiones(kernel: Kernel) -> None:
    install_administrator(kernel)
    actual = _admin(kernel)

    kernel.security.change_password(actual, ADMIN_USER, NUEVA, confirmed=True)

    cambios = kernel.audit.events_of_type("account.password_changed")
    assert cambios[-1]["actor"] == ADMIN_USER
    assert cambios[-1]["payload"]["username"] == ADMIN_USER
    cierres = kernel.audit.events_of_type("session.closed_all")
    assert cierres[-1]["payload"]["username"] == ADMIN_USER


def test_el_cambio_directo_del_almacen_sigue_sin_cerrar_sesiones(kernel: Kernel) -> None:
    # Control: la vía interna no cierra sesiones. Lo hace SecurityService.change_password, por eso se
    # prueba aparte que el servicio sí lo hace (ver los tests anteriores).
    install_administrator(kernel)
    actual = _admin(kernel)

    kernel.security.accounts.change_password(ADMIN_USER, NUEVA)

    assert _valida(kernel, actual)
