"""Reautenticación del cambio de contraseña propia: decisión y sesiones que ya no valen.

Decisión (ver docs/seguridad.md): la contraseña actual es la reautenticación de esta operación. El servicio la
verifica en el mismo instante del cambio, con el mismo contador de intentos que el inicio de sesión. Por eso no
se exige una reautenticación reciente previa (`reauth_at`): repetiría la misma comprobación. Estas pruebas fijan
esa decisión y cubren los casos en que la sesión ya no vale: caducada por inactividad, caducada en absoluto o
revocada. En esos casos la contraseña no debe cambiar, aunque la contraseña actual fuese correcta.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from natxajo_auditor.core.exceptions import AuthorizationError, SessionError
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.security.sessions import ABSOLUTE_TIMEOUT, IDLE_TIMEOUT
from tests.conftest import install_administrator

OPERADOR = "operador_reauth"
CLAVE_ACTUAL = "clave-actual-reauth-2026"
CLAVE_NUEVA = "clave-nueva-reauth-2026"
PASO = timedelta(minutes=10)


@pytest.fixture
def mundo(kernel: Kernel) -> Kernel:
    install_administrator(kernel)
    kernel.security.create_account(OPERADOR, CLAVE_ACTUAL, ["operador"])
    return kernel


def _entra(kernel: Kernel, clave: str) -> str:
    return kernel.security.login(OPERADOR, clave)


def _la_clave_no_cambio(kernel: Kernel) -> None:
    assert _entra(kernel, CLAVE_ACTUAL)
    with pytest.raises(AuthorizationError):
        _entra(kernel, CLAVE_NUEVA)


def test_el_cambio_no_exige_una_reautenticacion_previa(mundo: Kernel) -> None:
    token = _entra(mundo, CLAVE_ACTUAL)
    assert mundo.security.sessions.validate(token).reauth_at is None

    mundo.security.change_own_password(token, CLAVE_ACTUAL, CLAVE_NUEVA, confirmed=True)

    assert _entra(mundo, CLAVE_NUEVA)


def test_una_sesion_caducada_por_inactividad_no_cambia_la_contrasena(
    mundo: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    sesiones = mundo.security.sessions
    instante = {"ahora": datetime.now(UTC)}
    monkeypatch.setattr(sesiones, "_clock", lambda: instante["ahora"])
    token = _entra(mundo, CLAVE_ACTUAL)
    instante["ahora"] += IDLE_TIMEOUT + timedelta(minutes=1)

    with pytest.raises(SessionError):
        mundo.security.change_own_password(token, CLAVE_ACTUAL, CLAVE_NUEVA, confirmed=True)

    _la_clave_no_cambio(mundo)


def test_una_sesion_caducada_en_absoluto_no_cambia_la_contrasena(
    mundo: Kernel, monkeypatch: pytest.MonkeyPatch
) -> None:
    sesiones = mundo.security.sessions
    inicio = datetime.now(UTC)
    instante = {"ahora": inicio}
    monkeypatch.setattr(sesiones, "_clock", lambda: instante["ahora"])
    token = _entra(mundo, CLAVE_ACTUAL)

    # Pasos menores que la inactividad: cada validación renueva la actividad, así que solo la caducidad
    # absoluta puede terminar la sesión. La caducidad es exclusiva: a las 8 horas exactas ya no es vigente,
    # por eso solo se valida estrictamente antes de ese instante.
    while instante["ahora"] - inicio < ABSOLUTE_TIMEOUT:
        instante["ahora"] += PASO
        if instante["ahora"] - inicio < ABSOLUTE_TIMEOUT:
            sesiones.validate(token)
    instante["ahora"] += timedelta(minutes=1)
    assert instante["ahora"] - inicio > ABSOLUTE_TIMEOUT

    with pytest.raises(SessionError):
        mundo.security.change_own_password(token, CLAVE_ACTUAL, CLAVE_NUEVA, confirmed=True)

    _la_clave_no_cambio(mundo)


def test_una_sesion_revocada_no_cambia_la_contrasena(mundo: Kernel) -> None:
    token = _entra(mundo, CLAVE_ACTUAL)
    mundo.security.logout(token)

    with pytest.raises(SessionError):
        mundo.security.change_own_password(token, CLAVE_ACTUAL, CLAVE_NUEVA, confirmed=True)

    _la_clave_no_cambio(mundo)
