"""Auto-refresco de la interfaz y actividad de la sesión.

Un refresco automático de la página no es una acción del usuario: valida la sesión, pero no renueva
su última actividad, así que la inactividad sigue contando. Las acciones reales sí la renuevan.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest

from natxajo_auditor.core.actividad import (
    CABECERA_ACTIVIDAD,
    VALOR_AUTOMATICA,
    actividad_automatica,
    automatica_activa,
)
from natxajo_auditor.interfaces.gui.app import GuiApp
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator
from tests.gui_cliente import PORT, ClienteGui

INICIO = datetime(2026, 1, 1, 9, 0, tzinfo=UTC)
PASIVA = {CABECERA_ACTIVIDAD.lower(): VALOR_AUTOMATICA}


class Reloj:
    def __init__(self) -> None:
        self.ahora = INICIO

    def __call__(self) -> datetime:
        return self.ahora

    def avanzar(self, segundos: float) -> None:
        self.ahora += timedelta(seconds=segundos)


@pytest.fixture
def reloj() -> Reloj:
    return Reloj()


@pytest.fixture
def kernel_con_reloj(context: RuntimeContext, reloj: Reloj) -> Iterator[Kernel]:
    instancia = Kernel(context, password_iterations=1_000, clock=reloj)
    instancia.start()
    install_administrator(instancia)
    yield instancia
    instancia.stop()


@pytest.fixture
def app(kernel_con_reloj: Kernel, reloj: Reloj) -> GuiApp:
    return GuiApp(kernel_con_reloj, PORT, reloj=reloj)


def _entrar(app: GuiApp) -> ClienteGui:
    cliente = ClienteGui(app)
    respuesta = cliente.entrar(ADMIN_USER, ADMIN_PASSWORD)
    assert respuesta.estado == 200
    return cliente


def test_el_marcador_solo_vive_dentro_de_su_bloque() -> None:
    assert not automatica_activa()
    with actividad_automatica():
        assert automatica_activa()
    assert not automatica_activa()


def test_las_lecturas_automaticas_no_renuevan_la_sesion(app: GuiApp, reloj: Reloj) -> None:
    cliente = _entrar(app)
    # Refresco cada 30 s durante 16 min. La inactividad llega a 15 min en t=15 min (900 s), así que
    # las 30 primeras lecturas pasan y las dos últimas, ya caducada la sesión, reciben 401.
    estados = []
    for _ in range(32):
        reloj.avanzar(30)
        estados.append(cliente.pedir("GET", "/api/panel", cabeceras=PASIVA).estado)
    assert estados == [200] * 30 + [401, 401]


def test_una_lectura_real_renueva_la_sesion(app: GuiApp, reloj: Reloj) -> None:
    cliente = _entrar(app)
    reloj.avanzar(10 * 60)
    assert cliente.pedir("GET", "/api/panel").estado == 200  # lectura real: renueva en t=10 min
    reloj.avanzar(10 * 60)
    # En t=20 min, la lectura automática ve 10 min de inactividad: sigue viva, y no renueva.
    assert cliente.pedir("GET", "/api/panel", cabeceras=PASIVA).estado == 200
    reloj.avanzar(6 * 60)
    # En t=26 min, 16 min desde la última acción real: si la lectura automática hubiera renovado,
    # quedarían 6 min y la sesión seguiría viva.
    assert cliente.pedir("GET", "/api/panel", cabeceras=PASIVA).estado == 401


def test_una_accion_con_la_marca_automatica_sigue_renovando(app: GuiApp, reloj: Reloj) -> None:
    # La marca solo vale para lecturas GET. Una acción (POST) con la marca sigue renovando.
    cliente = _entrar(app)
    reloj.avanzar(14 * 60)
    accion = cliente.pedir(
        "POST", "/api/sesion/reautenticar", datos={"contrasena": ADMIN_PASSWORD}, cabeceras=PASIVA
    )
    assert accion.estado == 200
    reloj.avanzar(12 * 60)  # t=26 min: 12 min desde la acción, todavía viva
    assert cliente.pedir("GET", "/api/panel", cabeceras=PASIVA).estado == 200


def test_usuario_de_no_renueva_la_actividad(kernel_con_reloj: Kernel, reloj: Reloj) -> None:
    sesiones = kernel_con_reloj.security.sessions
    token = sesiones.open(ADMIN_USER)
    reloj.avanzar(10 * 60)
    assert sesiones.usuario_de(token) == ADMIN_USER
    reloj.avanzar(10 * 60)  # t=20 min: 20 min de inactividad si la consulta no renovó nada
    assert sesiones.usuario_de(token) is None


def test_el_sondeo_de_pruebas_no_renueva_la_sesion(app: GuiApp, reloj: Reloj) -> None:
    # Sin ninguna cabecera: el servidor reconoce el sondeo por su ruta. Entrar sí renueva (t=0).
    cliente = _entrar(app)
    reloj.avanzar(10 * 60)
    # El sondeo llega con sesión válida (no es 401); el identificador no existe, y eso no importa.
    assert cliente.pedir("GET", "/api/pruebas/trabajo", datos={"id": "sin-trabajo"}).estado != 401
    reloj.avanzar(6 * 60)  # t=16 min: 16 min desde la última acción real, no 6 min desde el sondeo
    assert cliente.pedir("GET", "/api/panel").estado == 401


def test_el_sondeo_de_ejecucion_no_renueva_la_sesion(app: GuiApp, reloj: Reloj) -> None:
    cliente = _entrar(app)
    reloj.avanzar(10 * 60)
    assert (
        cliente.pedir("GET", "/api/pruebas/ejecucion", datos={"run": "sin-ejecucion"}).estado != 401
    )
    reloj.avanzar(6 * 60)
    assert cliente.pedir("GET", "/api/panel").estado == 401
