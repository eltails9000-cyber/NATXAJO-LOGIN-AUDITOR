"""Límites de frecuencia de la interfaz (AUT-016 y AUT-017).

Las pruebas unitarias usan un reloj controlado. Las de integración llaman a GuiApp.handle sin abrir
sockets, como el resto de pruebas de la GUI.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest

from natxajo_auditor.core.limites import (
    AMBITO_ANONIMO,
    AMBITO_INICIO,
    AMBITO_PETICIONES,
    AMBITO_SONDEOS,
    LIMITE_ANONIMO_TOTAL,
    LIMITE_INICIO_TOTAL,
    LIMITE_INICIO_USUARIO,
    LIMITE_SONDEO_TOTAL,
    LIMITE_SONDEO_USUARIO,
    LIMITE_TOTAL,
    LIMITE_USUARIO,
    VENTANA,
    LimitadorSolicitudes,
    normalizar_usuario,
)
from natxajo_auditor.interfaces.gui import app as gui_app
from natxajo_auditor.interfaces.gui.app import GuiApp
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator
from tests.gui_cliente import PORT, ClienteGui

INICIO = datetime(2026, 1, 1, 9, 0, tzinfo=UTC)
CONTRASENA_LARGA = "contraseña-inventada-1"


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


# --- Decisiones aprobadas ---------------------------------------------------------------------


def test_los_limites_aprobados_son_los_acordados() -> None:
    # Inicio de sesión: 10 intentos por nombre y 60 en total. Peticiones: 60 por usuario y 600 en
    # total. Ventana de un minuto.
    assert (LIMITE_INICIO_USUARIO, LIMITE_INICIO_TOTAL) == (10, 60)
    assert (LIMITE_USUARIO, LIMITE_TOTAL) == (60, 600)
    assert VENTANA == timedelta(minutes=1)


def test_el_nombre_se_normaliza_sin_espacios_y_en_minusculas() -> None:
    assert normalizar_usuario("  Ana ") == "ana"


# --- Limitador: reglas básicas ----------------------------------------------------------------


def test_admite_hasta_el_limite_y_luego_rechaza_con_la_espera_exacta(reloj: Reloj) -> None:
    limitador = LimitadorSolicitudes(reloj)
    for _ in range(3):
        assert limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=3, total=100) is None
        reloj.avanzar(10)
    # Tres peticiones en t=0, 10 y 20 s. La primera sale de la ventana en t=60; ahora es t=30.
    rechazo = limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=3, total=100)
    assert rechazo is not None
    assert rechazo.retry_after == 30
    assert rechazo.usuario == "ana"
    assert rechazo.ambito == AMBITO_PETICIONES


def test_la_ventana_es_deslizante(reloj: Reloj) -> None:
    limitador = LimitadorSolicitudes(reloj)
    assert limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=100) is None
    reloj.avanzar(59)
    assert limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=100) is not None
    reloj.avanzar(1)
    assert limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=100) is None


def test_los_rechazos_no_alargan_la_espera(reloj: Reloj) -> None:
    # Quien insiste no alarga su propia espera: solo cuentan las peticiones admitidas.
    limitador = LimitadorSolicitudes(reloj)
    assert limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=100) is None
    reloj.avanzar(30)
    for _ in range(5):
        assert limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=100) is not None
    reloj.avanzar(30)
    assert limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=100) is None


def test_la_espera_minima_es_de_un_segundo(reloj: Reloj) -> None:
    limitador = LimitadorSolicitudes(reloj)
    assert limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=100) is None
    reloj.avanzar(59.5)
    rechazo = limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=100)
    assert rechazo is not None
    assert rechazo.retry_after == 1


def test_los_ambitos_no_comparten_cuota(reloj: Reloj) -> None:
    limitador = LimitadorSolicitudes(reloj)
    assert limitador.admitir(AMBITO_INICIO, "ana", por_usuario=1, total=100) is None
    assert limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=100) is None


def test_los_usuarios_no_comparten_cuota_individual(reloj: Reloj) -> None:
    limitador = LimitadorSolicitudes(reloj)
    assert limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=100) is None
    assert limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=100) is not None
    assert limitador.admitir(AMBITO_PETICIONES, "beto", por_usuario=1, total=100) is None


def test_el_limite_total_protege_aunque_cada_usuario_este_dentro_de_su_cuota(reloj: Reloj) -> None:
    limitador = LimitadorSolicitudes(reloj)
    assert limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=5, total=2) is None
    assert limitador.admitir(AMBITO_PETICIONES, "beto", por_usuario=5, total=2) is None
    rechazo = limitador.admitir(AMBITO_PETICIONES, "carla", por_usuario=5, total=2)
    assert rechazo is not None
    assert rechazo.usuario is None


def test_sin_usuario_solo_se_aplica_el_total(reloj: Reloj) -> None:
    limitador = LimitadorSolicitudes(reloj)
    assert limitador.admitir(AMBITO_PETICIONES, None, por_usuario=1, total=2) is None
    assert limitador.admitir(AMBITO_PETICIONES, None, por_usuario=1, total=2) is None
    rechazo = limitador.admitir(AMBITO_PETICIONES, None, por_usuario=1, total=2)
    assert rechazo is not None
    assert rechazo.usuario is None


def test_solo_el_primer_rechazo_de_la_ventana_se_marca_como_primero(reloj: Reloj) -> None:
    limitador = LimitadorSolicitudes(reloj)
    assert limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=100) is None
    reloj.avanzar(1)
    primero = limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=100)
    assert primero is not None
    assert primero.primero_en_ventana
    reloj.avanzar(1)
    segundo = limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=100)
    assert segundo is not None
    assert not segundo.primero_en_ventana
    # En t=62 la primera admitida ya ha salido de la ventana y la petición pasa.
    reloj.avanzar(60)
    assert limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=100) is None
    reloj.avanzar(1)
    tercero = limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=100)
    assert tercero is not None
    assert tercero.primero_en_ventana


# --- Limitador: memoria y concurrencia --------------------------------------------------------


def test_con_el_tope_de_claves_se_deniega_y_se_recupera_al_caducar(reloj: Reloj) -> None:
    # Fallo cerrado: sin sitio donde medir, la petición no se admite. Tras una ventana, los
    # registros caducados se descartan y vuelve a admitirse.
    limitador = LimitadorSolicitudes(reloj, max_claves=2)
    assert limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=5, total=100) is None
    rechazo = limitador.admitir(AMBITO_PETICIONES, "beto", por_usuario=5, total=100)
    assert rechazo is not None
    assert rechazo.usuario is None
    assert rechazo.retry_after == 1
    reloj.avanzar(60)
    assert limitador.admitir(AMBITO_PETICIONES, "beto", por_usuario=5, total=100) is None


def test_el_cerrojo_impide_superar_el_limite_con_peticiones_simultaneas() -> None:
    reloj = Reloj()
    limitador = LimitadorSolicitudes(reloj)
    hilos = 50
    barrera = threading.Barrier(hilos)
    resultados: list[bool] = []

    def atender() -> None:
        barrera.wait()
        admitida = limitador.admitir(AMBITO_PETICIONES, None, por_usuario=None, total=10) is None
        resultados.append(admitida)

    ejecucion = [threading.Thread(target=atender) for _ in range(hilos)]
    for hilo in ejecucion:
        hilo.start()
    for hilo in ejecucion:
        hilo.join()
    assert len(resultados) == hilos
    assert resultados.count(True) == 10


# --- Integración con la interfaz --------------------------------------------------------------


@pytest.fixture
def kernel_con_reloj(context: RuntimeContext, reloj: Reloj) -> Iterator[Kernel]:
    instancia = Kernel(context, password_iterations=1_000, clock=reloj)
    instancia.start()
    install_administrator(instancia)
    yield instancia
    instancia.stop()


@pytest.fixture
def app_reloj(kernel_con_reloj: Kernel, reloj: Reloj) -> GuiApp:
    return GuiApp(kernel_con_reloj, PORT, reloj=reloj)


def _entrar(app: GuiApp) -> ClienteGui:
    cliente = ClienteGui(app)
    respuesta = cliente.entrar(ADMIN_USER, ADMIN_PASSWORD)
    assert respuesta.estado == 200
    return cliente


def _eventos_frecuencia(kernel: Kernel) -> list[dict[str, object]]:
    return kernel.audit.events_of_type("security.rate_limited")


def test_el_inicio_se_limita_a_diez_intentos_por_nombre(app_reloj: GuiApp) -> None:
    cliente = ClienteGui(app_reloj)
    cliente.pedir("GET", "/api/sesion")
    for _ in range(LIMITE_INICIO_USUARIO):
        intento = cliente.pedir(
            "POST",
            "/api/sesion/entrar",
            datos={"usuario": "cuenta_ausente", "contrasena": CONTRASENA_LARGA},
        )
        assert intento.estado == 401
    bloqueado = cliente.pedir(
        "POST",
        "/api/sesion/entrar",
        datos={"usuario": "cuenta_ausente", "contrasena": CONTRASENA_LARGA},
    )
    assert bloqueado.estado == 429
    assert bloqueado.codigo == "frecuencia"
    assert dict(bloqueado.cabeceras)["Retry-After"] == "60"
    # Otro nombre no hereda ese bloqueo.
    otro = cliente.pedir(
        "POST",
        "/api/sesion/entrar",
        datos={"usuario": ADMIN_USER, "contrasena": ADMIN_PASSWORD},
    )
    assert otro.estado == 200


def test_el_inicio_tiene_un_limite_total_frente_a_muchos_nombres(app_reloj: GuiApp) -> None:
    cliente = ClienteGui(app_reloj)
    cliente.pedir("GET", "/api/sesion")
    for indice in range(LIMITE_INICIO_TOTAL):
        intento = cliente.pedir(
            "POST",
            "/api/sesion/entrar",
            datos={"usuario": f"cuenta_{indice}", "contrasena": CONTRASENA_LARGA},
        )
        assert intento.estado == 401
    rechazado = cliente.pedir(
        "POST",
        "/api/sesion/entrar",
        datos={"usuario": "cuenta_final", "contrasena": CONTRASENA_LARGA},
    )
    assert rechazado.estado == 429


def test_un_nombre_inventado_no_se_audita(kernel_con_reloj: Kernel, app_reloj: GuiApp) -> None:
    cliente = ClienteGui(app_reloj)
    cliente.pedir("GET", "/api/sesion")
    for _ in range(LIMITE_INICIO_USUARIO + 1):
        cliente.pedir(
            "POST",
            "/api/sesion/entrar",
            datos={"usuario": "cuenta_ausente", "contrasena": CONTRASENA_LARGA},
        )
    assert _eventos_frecuencia(kernel_con_reloj) == []


def test_las_peticiones_normales_tienen_cuota_individual(
    app_reloj: GuiApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(gui_app, "LIMITE_USUARIO", 2)
    cliente = _entrar(app_reloj)
    assert cliente.pedir("GET", "/api/panel").estado == 200
    assert cliente.pedir("GET", "/api/panel").estado == 200
    assert cliente.pedir("GET", "/api/panel").estado == 429


def test_los_sondeos_tienen_su_propio_total_y_no_consumen_el_de_peticiones(
    app_reloj: GuiApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Antes los sondeos contaban en el total de peticiones. Ahora tienen un total propio: agotarlo
    # no bloquea la API, y la API no agota el total de sondeos.
    monkeypatch.setattr(gui_app, "LIMITE_SONDEO_USUARIO", 100)
    monkeypatch.setattr(gui_app, "LIMITE_SONDEO_TOTAL", 3)
    monkeypatch.setattr(gui_app, "LIMITE_TOTAL", 2)
    cliente = _entrar(app_reloj)
    sondeos = [cliente.pedir("GET", "/api/pruebas/trabajo").estado for _ in range(3)]
    assert all(estado != 429 for estado in sondeos)
    assert cliente.pedir("GET", "/api/pruebas/trabajo").estado == 429
    # El total de peticiones autenticadas sigue libre: la API responde.
    assert cliente.pedir("GET", "/api/panel").estado == 200


def test_un_sondeo_no_queda_bloqueado_por_una_cuota_individual_agotada(
    app_reloj: GuiApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(gui_app, "LIMITE_USUARIO", 1)
    cliente = _entrar(app_reloj)
    assert cliente.pedir("GET", "/api/panel").estado == 200
    assert cliente.pedir("GET", "/api/panel").estado == 429
    assert cliente.pedir("GET", "/api/pruebas/trabajo").estado != 429


def test_las_peticiones_anonimas_no_agotan_la_cuota_autenticada(
    app_reloj: GuiApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(gui_app, "LIMITE_ANONIMO_TOTAL", 2)
    cliente = _entrar(app_reloj)
    anonimo = ClienteGui(app_reloj)
    estados = [anonimo.pedir("GET", "/api/sesion").estado for _ in range(3)]
    assert 429 in estados
    # Un cliente sin sesión agotó su total; el autenticado sigue con su cuota completa.
    assert cliente.pedir("GET", "/api/panel").estado == 200


def test_los_ambitos_anonimo_y_sondeos_no_comparten_cuota(reloj: Reloj) -> None:
    limitador = LimitadorSolicitudes(reloj)
    assert limitador.admitir(AMBITO_ANONIMO, None, por_usuario=None, total=1) is None
    assert limitador.admitir(AMBITO_ANONIMO, None, por_usuario=None, total=1) is not None
    assert limitador.admitir(AMBITO_SONDEOS, "ana", por_usuario=1, total=1) is None
    assert limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=1) is None


def test_agotar_la_cuota_de_sondeo_no_agota_la_de_peticiones_del_mismo_usuario(
    reloj: Reloj,
) -> None:
    limitador = LimitadorSolicitudes(reloj)
    assert limitador.admitir(AMBITO_SONDEOS, "ana", por_usuario=1, total=100) is None
    assert limitador.admitir(AMBITO_SONDEOS, "ana", por_usuario=1, total=100) is not None
    assert limitador.admitir(AMBITO_PETICIONES, "ana", por_usuario=1, total=100) is None


def test_los_limites_de_los_ambitos_nuevos_son_los_aprobados() -> None:
    # Aprobados tras medir: anónimo 30; sondeos 480 por usuario y 1200 en total. Si cambian, debe
    # cambiar esta prueba con una nueva autorización y su justificación en docs/seguridad.md.
    assert LIMITE_ANONIMO_TOTAL == 30
    assert (LIMITE_SONDEO_USUARIO, LIMITE_SONDEO_TOTAL) == (480, 1200)
    # Un usuario con cuatro vistas de ejecución (4 x ~118/min) no llega a su cuota.
    assert 4 * 118 <= LIMITE_SONDEO_USUARIO
    assert LIMITE_SONDEO_USUARIO <= LIMITE_SONDEO_TOTAL


def test_el_primer_rechazo_de_una_cuenta_existente_se_audita_una_vez_por_ventana(
    kernel_con_reloj: Kernel,
    app_reloj: GuiApp,
    reloj: Reloj,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(gui_app, "LIMITE_USUARIO", 1)
    cliente = _entrar(app_reloj)
    assert cliente.pedir("GET", "/api/panel").estado == 200
    for _ in range(3):
        assert cliente.pedir("GET", "/api/panel").estado == 429
    eventos = _eventos_frecuencia(kernel_con_reloj)
    assert len(eventos) == 1
    assert eventos[0]["payload"] == {"scope": AMBITO_PETICIONES, "username": ADMIN_USER}
    # Pasada la ventana, un nuevo rechazo vuelve a auditarse una vez.
    reloj.avanzar(60)
    assert cliente.pedir("GET", "/api/panel").estado == 200
    assert cliente.pedir("GET", "/api/panel").estado == 429
    assert len(_eventos_frecuencia(kernel_con_reloj)) == 2


# --- Rechazos globales: constancia sin inundar la auditoría -----------------------------------


def test_el_rechazo_global_se_marca_como_primero_una_vez_por_ventana(reloj: Reloj) -> None:
    limitador = LimitadorSolicitudes(reloj)
    assert limitador.admitir(AMBITO_PETICIONES, None, por_usuario=None, total=1) is None
    reloj.avanzar(1)
    primero = limitador.admitir(AMBITO_PETICIONES, None, por_usuario=None, total=1)
    assert primero is not None
    assert primero.usuario is None
    assert primero.primero_en_ventana
    reloj.avanzar(29)
    segundo = limitador.admitir(AMBITO_PETICIONES, None, por_usuario=None, total=1)
    assert segundo is not None
    assert not segundo.primero_en_ventana
    # En t=61 la admitida en t=0 ya ha salido de la ventana: la petición pasa y satura de nuevo.
    reloj.avanzar(31)
    assert limitador.admitir(AMBITO_PETICIONES, None, por_usuario=None, total=1) is None
    reloj.avanzar(1)
    tercero = limitador.admitir(AMBITO_PETICIONES, None, por_usuario=None, total=1)
    assert tercero is not None
    # El primer aviso fue en t=1 y ya han pasado 61 s: vuelve a ser el primero de la ventana.
    assert tercero.primero_en_ventana


def test_el_tope_de_claves_se_marca_como_global_y_se_anota_una_vez(reloj: Reloj) -> None:
    limitador = LimitadorSolicitudes(reloj, max_claves=1)
    assert limitador.admitir(AMBITO_PETICIONES, None, por_usuario=None, total=100) is None
    primero = limitador.admitir(AMBITO_INICIO, None, por_usuario=None, total=100)
    assert primero is not None
    assert primero.usuario is None
    assert primero.primero_en_ventana
    segundo = limitador.admitir(AMBITO_INICIO, None, por_usuario=None, total=100)
    assert segundo is not None
    assert not segundo.primero_en_ventana


def test_el_limite_total_de_inicio_se_audita_una_vez_por_ventana(
    kernel_con_reloj: Kernel,
    app_reloj: GuiApp,
    reloj: Reloj,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(gui_app, "LIMITE_INICIO_TOTAL", 3)
    cliente = ClienteGui(app_reloj)
    cliente.pedir("GET", "/api/sesion")
    for indice in range(3):
        intento = cliente.pedir(
            "POST",
            "/api/sesion/entrar",
            datos={"usuario": f"cuenta_{indice}", "contrasena": CONTRASENA_LARGA},
        )
        assert intento.estado == 401
    for indice in range(3, 6):
        rechazado = cliente.pedir(
            "POST",
            "/api/sesion/entrar",
            datos={"usuario": f"cuenta_{indice}", "contrasena": CONTRASENA_LARGA},
        )
        assert rechazado.estado == 429
    eventos = _eventos_frecuencia(kernel_con_reloj)
    assert len(eventos) == 1
    # El rechazo global no identifica a nadie: username nulo.
    assert eventos[0]["payload"] == {"scope": AMBITO_INICIO, "username": None}
    # Pasada la ventana, la nueva saturación vuelve a auditarse una vez.
    reloj.avanzar(60)
    for indice in range(3):
        assert (
            cliente.pedir(
                "POST",
                "/api/sesion/entrar",
                datos={"usuario": f"nueva_{indice}", "contrasena": CONTRASENA_LARGA},
            ).estado
            == 401
        )
    assert (
        cliente.pedir(
            "POST",
            "/api/sesion/entrar",
            datos={"usuario": "nueva_final", "contrasena": CONTRASENA_LARGA},
        ).estado
        == 429
    )
    assert len(_eventos_frecuencia(kernel_con_reloj)) == 2


def test_el_limite_total_de_peticiones_se_audita_una_vez_por_ventana(
    kernel_con_reloj: Kernel,
    app_reloj: GuiApp,
    reloj: Reloj,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(gui_app, "LIMITE_USUARIO", 100)
    monkeypatch.setattr(gui_app, "LIMITE_TOTAL", 3)
    cliente = _entrar(app_reloj)
    estados = [cliente.pedir("GET", "/api/panel").estado for _ in range(5)]
    assert 429 in estados
    eventos = _eventos_frecuencia(kernel_con_reloj)
    assert len(eventos) == 1
    assert eventos[0]["payload"] == {"scope": AMBITO_PETICIONES, "username": None}
    reloj.avanzar(60)
    estados = [cliente.pedir("GET", "/api/panel").estado for _ in range(5)]
    assert 429 in estados
    assert len(_eventos_frecuencia(kernel_con_reloj)) == 2
