"""Prueba de navegador: la interfaz real en Chromium, recorrida página a página.

Comprueba que no hay excepciones, errores de consola ni infracciones de la política de contenido,
que el acceso y el cierre de sesión funcionan y que ninguna página se queda cargando.

Se omite si Playwright no está instalado o si no hay Chromium. Para guardar capturas, defina
NATXAJO_CAPTURAS con una carpeta existente.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from itertools import pairwise
from pathlib import Path

import pytest

from natxajo_auditor.core.exceptions import NatxajoError
from natxajo_auditor.interfaces.gui.server import GuiServer
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, install_administrator

sync_api = pytest.importorskip("playwright.sync_api")

PAGINAS = (
    "panel",
    "auditoria",
    "usuarios",
    "sesiones",
    "plugins",
    "modulos",
    "reportes",
    "eventos",
    "seguridad",
    "mantenimiento",
    "configuracion",
)


@contextmanager
def interfaz_en_hilo(raiz: Path, navegador: Callable[[str], bool] | None = None) -> Iterator[str]:
    """Arranca la plataforma y la interfaz en un hilo propio: el kernel y su SQLite se crean y
    se usan en ese hilo, como en la aplicación real."""
    estado: dict[str, object] = {}
    listo = threading.Event()

    def servir() -> None:
        kernel = Kernel(RuntimeContext(project_root=raiz), password_iterations=1_000)
        kernel.start()
        servidor: GuiServer | None = None
        try:
            install_administrator(kernel)
            servidor = GuiServer(0, kernel, navegador)
            estado["servidor"] = servidor
            estado["url"] = servidor.url
            listo.set()
            servidor.serve_forever(poll_interval=0.05)
        except (NatxajoError, OSError) as error:
            estado["error"] = error
            listo.set()
        finally:
            if servidor is not None:
                servidor.server_close()
            kernel.stop()

    hilo = threading.Thread(target=servir, daemon=True)
    hilo.start()
    listo.wait(60)
    if "error" in estado or "url" not in estado:
        pytest.fail(f"La interfaz no arrancó: {estado.get('error')}")
    try:
        yield str(estado["url"])
    finally:
        servidor = estado["servidor"]
        assert isinstance(servidor, GuiServer)
        servidor.shutdown()
        hilo.join(30)


def test_every_page_loads_without_errors_in_chromium(tmp_path: Path) -> None:
    capturas = os.environ.get("NATXAJO_CAPTURAS")
    with interfaz_en_hilo(tmp_path / "proyecto") as url, sync_api.sync_playwright() as navegador_pw:
        try:
            navegador = navegador_pw.chromium.launch()
        except sync_api.Error as error:  # Chromium no instalado o no lanzable aquí.
            pytest.skip(f"Chromium no disponible: {error}")
        problemas: list[str] = []
        try:
            pagina = navegador.new_page(viewport={"width": 1440, "height": 900})
            pagina.on("pageerror", lambda error: problemas.append(f"excepción: {error}"))
            pagina.on(
                "console",
                lambda mensaje: (
                    problemas.append(f"consola: {mensaje.text}")
                    if mensaje.type == "error"
                    else None
                ),
            )
            pagina.goto(url)
            pagina.wait_for_selector("#usuario")
            pagina.fill("#usuario", ADMIN_USER)
            pagina.fill("#contrasena", ADMIN_PASSWORD)
            pagina.click("button[type=submit]")
            pagina.wait_for_selector(".app", timeout=15_000)
            for indice, nombre in enumerate(PAGINAS):
                pagina.evaluate(f"location.hash = '#/{nombre}'")
                pagina.wait_for_selector("h1", timeout=15_000)
                pagina.wait_for_function(
                    "() => !document.querySelector('.esqueleto')", timeout=15_000
                )
                if capturas:
                    pagina.screenshot(path=str(Path(capturas) / f"{indice:02d}-{nombre}.png"))
            pagina.get_by_role("button", name="Cerrar sesión").click()
            pagina.wait_for_selector("#usuario", timeout=10_000)
        finally:
            navegador.close()
    assert problemas == [], "\n".join(problemas)


# --- Sondeos ante 429 y 401 -----------------------------------------------------------------
# Las respuestas de la API se simulan con rutas de Playwright: así se prueba cómo reacciona la
# vista, sin depender de un trabajo real ni de su duración.

ID_TRABAJO = "trabajo-simulado"
_TRABAJO_EN_CURSO = {
    "id": ID_TRABAJO,
    "estado": "en_curso",
    "run_id": None,
    "resultado": None,
    "error": None,
    "fase": None,
    "progreso": [],
    "puede_decidir": False,
    "cuerpo_completo": None,
}
_ACTIVOS = {
    "trabajos": [
        {"id": ID_TRABAJO, "tipo": "ejecucion", "estado": "en_curso", "fase": None, "run_id": None}
    ]
}
_SONDEO = re.compile(r".*/api/pruebas/trabajo\?.*")
_ACTIVOS_RUTA = re.compile(r".*/api/pruebas/trabajos/activos.*")


def _responder(ruta, estado: int, cuerpo: dict[str, object], cabeceras: dict[str, str]) -> None:
    ruta.fulfill(
        status=estado,
        headers=cabeceras,
        content_type="application/json",
        body=json.dumps(cuerpo),
    )


def _abrir_pruebas_con_sondeo(
    navegador,  # type: ignore[no-untyped-def]
    url: str,
    respuesta_sondeo: Callable[[object], None],
    respuesta_activos: Callable[[object], None] | None = None,
):
    """Entra como administrador, simula un trabajo activo y abre la vista de pruebas."""
    pagina = navegador.new_page(viewport={"width": 1440, "height": 900})
    listado = respuesta_activos or (lambda ruta: _responder(ruta, 200, _ACTIVOS, {}))
    pagina.route(_ACTIVOS_RUTA, listado)
    pagina.route(_SONDEO, respuesta_sondeo)
    pagina.goto(url)
    pagina.wait_for_selector("#usuario")
    pagina.fill("#usuario", ADMIN_USER)
    pagina.fill("#contrasena", ADMIN_PASSWORD)
    pagina.click("button[type=submit]")
    pagina.wait_for_selector(".app", timeout=15_000)
    pagina.evaluate("location.hash = '#/pruebas'")
    return pagina


def _con_navegador(prueba: Callable[[object, str], None], tmp_path: Path) -> None:
    with interfaz_en_hilo(tmp_path / "proyecto") as url, sync_api.sync_playwright() as pw:
        try:
            navegador = pw.chromium.launch()
        except sync_api.Error as error:
            pytest.skip(f"Chromium no disponible: {error}")
        try:
            prueba(navegador, url)
        finally:
            navegador.close()


def test_un_429_espera_retry_after_y_el_sondeo_se_reanuda(tmp_path: Path) -> None:
    marcas: list[float] = []

    def prueba(navegador: object, url: str) -> None:
        contador = {"n": 0}

        def responder(ruta: object) -> None:
            marcas.append(time.monotonic())
            contador["n"] += 1
            if contador["n"] <= 2:
                _responder(
                    ruta,
                    429,
                    {"error": {"codigo": "frecuencia", "mensaje": "Demasiadas solicitudes."}},
                    {"Retry-After": "1"},
                )
            else:
                _responder(ruta, 200, _TRABAJO_EN_CURSO, {})

        pagina = _abrir_pruebas_con_sondeo(navegador, url, responder)
        pagina.wait_for_timeout(6_000)
        pagina.close()

    _con_navegador(prueba, tmp_path)
    # Dos rechazos y luego la respuesta buena: el sondeo sigue sin ráfagas.
    assert len(marcas) >= 4
    intervalos = [b - a for a, b in pairwise(marcas)]
    assert min(intervalos) >= 0.9


def test_los_429_seguidos_se_acotan_y_no_hay_bucle(tmp_path: Path) -> None:
    marcas: list[float] = []

    def prueba(navegador: object, url: str) -> None:
        def siempre_429(ruta: object) -> None:
            marcas.append(time.monotonic())
            _responder(
                ruta,
                429,
                {"error": {"codigo": "frecuencia", "mensaje": "Demasiadas solicitudes."}},
                {"Retry-After": "1"},
            )

        pagina = _abrir_pruebas_con_sondeo(navegador, url, siempre_429)
        pagina.get_by_role("button", name="Reanudar seguimiento").wait_for(timeout=20_000)
        tras_parar = len(marcas)
        pagina.wait_for_timeout(3_000)
        # Tras agotar los reintentos no se sigue consultando por su cuenta.
        assert len(marcas) == tras_parar
        pagina.close()

    _con_navegador(prueba, tmp_path)
    # Una petición inicial y cinco reintentos como máximo.
    assert len(marcas) <= 6


def test_reanudar_con_doble_clic_no_duplica_el_sondeo(tmp_path: Path) -> None:
    # Carrera: dos reanudaciones seguidas no deben dejar dos bucles de sondeo activos. Dos bucles
    # harían peticiones a menos de un segundo de separación.
    rechazos: list[float] = []
    tras_reanudar: list[float] = []

    def prueba(navegador: object, url: str) -> None:
        def responder(ruta: object) -> None:
            if len(rechazos) < 6:
                rechazos.append(time.monotonic())
                _responder(
                    ruta,
                    429,
                    {"error": {"codigo": "frecuencia", "mensaje": "Demasiadas solicitudes."}},
                    {"Retry-After": "1"},
                )
            else:
                tras_reanudar.append(time.monotonic())
                _responder(ruta, 200, _TRABAJO_EN_CURSO, {})

        pagina = _abrir_pruebas_con_sondeo(navegador, url, responder)
        boton = pagina.get_by_role("button", name="Reanudar seguimiento")
        boton.wait_for(timeout=20_000)
        boton.dblclick()
        pagina.wait_for_timeout(4_000)
        pagina.close()

    _con_navegador(prueba, tmp_path)
    assert len(tras_reanudar) >= 3
    intervalos = [b - a for a, b in pairwise(tras_reanudar)]
    assert min(intervalos) >= 0.9


def test_un_401_detiene_el_sondeo_sin_reintentar(tmp_path: Path) -> None:
    marcas: list[float] = []

    def prueba(navegador: object, url: str) -> None:
        sesion = {"caducada": False}

        def sesion_caducada(ruta: object) -> None:
            marcas.append(time.monotonic())
            sesion["caducada"] = True
            _responder(
                ruta,
                401,
                {"error": {"codigo": "sesion", "mensaje": "La sesión ha caducado."}},
                {},
            )

        def activos_coherentes(ruta: object) -> None:
            # Con la sesión caducada, el listado también responde 401 (misma validación).
            if sesion["caducada"]:
                _responder(
                    ruta,
                    401,
                    {"error": {"codigo": "sesion", "mensaje": "La sesión ha caducado."}},
                    {},
                )
            else:
                _responder(ruta, 200, _ACTIVOS, {})

        pagina = _abrir_pruebas_con_sondeo(
            navegador, url, sesion_caducada, respuesta_activos=activos_coherentes
        )
        pagina.get_by_text("La sesión ha caducado").first.wait_for(timeout=15_000)
        tras_caducar = len(marcas)
        pagina.wait_for_timeout(4_000)
        assert len(marcas) == tras_caducar
        pagina.close()

    _con_navegador(prueba, tmp_path)
    assert len(marcas) >= 1
