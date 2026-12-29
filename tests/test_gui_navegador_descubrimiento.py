"""Registro de objetivos y descubrimiento de formularios en Chromium, contra el laboratorio local.

Cada prueba recorre la interfaz como lo haría una persona: inicia sesión, registra o lee un objetivo y
lee el resultado en pantalla. Comprueba además que la página no produce excepciones de JavaScript, que
ninguna respuesta HTTP inesperada (distinta de 401, 403 y 422, que la propia interfaz gestiona) aparece,
que la página no se desborda en un teléfono y que ningún valor sensible queda en el DOM.

Las capturas se guardan en la carpeta indicada en NATXAJO_CAPTURAS, si está definida, para revisarlas a
mano. Se omite si Chromium no está disponible: en ese caso no se da por aprobada.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

import pytest

from natxajo_auditor.kernel.context import RuntimeContext
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER
from tests.laboratorio_http import (
    CUENTAS_PRUEBA,
    LIMITES_PRUEBA,
    Escenario,
    LaboratorioHttp,
    escribir_configuracion,
)
from tests.test_gui_extremo_a_extremo import _accion_critica
from tests.test_gui_navegador import interfaz_en_hilo

sync_api = pytest.importorskip("playwright.sync_api")

AUTORIZACION = "Laboratorio local: propietario de prueba"
# Respuestas que la interfaz gestiona a propósito: pedir reautenticación (401, 403) y mostrar un
# error de validación (422). Cualquier otra respuesta de error es un fallo de la prueba.
RESPUESTAS_ESPERADAS = {401, 403, 422}
PANTALLAS = {"escritorio": (1280, 900), "movil": (390, 844)}


def _tabla_con_cabecera(pagina: sync_api.Page, cabecera: str) -> sync_api.Locator:
    """La tabla que tiene la cabecera indicada. El componente no escribe sus ids en el DOM."""
    return pagina.locator("table.tabla", has=pagina.locator("th", has_text=cabecera))


def _capturas(tmp_path: Path) -> Path:
    carpeta = Path(os.environ.get("NATXAJO_CAPTURAS", str(tmp_path)))
    carpeta.mkdir(parents=True, exist_ok=True)
    return carpeta


class Sesion:
    """Una página de Chromium con los registros de problemas que la prueba debe comprobar."""

    def __init__(self, navegador: sync_api.Browser, url: str, ancho_alto: tuple[int, int]) -> None:
        self.pagina = navegador.new_page(viewport={"width": ancho_alto[0], "height": ancho_alto[1]})
        self.excepciones: list[str] = []
        self.consola: list[str] = []
        self.respuestas: list[int] = []
        self.peticiones_fallidas: list[str] = []
        self.pagina.on("pageerror", lambda error: self.excepciones.append(str(error)))
        self.pagina.on("console", self._consola)
        self.pagina.on("response", self._respuesta)
        self.url = url

    def _respuesta(self, respuesta: sync_api.Response) -> None:
        if respuesta.status >= 400:
            self.respuestas.append(respuesta.status)
            try:
                cuerpo = respuesta.text()[:300]
            except sync_api.Error:
                cuerpo = ""
            self.peticiones_fallidas.append(
                f"{respuesta.request.method} {respuesta.url} -> {respuesta.status} {cuerpo}"
            )

    def _consola(self, mensaje: sync_api.ConsoleMessage) -> None:
        if mensaje.type != "error":
            return
        # El navegador registra cada respuesta de error como «Failed to load resource». El código de
        # esa respuesta ya se revisa en `respuestas`, así que aquí no se cuenta dos veces.
        if not mensaje.text.startswith("Failed to load resource"):
            self.consola.append(mensaje.text)

    def entrar(self) -> None:
        pagina = self.pagina
        pagina.goto(self.url)
        pagina.wait_for_selector("#usuario")
        pagina.fill("#usuario", ADMIN_USER)
        pagina.fill("#contrasena", ADMIN_PASSWORD)
        pagina.click("button[type=submit]")
        pagina.wait_for_selector(".app", timeout=15_000)
        pagina.evaluate("location.hash = '#/pruebas'")
        pagina.wait_for_selector("#objetivo-origen", timeout=15_000)

    def sin_desbordamiento(self) -> bool:
        return bool(
            self.pagina.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
        )

    def comprobar_sin_problemas(self) -> None:
        assert self.excepciones == [], f"excepciones de JavaScript: {self.excepciones}"
        assert self.consola == [], f"errores de consola: {self.consola}"
        inesperadas = sorted({s for s in self.respuestas if s not in RESPUESTAS_ESPERADAS})
        assert inesperadas == [], f"respuestas de error inesperadas: {inesperadas}"


@pytest.fixture
def interfaz(tmp_path: Path) -> Callable[..., object]:
    """Arranca la interfaz real sobre una plataforma temporal y devuelve su URL."""
    raiz = tmp_path / "proyecto"
    escribir_configuracion(
        RuntimeContext(project_root=raiz).config_dir,
        formularios={"version": 1, "formularios": []},
        cuentas=CUENTAS_PRUEBA,
        limites=LIMITES_PRUEBA,
    )
    return lambda: interfaz_en_hilo(raiz)


def _registrar_desde_la_interfaz(
    sesion: Sesion, origen: str, autorizacion: str, *, esperar_lista: bool = False
) -> None:
    pagina = sesion.pagina
    pagina.locator("#objetivo-origen").fill(origen)
    pagina.locator("#objetivo-autorizacion").fill(autorizacion)
    _accion_critica(
        pagina,
        pagina.get_by_role("button", name="Registrar (crítica)", exact=True),
        "Registrar",
    )
    if not esperar_lista:
        return
    # Un registro correcto vuelve a pintar la página, y el pintado sustituye los campos escritos
    # (p. ej. el de descubrimiento). Se espera a que el objetivo aparezca en el formulario de gestión.
    try:
        pagina.locator("#objetivo-gestion option", has_text=origen).wait_for(
            state="attached", timeout=15_000
        )
    except sync_api.TimeoutError as error:
        raise AssertionError(
            "el objetivo no aparece en la lista después de registrarlo; "
            f"avisos: {pagina.locator('#avisos').inner_text()!r}; "
            f"excepciones: {sesion.excepciones}; consola: {sesion.consola}; "
            f"peticiones fallidas: {sesion.peticiones_fallidas}"
        ) from error


def test_la_pagina_carga_sin_errores_y_registra_un_objetivo_autorizado(
    tmp_path: Path, interfaz: Callable[..., object]
) -> None:
    capturas = _capturas(tmp_path)
    with (
        interfaz() as url,  # type: ignore[operator]
        sync_api.sync_playwright() as pw,
    ):
        try:
            navegador = pw.chromium.launch()
        except sync_api.Error as error:
            pytest.skip(f"Chromium no disponible: {error}")
        try:
            with LaboratorioHttp() as lab:
                escritorio = Sesion(navegador, url, PANTALLAS["escritorio"])
                escritorio.entrar()
                pagina = escritorio.pagina
                assert pagina.locator("#descubrir-url").count() == 1, (
                    "el panel de descubrimiento debe estar en la página de formularios"
                )
                pagina.screenshot(path=str(capturas / "01-escritorio-pruebas.png"), full_page=True)
                assert escritorio.sin_desbordamiento(), "la página se desborda en escritorio"

                # Error de interacción: una autorización demasiado corta se muestra y no se registra.
                _registrar_desde_la_interfaz(escritorio, lab.origen, "corta")
                pagina.get_by_text("No se pudo registrar el objetivo").wait_for(timeout=15_000)
                assert pagina.get_by_text("entre 10 y 300 caracteres").count() >= 1
                pagina.screenshot(path=str(capturas / "02-autorizacion-corta.png"), full_page=True)
                assert "Aún no hay objetivos registrados." in pagina.content()

                # Registro correcto: aparece en la tabla de objetivos.
                _registrar_desde_la_interfaz(escritorio, lab.origen, AUTORIZACION)
                pagina.get_by_text("Objetivo registrado").wait_for(timeout=15_000)
                tabla = _tabla_con_cabecera(pagina, "Registrado")
                tabla.get_by_text(lab.origen).first.wait_for(timeout=15_000)
                pagina.screenshot(path=str(capturas / "03-objetivo-registrado.png"), full_page=True)
                escritorio.comprobar_sin_problemas()
                escritorio.pagina.close()

                movil = Sesion(navegador, url, PANTALLAS["movil"])
                movil.entrar()
                movil.pagina.screenshot(path=str(capturas / "04-movil-pruebas.png"), full_page=True)
                assert movil.sin_desbordamiento(), "la página se desborda en un teléfono"
                movil.comprobar_sin_problemas()
        finally:
            navegador.close()


def test_el_panel_describe_el_formulario_sin_mostrar_valores_ni_secretos(
    tmp_path: Path, interfaz: Callable[..., object]
) -> None:
    capturas = _capturas(tmp_path)
    escenario = Escenario(cabeceras_seguridad=True, cookie_en_login=True)
    with (
        interfaz() as url,  # type: ignore[operator]
        LaboratorioHttp(escenario) as lab,
        sync_api.sync_playwright() as pw,
    ):
        try:
            navegador = pw.chromium.launch()
        except sync_api.Error as error:
            pytest.skip(f"Chromium no disponible: {error}")
        try:
            sesion = Sesion(navegador, url, PANTALLAS["escritorio"])
            sesion.entrar()
            pagina = sesion.pagina
            _registrar_desde_la_interfaz(sesion, lab.origen, AUTORIZACION, esperar_lista=True)
            pagina.get_by_text("Objetivo registrado").wait_for(timeout=15_000)

            pagina.locator("#descubrir-url").fill(f"{lab.origen}/login")
            _accion_critica(
                pagina,
                pagina.get_by_role("button", name="Leer página (crítica)", exact=True),
                "Leer página",
            )
            resultado = _tabla_con_cabecera(pagina, "Utilizable")
            resultado.wait_for(timeout=15_000)
            texto = resultado.inner_text()

            assert "POST" in texto
            assert "csrf_token" in texto and "oculto, sin valor mostrado" in texto
            assert "sugerido: contrasena" in texto and "sugerido: identidad" in texto
            assert "sugerido: csrf" in texto
            # Los campos ocultos no se pintan como controles: el valor del token no llega al navegador.
            assert resultado.locator("input").count() == 0
            # Cabeceras y cookies: nombres y atributos sí; el valor de la cookie no.
            visible = pagina.locator("body").inner_text()
            # Los nombres de cabecera llegan en minúsculas, tal como los expone el servicio.
            assert "content-security-policy" in visible
            assert "preferencias (HttpOnly, sin Secure, SameSite=Lax)" in visible
            assert "SECRETO-DE-COOKIE" not in pagina.content()
            assert lab.campos_recibidos == [], "leer una página no envía credenciales"

            pagina.locator("#descubrir-url").scroll_into_view_if_needed()
            pagina.screenshot(path=str(capturas / "05-descubrimiento-correcto.png"), full_page=True)
            assert sesion.sin_desbordamiento(), "el panel desborda la página en escritorio"
            sesion.comprobar_sin_problemas()
        finally:
            navegador.close()


def test_el_panel_explica_los_errores_y_los_desafios_sin_enviar_nada(
    tmp_path: Path, interfaz: Callable[..., object]
) -> None:
    capturas = _capturas(tmp_path)
    with (
        interfaz() as url,  # type: ignore[operator]
        LaboratorioHttp(Escenario(widget_en_pagina=True)) as lab,
        sync_api.sync_playwright() as pw,
    ):
        try:
            navegador = pw.chromium.launch()
        except sync_api.Error as error:
            pytest.skip(f"Chromium no disponible: {error}")
        try:
            sesion = Sesion(navegador, url, PANTALLAS["escritorio"])
            sesion.entrar()
            pagina = sesion.pagina

            # Sin formularios ni dirección no hay nada que enviar: se avisa sin pedir confirmación.
            assert pagina.get_by_role("button", name="Validar", exact=True).is_disabled()
            assert pagina.get_by_role("button", name="Abrir editor", exact=True).is_disabled()
            pagina.get_by_role("button", name="Leer página (crítica)", exact=True).click()
            pagina.get_by_text("Escriba la dirección de la página").wait_for(timeout=15_000)
            pagina.get_by_role("button", name="Registrar (crítica)", exact=True).click()
            pagina.get_by_text("Escriba la dirección del objetivo").wait_for(timeout=15_000)
            assert pagina.get_by_role("dialog").count() == 0

            # Página de un origen que no está registrado: se rechaza sin ninguna petición al objetivo.
            pagina.locator("#descubrir-url").fill(f"{lab.origen}/login")
            _accion_critica(
                pagina,
                pagina.get_by_role("button", name="Leer página (crítica)", exact=True),
                "Leer página",
            )
            pagina.get_by_text(
                f"no está registrado como permitido: registre antes {lab.origen} "
            ).wait_for(timeout=15_000)
            assert lab.peticiones == 0
            pagina.screenshot(path=str(capturas / "06-origen-no-registrado.png"), full_page=True)

            # Con consulta en la URL: se pide la página sin parámetros.
            pagina.locator("#descubrir-url").fill(f"{lab.origen}/login?x=1")
            _accion_critica(
                pagina,
                pagina.get_by_role("button", name="Leer página (crítica)", exact=True),
                "Leer página",
            )
            pagina.get_by_text("sin consulta ni fragmento").wait_for(timeout=15_000)
            assert lab.peticiones == 0

            # Objetivo registrado y página con widget de verificación: el panel lo informa y no
            # se envía ninguna credencial.
            _registrar_desde_la_interfaz(sesion, lab.origen, AUTORIZACION, esperar_lista=True)
            pagina.get_by_text("Objetivo registrado").wait_for(timeout=15_000)
            pagina.locator("#descubrir-url").fill(f"{lab.origen}/login")
            _accion_critica(
                pagina,
                pagina.get_by_role("button", name="Leer página (crítica)", exact=True),
                "Leer página",
            )
            pagina.get_by_text("Verificación humana detectada").wait_for(timeout=15_000)
            assert "reCAPTCHA" in pagina.locator("#descubrir-url").evaluate(
                "el => el.closest('.columna').innerText"
            )
            assert lab.campos_recibidos == []
            pagina.screenshot(path=str(capturas / "07-desafio-detectado.png"), full_page=True)
            sesion.comprobar_sin_problemas()
        finally:
            navegador.close()
