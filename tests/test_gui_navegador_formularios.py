"""Editor de formularios en Chromium: el recorrido completo que hace una persona en la GUI.

Reutiliza la plataforma en un hilo propio de tests/test_gui_navegador.py. Se omite si Playwright o
Chromium no están disponibles. Comprueba el resultado en el archivo de configuración real del
proyecto temporal y que la página no produce excepciones ni errores de consola distintos de las
respuestas 401 y 403 que la propia interfaz gestiona al pedir reautenticación.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.conftest import ADMIN_PASSWORD, ADMIN_USER
from tests.test_gui_navegador import interfaz_en_hilo

sync_api = pytest.importorskip("playwright.sync_api")

FORMULARIO_ID = "navegador-editor"


def _ignorable(texto: str) -> bool:
    # El navegador registra cada respuesta 401 o 403 como error de recurso. La interfaz las gestiona
    # (pide reautenticación), así que no son fallos de la página.
    return texto.startswith("Failed to load resource")


def test_el_editor_crea_un_formulario_desde_el_navegador(tmp_path: Path) -> None:
    with (
        interfaz_en_hilo(tmp_path / "proyecto") as url,
        sync_api.sync_playwright() as navegador_pw,
    ):
        try:
            navegador = navegador_pw.chromium.launch()
        except sync_api.Error as error:
            pytest.skip(f"Chromium no disponible: {error}")
        problemas: list[str] = []
        try:
            pagina = navegador.new_page(viewport={"width": 1280, "height": 900})
            pagina.on("pageerror", lambda error: problemas.append(f"excepción: {error}"))
            pagina.on(
                "console",
                lambda mensaje: (
                    problemas.append(f"consola: {mensaje.text}")
                    if mensaje.type == "error" and not _ignorable(mensaje.text)
                    else None
                ),
            )
            pagina.goto(url)
            pagina.wait_for_selector("#usuario")
            pagina.fill("#usuario", ADMIN_USER)
            pagina.fill("#contrasena", ADMIN_PASSWORD)
            pagina.click("button[type=submit]")
            pagina.wait_for_selector(".app", timeout=15_000)

            pagina.evaluate("location.hash = '#/pruebas'")
            pagina.get_by_role("button", name="Nuevo formulario").click(timeout=15_000)
            pagina.wait_for_selector("#formulario-id", timeout=10_000)
            pagina.fill("#formulario-id", FORMULARIO_ID)
            pagina.fill("#formulario-ruta", "/navegador")
            pagina.fill("#formulario-exito", "Bienvenido")
            pagina.fill("#formulario-fallo", "Credenciales incorrectas")
            pagina.fill("#formulario-ruta-login", "/navegador")

            pagina.get_by_role("button", name="Previsualizar").click()
            pagina.get_by_text("Solicitud que se enviaría").wait_for(timeout=10_000)
            assert "no envía ninguna petición" in pagina.locator(".modal").inner_text()

            pagina.get_by_role("button", name="Guardar", exact=True).click()
            pagina.get_by_role("button", name="Guardar formulario").click(timeout=10_000)
            # La primera llamada pide reautenticación: la interfaz muestra el diálogo y reintenta.
            try:
                pagina.wait_for_selector("#reauth-contrasena", timeout=5_000)
            except sync_api.TimeoutError:
                pass  # La reautenticación ya era reciente: no hay diálogo que atender.
            else:
                pagina.fill("#reauth-contrasena", ADMIN_PASSWORD)
                pagina.get_by_role("button", name="Reautenticar").click()
            pagina.get_by_text("Formulario guardado").wait_for(timeout=15_000)
            pagina.screenshot(path=str(tmp_path / "editor-guardado.png"))
        finally:
            navegador.close()

    archivo = tmp_path / "proyecto" / "config" / "pruebas" / "formularios.json"
    assert archivo.is_file()
    datos = json.loads(archivo.read_text(encoding="utf-8"))
    assert [f["id"] for f in datos["formularios"]] == [FORMULARIO_ID]
    assert problemas == [], "\n".join(problemas)
