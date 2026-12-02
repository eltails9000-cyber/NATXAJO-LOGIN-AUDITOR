"""Campos personalizados en Chromium: el recorrido completo de una persona en la GUI.

Crea un formulario con campos (numéricos, de selección y con etiquetas HTML), prueba la validación de
nombres repetidos, reordena, duplica, desactiva, elimina con confirmación, previsualiza y guarda. Comprueba
el archivo real del proyecto y que ninguna etiqueta con HTML se ejecuta. Se omite si Chromium no está.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.conftest import ADMIN_PASSWORD, ADMIN_USER
from tests.test_gui_navegador import interfaz_en_hilo

sync_api = pytest.importorskip("playwright.sync_api")

FORMULARIO_ID = "navegador-campos"
ETIQUETA_HTML = '<img src=x onerror="window.__ejecutado=1">Edad <b>sin marcado</b>'


def _ignorable(texto: str) -> bool:
    return texto.startswith("Failed to load resource")


def _campo_numero(
    pagina: sync_api.Page, nombre: str, etiqueta: str, minimo: str, maximo: str
) -> None:
    pagina.get_by_role("button", name="Añadir campo", exact=True).click()
    pagina.wait_for_selector("#formulario-campo-editor", timeout=5_000)
    pagina.fill("#campo-nombre", nombre)
    pagina.fill("#campo-etiqueta", etiqueta)
    pagina.select_option("#campo-tipo", "numero")
    pagina.check("#campo-obligatorio")
    pagina.fill("#campo-minimo", minimo)
    pagina.fill("#campo-maximo", maximo)
    pagina.get_by_role("button", name="Aceptar campo").click()


def test_el_editor_administra_campos_personalizados_de_extremo_a_extremo(tmp_path: Path) -> None:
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

            # 1) Un campo numérico con una etiqueta que intenta ejecutar código: se muestra como texto.
            _campo_numero(pagina, "edad", ETIQUETA_HTML, "18", "99")
            fila = pagina.locator("#formulario-campos [role=listitem]").first
            fila.wait_for(timeout=5_000)
            assert "sin marcado" in fila.inner_text()
            assert pagina.locator("#formulario-campos b").count() == 0
            assert pagina.locator("#formulario-campos img").count() == 0
            assert pagina.evaluate("window.__ejecutado === undefined")

            # 2) Un nombre repetido se rechaza en la propia interfaz, con el motivo concreto.
            _campo_numero(pagina, "edad", "Otra edad", "1", "2")
            alerta = pagina.locator("#formulario-campo-editor [role=alert]").first
            alerta.wait_for(timeout=5_000)
            assert "Ya hay otro campo con el nombre «edad»" in alerta.inner_text()
            pagina.locator("#formulario-campo-editor").get_by_role(
                "button", name="Cancelar"
            ).click()

            # 3) Una selección con dos opciones.
            pagina.get_by_role("button", name="Añadir campo", exact=True).click()
            pagina.fill("#campo-nombre", "ciudad")
            pagina.fill("#campo-etiqueta", "Ciudad")
            pagina.select_option("#campo-tipo", "seleccion")
            pagina.get_by_role("button", name="Añadir opción").click()
            pagina.get_by_role("button", name="Añadir opción").click()
            filas_opcion = pagina.locator("#campo-opciones > div")
            filas_opcion.nth(0).locator("input").nth(0).fill("a")
            filas_opcion.nth(0).locator("input").nth(1).fill("Ciudad A")
            filas_opcion.nth(1).locator("input").nth(0).fill("a")
            filas_opcion.nth(1).locator("input").nth(1).fill("Ciudad A repetida")
            pagina.get_by_role("button", name="Aceptar campo").click()
            alerta.wait_for(timeout=5_000)
            assert "Hay opciones con el mismo valor." in alerta.inner_text()
            filas_opcion.nth(1).locator("input").nth(0).fill("b")
            filas_opcion.nth(1).locator("input").nth(1).fill("Ciudad B")
            pagina.get_by_role("button", name="Aceptar campo").click()
            pagina.locator("#formulario-campos [role=listitem]").nth(1).wait_for(timeout=5_000)

            # 4) Reordenar: la selección sube a la primera posición.
            pagina.get_by_role("button", name="Subir Ciudad").click()
            pagina.wait_for_timeout(100)
            primera = pagina.locator("#formulario-campos [role=listitem]").first.inner_text()
            assert primera.startswith("1. Ciudad")

            # 5) Duplicar, desactivar y eliminar con confirmación.
            pagina.get_by_role("button", name="Duplicar Ciudad").click()
            assert pagina.locator("#formulario-campos [role=listitem]").count() == 3
            assert "ciudad_copia" in pagina.locator("#formulario-campos").inner_text()
            pagina.get_by_role("button", name="Desactivar Ciudad (copia)").click()
            assert "Inactivo" in pagina.locator("#formulario-campos").inner_text()
            pagina.get_by_role("button", name="Eliminar Ciudad (copia)").click()
            pagina.get_by_role("button", name="Eliminar campo").click()
            pagina.wait_for_timeout(150)
            assert pagina.locator("#formulario-campos [role=listitem]").count() == 2

            # 6) La previsualización muestra la línea base: la edad válida que se enviaría.
            pagina.get_by_role("button", name="Previsualizar").click()
            pagina.get_by_text("Solicitud que se enviaría").wait_for(timeout=10_000)
            vista = pagina.locator(".modal").inner_text()
            assert '"edad": "18"' in vista
            assert "no envía ninguna petición" in vista

            # 7) Guardar: confirmación y, si hace falta, reautenticación.
            pagina.get_by_role("button", name="Guardar", exact=True).click()
            pagina.get_by_role("button", name="Guardar formulario").click(timeout=10_000)
            try:
                pagina.wait_for_selector("#reauth-contrasena", timeout=5_000)
            except sync_api.TimeoutError:
                pass
            else:
                pagina.fill("#reauth-contrasena", ADMIN_PASSWORD)
                pagina.get_by_role("button", name="Reautenticar").click()
            pagina.get_by_text("Formulario guardado").wait_for(timeout=15_000)
        finally:
            navegador.close()

    archivo = tmp_path / "proyecto" / "config" / "pruebas" / "formularios.json"
    datos = json.loads(archivo.read_text(encoding="utf-8"))
    assert datos["version"] == 2
    formulario = datos["formularios"][0]
    nombres = [c["nombre"] for c in formulario["campos_personalizados"]]
    assert nombres == ["ciudad", "edad"]
    assert formulario["campos_personalizados"][1]["etiqueta"] == ETIQUETA_HTML
    assert formulario["campos_personalizados"][0]["opciones"] == [
        {"valor": "a", "etiqueta": "Ciudad A"},
        {"valor": "b", "etiqueta": "Ciudad B"},
    ]
    assert problemas == [], "\n".join(problemas)
