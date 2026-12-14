"""Panel «Petición HTTP interactiva» en Chromium, contra el servidor de laboratorio.

El navegador del sistema se sustituye por un registro: la prueba nunca abre una ventana real. Solo se usan
cuentas y valores sintéticos. Se omite si Chromium no está disponible, y en ese caso no se da por aprobada.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.pruebas.cliente import TIPO_JSON
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER
from tests.laboratorio_http import (
    CUENTAS_PRUEBA,
    LIMITES_PRUEBA,
    LaboratorioHttp,
    escribir_configuracion,
)
from tests.test_gui_extremo_a_extremo import _accion_critica
from tests.test_gui_navegador import interfaz_en_hilo

sync_api = pytest.importorskip("playwright.sync_api")

SECRETO = "MARCADOR-SENSIBLE-gui-9b2c-SINTETICO"
REDACCION = "[redactado]"


def test_el_panel_confirma_antes_del_post_y_muestra_la_respuesta_redactada(tmp_path: Path) -> None:
    raiz = tmp_path / "proyecto"
    escribir_configuracion(
        RuntimeContext(project_root=raiz).config_dir,
        formularios={"version": 1, "formularios": []},
        cuentas=CUENTAS_PRUEBA,
        limites=LIMITES_PRUEBA,
    )
    abiertas: list[str] = []

    with (
        LaboratorioHttp() as lab,
        interfaz_en_hilo(raiz, navegador=lambda url: abiertas.append(url) or True) as url,
        sync_api.sync_playwright() as pw,
    ):
        try:
            navegador = pw.chromium.launch()
        except sync_api.Error as error:
            pytest.skip(f"Chromium no disponible: {error}")
        errores_de_recurso: list[str] = []
        respuestas_error: list[tuple[int, str | None]] = []
        problemas: list[str] = []
        try:
            pagina = navegador.new_page(viewport={"width": 1280, "height": 900})
            pagina.on("pageerror", lambda error: problemas.append(f"excepción: {error}"))

            def registrar_respuesta(respuesta: sync_api.Response) -> None:
                if respuesta.status < 400:
                    return
                codigo = None
                try:
                    cuerpo = respuesta.json()
                    if isinstance(cuerpo, dict) and isinstance(cuerpo.get("error"), dict):
                        valor = cuerpo["error"].get("codigo")
                        codigo = valor if isinstance(valor, str) else None
                except ValueError:
                    codigo = None
                respuestas_error.append((respuesta.status, codigo))

            pagina.on("response", registrar_respuesta)
            pagina.on(
                "console",
                lambda m: (
                    errores_de_recurso.append(m.text)
                    if m.type == "error" and m.text.startswith("Failed to load resource")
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

            # Objetivo registrado desde la interfaz, como en la prueba de extremo a extremo.
            pagina.locator("#objetivo-origen").fill(lab.origen)
            pagina.locator("#objetivo-autorizacion").fill(
                "Laboratorio local: propietario de prueba"
            )
            _accion_critica(
                pagina,
                pagina.get_by_role("button", name="Registrar (crítica)", exact=True),
                "Registrar",
            )
            pagina.get_by_text("Objetivo registrado").wait_for(timeout=15_000)

            # Primera petición: se confirma. Los campos por defecto son «usuario» y «clave» (sensible).
            pagina.locator("#interactiva-objetivo").fill(lab.origen)
            pagina.locator("#interactiva-ruta").fill("/eco")
            pagina.locator("#interactiva-tipo").select_option(TIPO_JSON)
            pagina.locator("#interactiva-campos input[name=campo-valor]").nth(1).fill(SECRETO)
            _accion_critica(
                pagina,
                pagina.get_by_role("button", name="Iniciar petición (crítica)", exact=True),
                "Iniciar",
            )

            confirmar = pagina.get_by_role("button", name="Confirmar y enviar POST", exact=True)
            confirmar.wait_for(timeout=20_000)
            # El valor sensible ya no está escrito en la pantalla: el servidor lo conserva para el envío.
            assert (
                pagina.locator("#interactiva-campos input[name=campo-valor]").nth(1).input_value()
                == ""
            )
            assert abiertas == [lab.origen + "/eco"], (
                "el navegador debe solicitarse con la dirección del endpoint"
            )
            assert lab.cuerpos_recibidos == [], "antes de confirmar no debe haber ningún POST"
            confirmacion = pagina.locator("#interactiva-estado").inner_text()
            assert (
                "Comprueba el navegador y confirma que deseas enviar la petición al servidor de laboratorio."
                in confirmacion
            )
            assert "Método: POST" in confirmacion and "Endpoint: /eco" in confirmacion
            assert SECRETO not in pagina.content()
            confirmar.click()

            pagina.get_by_text("Código HTTP").first.wait_for(timeout=20_000)
            vista = pagina.locator("#interactiva-estado").inner_text()
            assert "200" in vista
            assert REDACCION in vista, "el valor sensible debe aparecer redactado en la respuesta"
            assert SECRETO not in pagina.content()
            tipo, crudo = lab.cuerpos_recibidos[-1]
            assert tipo == TIPO_JSON and SECRETO in crudo, (
                "el laboratorio sí recibió el valor en el cuerpo"
            )

            # Segunda petición: se cancela. No debe llegar ningún POST nuevo.
            antes = len(lab.cuerpos_recibidos)
            _accion_critica(
                pagina,
                pagina.get_by_role("button", name="Iniciar petición (crítica)", exact=True),
                "Iniciar",
            )
            pagina.get_by_role("button", name="Cancelar", exact=True).first.wait_for(timeout=20_000)
            pagina.get_by_role("button", name="Cancelar", exact=True).first.click()
            pagina.get_by_text("Petición cancelada sin enviar").wait_for(timeout=20_000)
            assert len(lab.cuerpos_recibidos) == antes, "cancelar no debe enviar ningún POST"

            # Solo se aceptan los 403 de reautenticación, y cada uno debe tener su registro en consola.
            inesperadas = [r for r in respuestas_error if r != (403, "reautenticacion_requerida")]
            assert inesperadas == [], f"respuestas de error inesperadas: {inesperadas}"
            # Tercera petición a un endpoint que responde HTML: se muestra como texto, sin ejecutarlo.
            pagina.locator("#interactiva-ruta").fill("/html")
            _accion_critica(
                pagina,
                pagina.get_by_role("button", name="Iniciar petición (crítica)", exact=True),
                "Iniciar",
            )
            pagina.get_by_role("button", name="Confirmar y enviar POST", exact=True).wait_for(
                timeout=20_000
            )
            pagina.get_by_role("button", name="Confirmar y enviar POST", exact=True).click()
            pagina.get_by_text("Contenido recibido").wait_for(timeout=20_000)
            recibido = pagina.locator("pre.respuesta-http").first.inner_text()
            assert "<script>alert('sintetico')</script>" in recibido
            assert pagina.locator("pre.respuesta-http script").count() == 0
            assert "POST /html" in pagina.locator("#interactiva-estado").inner_text()

        finally:
            navegador.close()
