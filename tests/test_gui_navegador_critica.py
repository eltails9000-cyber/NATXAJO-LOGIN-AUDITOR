"""Prueba de navegador: una operación crítica no se envía dos veces por un segundo clic en curso.

El modal de confirmación se cierra al confirmar, antes de la petición, y el botón de origen sigue
activo. Un segundo clic mientras la primera petición espera respuesta no debe enviar otra.

La primera petición se retiene en el navegador (no llega al servidor) hasta que la prueba la contesta,
así que el solapamiento es determinista. Se omite si Playwright o Chromium no están disponibles.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from tests.conftest import ADMIN_PASSWORD, ADMIN_USER
from tests.test_gui_navegador import _con_navegador

RUTA_LIMPIEZA = "**/api/acciones/mantenimiento/limpiar"


def test_segundo_clic_durante_una_limpieza_critica_no_envia_otra(tmp_path: Path) -> None:
    retenidas: list[Any] = []

    def prueba(navegador: object, url: str) -> None:
        pagina: Any = navegador.new_page(viewport={"width": 1440, "height": 900})  # type: ignore[attr-defined]
        pagina.route(RUTA_LIMPIEZA, lambda ruta: retenidas.append(ruta))
        pagina.goto(url)
        pagina.wait_for_selector("#usuario")
        pagina.fill("#usuario", ADMIN_USER)
        pagina.fill("#contrasena", ADMIN_PASSWORD)
        pagina.click("button[type=submit]")
        pagina.wait_for_selector(".app", timeout=15_000)
        pagina.evaluate("location.hash = '#/mantenimiento'")

        boton = pagina.get_by_role("button", name="Aplicar limpieza (crítica)")
        boton.wait_for(timeout=15_000)
        boton.click()
        pagina.get_by_role("button", name="Limpiar", exact=True).click()

        # Primera petición en curso: se espera a que llegue al navegador y no se contesta.
        limite = time.monotonic() + 10
        while not retenidas and time.monotonic() < limite:
            pagina.wait_for_timeout(100)
        assert len(retenidas) == 1

        # Segundo clic mientras la primera sigue pendiente. Si la interfaz abre otra confirmación,
        # se confirma: así el defecto, si existiera, enviaría una segunda petición.
        boton.click()
        pagina.wait_for_timeout(500)
        confirmar = pagina.get_by_role("button", name="Limpiar", exact=True)
        if confirmar.count() > 0:
            confirmar.first.click()
        pagina.wait_for_timeout(800)

        assert len(retenidas) == 1, "una operación crítica en curso no debe enviar otra"

        # Se contesta la primera para que la página termine limpiamente.
        retenidas[0].fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps({"eliminados": 0, "fallidos": 0}),
        )
        pagina.wait_for_timeout(300)
        pagina.close()

    _con_navegador(prueba, tmp_path)
