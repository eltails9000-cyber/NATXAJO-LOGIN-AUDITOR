"""Recorrido completo en Chromium: editor de campos → guardado → objetivo → ejecución → resultados en pantalla.

Todo ocurre contra el servidor de laboratorio de este repositorio, con cuentas sintéticas. El formulario
se crea y se guarda desde la interfaz, el motor lo carga del archivo, ejecuta la suite completa y la pantalla
muestra los resultados. Se omite si Chromium no está disponible; en ese caso no se da por aprobada.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from natxajo_auditor.kernel.context import RuntimeContext
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER
from tests.laboratorio_http import (
    CLAVE_A,
    CUENTAS_PRUEBA,
    LIMITES_PRUEBA,
    LaboratorioHttp,
    entorno_de_prueba,
    escribir_configuracion,
)
from tests.test_gui_navegador import interfaz_en_hilo

sync_api = pytest.importorskip("playwright.sync_api")

FORMULARIO = "extremo-a-extremo"
# Un formulario con un campo numérico obligatorio produce siete casos: formulario-valido y seis del campo
# (obligatorio ausente, obligatorio vacío, valor válido, cero, tipo incorrecto y fuera de límites).
CASOS_ESPERADOS = 7
# Valores de «edad» que debe recibir el laboratorio. El caso «obligatorio ausente» no envía el campo.
EDADES_ENVIADAS = {"", "18", "0", "no-numero", "100"}
# Resultado esperado de cada caso, identificado por el final de su identificador: resultado, observado y HTTP.
ESPERADOS_POR_CASO = {
    "formulario-valido": ("PASS", "aceptada", "302"),
    "-obligatorio-ausente": ("PASS", "rechazada", "422"),
    "-obligatorio-vacio": ("PASS", "rechazada", "422"),
    "-valor-valido": ("PASS", "aceptada", "302"),
    "-cero": ("PASS", "rechazada", "422"),
    "-tipo-incorrecto": ("PASS", "rechazada", "422"),
    "-fuera-de-limites": ("PASS", "rechazada", "422"),
}
RUTA_REAUTENTICAR = "/api/sesion/reautenticar"


# La interfaz pide la reautenticación con una respuesta 403 de este código. El navegador registra cada
# respuesta 4xx como error de consola. Es el único error de recurso aceptado, y debe coincidir uno a uno.
REAUTENTICACION_REQUERIDA = (403, "reautenticacion_requerida")
MENSAJE_RECURSO = "Failed to load resource"


def _tabla_de_resultados(pagina: sync_api.Page) -> sync_api.Locator:
    """La tabla de resultados de la ejecución: la única con la columna «Observado»."""
    return pagina.locator("table.tabla", has=pagina.locator("th", has_text="Observado"))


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


def _accion_critica(pagina: sync_api.Page, boton: sync_api.Locator, confirmacion: str) -> None:
    """Pulsa la acción, confirma en el diálogo y reautentica si la plataforma lo pide."""
    boton.click(timeout=10_000)
    pagina.locator(".modal").last.get_by_role("button", name=confirmacion, exact=True).click(
        timeout=10_000
    )
    try:
        pagina.wait_for_selector("#reauth-contrasena", timeout=3_000)
    except sync_api.TimeoutError:
        return
    pagina.fill("#reauth-contrasena", ADMIN_PASSWORD)
    pagina.get_by_role("button", name="Reautenticar").click()


def _recuento(texto: str, clave: str) -> int:
    coincidencia = re.search(rf"(\d+)\s+{clave}\b", texto)
    assert coincidencia is not None, f"no aparece el recuento de {clave} en pantalla"
    return int(coincidencia.group(1))


def test_una_persona_crea_el_formulario_registra_el_objetivo_y_ve_los_resultados(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # El servicio copia el entorno al construirse: las variables deben existir antes de arrancar la interfaz.
    for nombre, valor in entorno_de_prueba().items():
        monkeypatch.setenv(nombre, valor)
    raiz = tmp_path / "proyecto"
    escribir_configuracion(
        RuntimeContext(project_root=raiz).config_dir,
        formularios={"version": 1, "formularios": []},
        cuentas=CUENTAS_PRUEBA,
        limites=LIMITES_PRUEBA,
    )

    with LaboratorioHttp() as lab, interfaz_en_hilo(raiz) as url, sync_api.sync_playwright() as pw:
        try:
            navegador = pw.chromium.launch()
        except sync_api.Error as error:
            pytest.skip(f"Chromium no disponible: {error}")
        problemas: list[str] = []
        try:
            pagina = navegador.new_page(viewport={"width": 1280, "height": 900})
            pagina.on("pageerror", lambda error: problemas.append(f"excepción: {error}"))
            errores_de_recurso: list[str] = []
            # Cada respuesta de la sesión: ruta, código HTTP y, si es un error, el código de la interfaz.
            respuestas: list[tuple[str, int, str | None]] = []

            def registrar_respuesta(respuesta: sync_api.Response) -> None:
                codigo = None
                if respuesta.status >= 400:
                    try:
                        cuerpo = respuesta.json()
                        if isinstance(cuerpo, dict) and isinstance(cuerpo.get("error"), dict):
                            valor = cuerpo["error"].get("codigo")
                            codigo = valor if isinstance(valor, str) else None
                    except ValueError:
                        codigo = None
                respuestas.append((urlsplit(respuesta.url).path, respuesta.status, codigo))

            def registrar_consola(mensaje: sync_api.ConsoleMessage) -> None:
                if mensaje.type != "error":
                    return
                if mensaje.text.startswith(MENSAJE_RECURSO):
                    errores_de_recurso.append(mensaje.text)
                else:
                    problemas.append(f"consola: {mensaje.text}")

            pagina.on("response", registrar_respuesta)
            pagina.on("console", registrar_consola)
            pagina.goto(url)
            pagina.wait_for_selector("#usuario")
            pagina.fill("#usuario", ADMIN_USER)
            pagina.fill("#contrasena", ADMIN_PASSWORD)
            pagina.click("button[type=submit]")
            pagina.wait_for_selector(".app", timeout=15_000)
            pagina.evaluate("location.hash = '#/pruebas'")

            # 1) Editor: formulario con un campo numérico obligatorio, entre 18 y 99.
            pagina.get_by_role("button", name="Nuevo formulario").click(timeout=15_000)
            pagina.wait_for_selector("#formulario-id", timeout=10_000)
            pagina.fill("#formulario-id", FORMULARIO)
            pagina.fill("#formulario-ruta", "/registro")
            pagina.fill("#formulario-exito", "Bienvenido")
            pagina.fill("#formulario-fallo", "Credenciales incorrectas")
            pagina.fill("#formulario-ruta-login", "/registro")
            _campo_numero(pagina, "edad", "Edad", "18", "99")

            # 2) Guardado: confirmación y reautenticación. El motor lo leerá del archivo.
            _accion_critica(
                pagina,
                pagina.get_by_role("button", name="Guardar", exact=True),
                "Guardar formulario",
            )
            pagina.get_by_text("Formulario guardado").wait_for(timeout=15_000)

            # 3) Objetivo: el origen del laboratorio, registrado desde la interfaz.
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

            # 4) Ejecución: la suite custom-fields completa contra el laboratorio.
            pagina.locator("#prueba-tipo").select_option("suite")
            pagina.locator("#prueba-nombre").select_option("custom-fields")
            pagina.locator("#prueba-formulario").select_option(FORMULARIO)
            pagina.locator("#prueba-objetivo").select_option(lab.origen)
            _accion_critica(
                pagina,
                pagina.get_by_role("button", name="Ejecutar (crítica)", exact=True),
                "Ejecutar",
            )

            # 5) Resultados en pantalla: todos los casos y la ejecución terminada.
            tabla_resultados = _tabla_de_resultados(pagina)
            tabla_resultados.wait_for(timeout=30_000)
            pagina.wait_for_function(
                "(n) => [...document.querySelectorAll('table.tabla')]"
                ".find((t) => [...t.querySelectorAll('th')].some((h) => h.textContent.includes('Observado')))"
                "?.querySelectorAll('tbody tr').length === n",
                arg=CASOS_ESPERADOS,
                timeout=30_000,
            )
            pagina.locator(".badge", has_text="Completada").first.wait_for(timeout=30_000)
            tabla = tabla_resultados.inner_text()
            recuento = (
                pagina.locator(".chips", has=pagina.locator("strong", has_text="0"))
                .filter(has_text="SKIPPED")
                .first.inner_text()
            )
            assert _recuento(recuento, "PASS") == CASOS_ESPERADOS
            assert _recuento(recuento, "FAIL") == 0
            assert _recuento(recuento, "ERROR") == 0
            assert "FAIL" not in tabla and "ERROR" not in tabla

            # Cada caso, con su resultado, su observación y su código HTTP. No basta con contar filas.
            filas = [
                [celda.inner_text().strip() for celda in fila.locator("td").all()]
                for fila in tabla_resultados.locator("tbody tr").all()
            ]
            for sufijo, (resultado, observado, http) in ESPERADOS_POR_CASO.items():
                coincidencias = [fila for fila in filas if fila[1].endswith(sufijo)]
                assert len(coincidencias) == 1, f"caso «{sufijo}»: {len(coincidencias)} filas"
                fila = coincidencias[0]
                assert fila[3] == resultado, f"caso «{sufijo}»: resultado {fila[3]}"
                assert fila[4] == observado, f"caso «{sufijo}»: observado {fila[4]}"
                assert fila[5] == http, f"caso «{sufijo}»: HTTP {fila[5]}"
            # Cada caso con su resultado observado. Dos aceptados: la línea base completa y el valor válido de edad.
            # Cinco rechazos de validación del laboratorio (422): obligatorio ausente y vacío, cero, tipo
            # incorrecto y fuera de límites. Contar filas no basta.
            filas = tabla_resultados.locator("tbody tr")
            assert filas.count() == CASOS_ESPERADOS
            assert filas.filter(has_text="aceptada").count() == 2
            assert filas.filter(has_text="rechazada").count() == 5
            assert filas.filter(has_text="422").count() == 5

            # 6) El laboratorio recibió los valores del motor, y el caso «obligatorio ausente» no envió el campo.
            recibidos = lab.campos_recibidos
            assert {c["edad"] for c in recibidos if "edad" in c} == EDADES_ENVIADAS
            assert any("edad" not in c for c in recibidos)
            assert lab.peticiones >= CASOS_ESPERADOS

            # 7) La contraseña nunca se muestra en pantalla.
            assert CLAVE_A not in pagina.content()

            # 8) Ningún error inesperado: cada error de recurso corresponde a una reautenticación pedida.
            errores = [
                (codigo_http, codigo) for _, codigo_http, codigo in respuestas if codigo_http >= 400
            ]
            inesperadas = [e for e in errores if e != REAUTENTICACION_REQUERIDA]
            assert inesperadas == [], f"respuestas de error inesperadas: {inesperadas}"
            assert len(errores_de_recurso) == len(errores), (
                f"{len(errores_de_recurso)} errores de recurso en consola para {len(errores)} respuestas"
            )
            # 9) Reautenticación real. La primera acción crítica pide la contraseña; la reautenticación vale 5 minutos,
            # así que las demás (registrar y ejecutar) no vuelven a pedirla. Cada petición pedida se acepta.
            pedidas = [r for r in respuestas if r[1] == 403 and r[2] == "reautenticacion_requerida"]
            aceptadas = [r for r in respuestas if r[0] == RUTA_REAUTENTICAR and r[1] == 200]
            assert len(pedidas) == 1
            assert len(aceptadas) == len(pedidas)
        finally:
            navegador.close()
    assert problemas == [], "\n".join(problemas)


def test_la_interfaz_explica_por_que_un_formulario_get_con_contrasena_no_se_guarda(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for nombre, valor in entorno_de_prueba().items():
        monkeypatch.setenv(nombre, valor)
    raiz = tmp_path / "proyecto"
    config = RuntimeContext(project_root=raiz).config_dir
    escribir_configuracion(
        config,
        formularios={"version": 1, "formularios": []},
        cuentas=CUENTAS_PRUEBA,
        limites=LIMITES_PRUEBA,
    )
    archivo = config / "pruebas" / "formularios.json"

    with interfaz_en_hilo(raiz) as url, sync_api.sync_playwright() as pw:
        try:
            navegador = pw.chromium.launch()
        except sync_api.Error as error:
            pytest.skip(f"Chromium no disponible: {error}")
        respuestas_error: list[tuple[int, str | None]] = []
        errores_de_recurso: list[str] = []
        try:
            pagina = navegador.new_page(viewport={"width": 1280, "height": 900})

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
                lambda mensaje: (
                    errores_de_recurso.append(mensaje.text)
                    if mensaje.type == "error" and mensaje.text.startswith(MENSAJE_RECURSO)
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
            pagina.fill("#formulario-id", "consulta")
            pagina.fill("#formulario-ruta", "/buscar")
            pagina.fill("#formulario-exito", "Bienvenido")
            pagina.fill("#formulario-fallo", "Credenciales incorrectas")
            pagina.fill("#formulario-ruta-login", "/buscar")
            pagina.select_option("#formulario-metodo", "GET")
            _accion_critica(
                pagina,
                pagina.get_by_role("button", name="Guardar", exact=True),
                "Guardar formulario",
            )

            # La interfaz muestra el motivo, no un fallo genérico.
            pagina.get_by_text("GET enviaría la contraseña en la URL").first.wait_for(
                timeout=15_000
            )
            assert '"consulta"' not in archivo.read_text(encoding="utf-8"), (
                "el formulario GET no debe escribirse"
            )
            assert CLAVE_A not in pagina.content()
            # Solo la reautenticación y el rechazo de validación son respuestas esperadas.
            inesperadas = [
                r
                for r in respuestas_error
                if r not in {REAUTENTICACION_REQUERIDA, (422, "validacion")}
            ]
            assert inesperadas == [], f"respuestas de error inesperadas: {inesperadas}"
            assert len(errores_de_recurso) == len(respuestas_error), (
                "cada respuesta de error debe tener su registro"
            )
        finally:
            navegador.close()
