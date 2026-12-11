"""Identidad de la pre-release 0.2.0-pre.1: versión, advertencias y coherencia con la documentación.

Comprueban que la versión, las advertencias y los documentos obligatorios existen y dicen lo mismo
que el código. No sustituyen la revisión humana de los textos.
"""

from __future__ import annotations

import inspect
import json
import re
import threading
import tomllib
import urllib.request
from pathlib import Path
from typing import Any

from natxajo_auditor import (
    ADVERTENCIA_PRERELEASE,
    ESTADO_PRERELEASE,
    IDENTIFICACION_PRERELEASE,
    KERNEL_VERSION,
    PRE_RELEASE,
    __version__,
)
from natxajo_auditor.core.validation import kernel_matches
from natxajo_auditor.interfaces.gui.server import GuiServer
from natxajo_auditor.interfaces.terminal.app import _show_status
from natxajo_auditor.kernel.kernel import Kernel

RAIZ = Path(__file__).resolve().parents[1]


def _leer(ruta: str) -> str:
    return (RAIZ / ruta).read_text(encoding="utf-8")


def _get_json(servidor: GuiServer, ruta: str) -> dict[str, Any]:
    resultado: dict[str, bytes] = {}

    def cliente() -> None:
        with urllib.request.urlopen(servidor.url.rstrip("/") + ruta, timeout=10) as respuesta:
            resultado["cuerpo"] = respuesta.read()

    hilo = threading.Thread(target=cliente)
    hilo.start()
    servidor.timeout = 10
    servidor.handle_request()
    hilo.join(15)
    assert "cuerpo" in resultado, "la petición a la GUI no devolvió respuesta"
    datos: dict[str, Any] = json.loads(resultado["cuerpo"])
    return datos


def test_la_identidad_de_la_version_es_pre_release() -> None:
    assert __version__ == "0.2.0-pre.1"
    assert PRE_RELEASE is True
    assert IDENTIFICACION_PRERELEASE == "NATXAJO LOGIN AUDITOR 0.2.0 PRE-RELEASE"
    assert ESTADO_PRERELEASE == "STATUS: NOT PRODUCTION READY"
    assert ADVERTENCIA_PRERELEASE == (
        "This is a pre-release version intended for testing and evaluation. "
        "It is not recommended for production environments."
    )


def test_pyproject_declara_la_misma_version_en_pep_440() -> None:
    datos = tomllib.loads(_leer("pyproject.toml"))
    # 0.2.0-pre.1 es 0.2.0rc1 en PEP 440: la misma versión, escrita como la exige el empaquetado.
    assert datos["project"]["version"] == "0.2.0rc1"


def test_la_linea_de_nucleo_es_independiente_de_la_version_del_producto() -> None:
    assert KERNEL_VERSION == "0.1.0"
    assert inspect.signature(Kernel).parameters["kernel_version"].default == KERNEL_VERSION


def test_los_manifiestos_versionados_siguen_siendo_compatibles_con_el_nucleo() -> None:
    manifiesto = json.loads(_leer("versions/0.1.0/manifest.json"))
    assert kernel_matches(manifiesto["compatible_kernel"], KERNEL_VERSION)


def test_la_api_de_sesion_declara_la_pre_release(kernel: Kernel) -> None:
    servidor = GuiServer(0, kernel)
    try:
        datos = _get_json(servidor, "/api/sesion")
    finally:
        servidor.server_close()
    assert datos["version"] == "0.2.0-pre.1"
    assert datos["pre_release"] == {
        "activa": True,
        "identificacion": IDENTIFICACION_PRERELEASE,
        "estado": ESTADO_PRERELEASE,
        "aviso": ADVERTENCIA_PRERELEASE,
    }


def test_el_estado_de_la_terminal_muestra_la_pre_release(kernel: Kernel) -> None:
    lineas: list[str] = []
    _show_status(kernel, lineas.append)
    assert any(
        linea.startswith("Versión: 0.2.0-pre.1")
        and "PRE-RELEASE" in linea
        and "NOT PRODUCTION READY" in linea
        for linea in lineas
    ), lineas
    assert any(linea.startswith("Núcleo (línea de compatibilidad): 0.1.0") for linea in lineas)


def test_readme_identifica_la_pre_release_y_su_advertencia() -> None:
    readme = _leer("README.md")
    assert "0.2.0-pre.1" in readme
    assert "NOT PRODUCTION READY" in readme
    assert ADVERTENCIA_PRERELEASE in readme


def test_changelog_tiene_la_seccion_de_la_pre_release_con_sus_apartados() -> None:
    changelog = _leer("CHANGELOG.md")
    cabecera = re.search(r"^## \[0\.2\.0-pre\.1\].*$", changelog, re.MULTILINE)
    assert cabecera is not None, "falta la sección [0.2.0-pre.1]"
    resto = changelog[cabecera.end() :]
    seccion = re.split(r"^## \[", resto, maxsplit=1, flags=re.MULTILINE)[0]
    for apartado in (
        "### Added",
        "### Changed",
        "### Fixed",
        "### Security",
        "### Known limitations",
        "### Not implemented",
    ):
        assert apartado in seccion, apartado


def test_documento_de_release_existe_con_sus_apartados_obligatorios() -> None:
    documento = _leer("docs/RELEASE_0.2.0_PRE.md")
    assert "NOT PRODUCTION READY" in documento
    for apartado in (
        "Objetivo",
        "Resumen",
        "Novedades",
        "Cambios internos",
        "Compatibilidad",
        "Pruebas realizadas",
        "Resultados",
        "Limitaciones",
        "Riesgos conocidos",
        "Advertencia de no producción",
        "Criterios pendientes",
    ):
        assert re.search(rf"^## .*{apartado}", documento, re.MULTILINE), apartado


def test_la_instalacion_de_windows_incluye_la_advertencia() -> None:
    assert ADVERTENCIA_PRERELEASE in _leer("docs/INSTALACION_WINDOWS.md")


def test_gitignore_cubre_resultados_locales_y_entornos_de_validacion() -> None:
    lineas = {linea.strip() for linea in _leer(".gitignore").splitlines()}
    assert "/resultados-validacion/" in lineas
    assert "/.venv*/" in lineas
