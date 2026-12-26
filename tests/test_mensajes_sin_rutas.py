"""Los errores de manifiestos y de paquetes nombran el archivo o la carpeta, no la ruta completa.

Un mensaje con la ruta absoluta revela la carpeta de instalación del equipo (y, en Windows, el nombre
de usuario). La prueba usa una carpeta con nombre propio y comprueba que ni ese nombre ni la ruta
completa aparecen en el mensaje, pero sí el nombre del archivo o de la carpeta afectada.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.modules.manifest import load_module_manifest
from natxajo_auditor.plugins.manifest import load_plugin_manifest
from natxajo_auditor.plugins.package import list_files
from natxajo_auditor.versioning.manifest import load_manifest

CARPETA = "instalacion privada de usuario"


def _archivo(tmp_path: Path, contenido: str) -> Path:
    carpeta = tmp_path / CARPETA
    carpeta.mkdir()
    ruta = carpeta / "manifest.json"
    ruta.write_text(contenido, encoding="utf-8")
    return ruta


@pytest.mark.parametrize(
    "cargar",
    [load_module_manifest, load_manifest, load_plugin_manifest],
    ids=["modulo", "version", "plugin"],
)
@pytest.mark.parametrize("contenido", ["{no es json", "[]"], ids=["ilegible", "no_objeto"])
def test_el_error_de_manifiesto_no_revela_la_carpeta(
    tmp_path: Path, cargar: Callable[[Path], object], contenido: str
) -> None:
    ruta = _archivo(tmp_path, contenido)
    with pytest.raises(ValidationError) as excepcion:
        cargar(ruta)
    mensaje = str(excepcion.value)
    assert CARPETA not in mensaje
    assert str(tmp_path) not in mensaje
    assert "manifest.json" in mensaje


def test_el_error_de_paquete_no_revela_la_carpeta(tmp_path: Path) -> None:
    inexistente = tmp_path / CARPETA / "paquete-inexistente"
    with pytest.raises(ValidationError) as excepcion:
        list_files(inexistente)
    mensaje = str(excepcion.value)
    assert CARPETA not in mensaje
    assert str(tmp_path) not in mensaje
    assert "paquete-inexistente" in mensaje
