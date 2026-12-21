"""Condiciones de plataforma para las pruebas: permisos POSIX y enlaces simbólicos.

En Windows los permisos POSIX (0600, 0700) no existen: `st_mode` no puede dar esos valores. Crear un
enlace simbólico exige privilegios, así que la guarda no omite en bloque por el nombre del sistema: prueba
si este usuario puede crear uno. Así una prueba solo se omite cuando de verdad no se puede ejecutar.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest

PERMISOS_POSIX = pytest.mark.skipif(
    os.name != "posix",
    reason="los permisos POSIX (0600 y 0700) no existen en Windows",
)


def _puede_crear_enlaces() -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        origen = Path(tmp) / "origen.txt"
        origen.write_text("contenido", encoding="utf-8")
        try:
            (Path(tmp) / "enlace.txt").symlink_to(origen)
        except (OSError, NotImplementedError):
            return False
    return True


ENLACES = pytest.mark.skipif(
    not _puede_crear_enlaces(),
    reason="este usuario no puede crear enlaces simbólicos (en Windows exige privilegios)",
)
