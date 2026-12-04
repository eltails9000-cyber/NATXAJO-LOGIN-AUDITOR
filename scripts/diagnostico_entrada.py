"""Diagnóstico de la contraseña del primer administrador: cuántos caracteres recibe la aplicación.

Usa la misma lectura y la misma limpieza que la terminal de instalación, y la misma política. Solo
muestra números y resultados: longitud recibida, fines de línea retirados, caracteres de control
dentro del texto, si hay caracteres no ASCII (sí/no), caracteres distintos, si la confirmación
coincide y el resultado de la política. Nunca muestra la contraseña, sus caracteres, su
representación ni su hash. No escribe en disco ni abre la base de datos.

Uso, desde la carpeta del proyecto en PowerShell:
    .\\.venv\\Scripts\\python.exe scripts\\diagnostico_entrada.py
"""

from __future__ import annotations

import getpass
import os
import sys
import unicodedata
from collections.abc import Callable

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "src"))

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.interfaces.terminal.app import _sin_fin_de_linea
from natxajo_auditor.security.passwords import validate_policy


def diagnosticar(
    leer_usuario: Callable[[str], str],
    leer_secreto: Callable[[str], str],
    escribir: Callable[[str], object],
) -> int:
    """Lee una contraseña dos veces y escribe solo el diagnóstico. Devuelve 0 si la política la acepta."""
    import natxajo_auditor

    escribir(f"Python {sys.version.split()[0]} en {sys.executable}")
    escribir(f"natxajo_auditor importado desde: {natxajo_auditor.__file__}")
    escribir(f"entrada interactiva (tty): {'sí' if sys.stdin.isatty() else 'no'}")
    escribir(f"plataforma: {sys.platform}")

    usuario = leer_usuario("Usuario de prueba (no es secreto): ").strip()
    crudo = leer_secreto("Contraseña (no se muestra): ")
    repetida = leer_secreto("Repita la contraseña: ")

    # La misma limpieza que usa la terminal al leer un secreto.
    limpiar = _sin_fin_de_linea(lambda _prompt: crudo)
    limpia = limpiar("")
    limpiar_repetida = _sin_fin_de_linea(lambda _prompt: repetida)
    limpia_repetida = limpiar_repetida("")

    # Cuenta todos los caracteres de control (categoría Cc), sin mostrarlos.
    controles = sum(1 for caracter in limpia if unicodedata.category(caracter) == "Cc")
    escribir("--- entrada ---")
    escribir(f"caracteres recibidos (sin limpiar): {len(crudo)}")
    escribir(f"fines de línea retirados: {len(crudo) - len(limpia)}")
    escribir(f"caracteres de control dentro del texto: {controles}")
    escribir(f"caracteres no ASCII: {'sí' if not limpia.isascii() else 'no'}")
    escribir(f"caracteres distintos: {len(set(limpia))}")
    escribir(f"confirmación: {'coincide' if limpia == limpia_repetida else 'NO coincide'}")
    escribir(f"caracteres recibidos en la confirmación (sin limpiar): {len(repetida)}")

    escribir("--- validación ---")
    if limpia != limpia_repetida:
        escribir("resultado: rechazada en la etapa de confirmación")
        return 1
    try:
        validate_policy(limpia, usuario)
    except ValidationError as exc:
        # El mensaje solo contiene la longitud recibida, nunca el texto.
        escribir(f"resultado: rechazada por la política: {exc}")
        return 1
    escribir("resultado: la política acepta la contraseña")
    return 0


def main() -> int:
    return diagnosticar(input, getpass.getpass, print)


if __name__ == "__main__":
    raise SystemExit(main())
