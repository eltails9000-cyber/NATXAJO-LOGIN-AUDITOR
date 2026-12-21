"""Textos de presentación compartidos por las interfaces de línea (CLI y terminal).

Están en core porque las interfaces solo pueden importar core y kernel. Así la CLI y la terminal muestran
el mismo texto para el mismo estado: las pruebas de equivalencia dependen de ello.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Final

# Caracteres de control C0, DEL y C1. Un texto que los trae puede borrar líneas o colorear la terminal.
_CONTROL: Final = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def escapar_control(texto: str) -> str:
    """Sustituye cada carácter de control por su forma \\xNN, que se ve y no altera la salida.

    Se usa en los informes de texto plano, que se leen en terminal. CSV y JSON no lo necesitan: el
    módulo csv entrecomilla los saltos de línea y JSON ya escapa los controles.
    """
    return _CONTROL.sub(lambda m: f"\\x{ord(m.group(0)):02x}", texto)


def lista_legible(valor: object) -> str:
    """Una lista como «a, b», o «ninguna» si está vacía. Cualquier otro valor se muestra tal cual."""
    if isinstance(valor, list):
        return ", ".join(str(item) for item in valor) or "ninguna"
    return str(valor)


def texto_estado_autorizacion(datos: Mapping[str, object]) -> str:
    """Estado de la autorización de un objetivo. La declaración y la verificación técnica se muestran por
    separado: son cosas distintas."""
    lineas = [f"{datos['origen']}: {datos['estado']}. {datos['motivo']}"]
    if datos["autorizacion_id"] is not None:
        lineas.append(
            f"  declaración: referencia {datos['referencia']}, declarada el {datos['declarada_en']}, "
            f"válida hasta {datos['expira_en']}"
        )
        if datos["evidencia_sha256"] is not None:
            lineas.append(f"  evidencia SHA-256: {datos['evidencia_sha256']}")
    verificacion = datos["verificacion"]
    if isinstance(verificacion, Mapping):
        lineas.append(
            f"  verificación técnica: {verificacion['metodo']}, "
            f"direcciones {lista_legible(verificacion['direcciones'])}"
        )
    else:
        lineas.append("  verificación técnica: no hay")
    return "\n".join(lineas)
