"""Textos de presentación compartidos por las interfaces de línea (CLI y terminal).

Están en core porque las interfaces solo pueden importar core y kernel. Así la CLI y la terminal muestran
el mismo texto para el mismo estado: las pruebas de equivalencia dependen de ello.
"""

from __future__ import annotations

from collections.abc import Mapping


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
