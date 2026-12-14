"""Detección de secretos en texto: formas etiquetadas y fragmentos sin etiqueta.

La detección es heurística. No demuestra que un texto esté libre de secretos: reduce la probabilidad
de que una credencial llegue a la auditoría, a la configuración de formularios o a un mensaje de
error. Hay dos formas:

- Etiquetada: una palabra sensible (token, clave, contraseña, sid, csrf...) seguida de = o :, un
  parámetro de consulta («?k=v») o un esquema de autorización («Bearer ...»).
- Sin etiqueta: un fragmento alfanumérico de al menos MINIMO_SIN_ETIQUETA caracteres, con letras y
  dígitos y una entropía de Shannon de al menos ENTROPIA_MINIMA bits por carácter. Un hash o un
  identificador aleatorio de esa longitud también la cumple, así que esta regla solo se aplica a los
  campos de texto libre que se declaran en el catálogo, nunca a hashes ni a identificadores.

Límites conocidos: una credencial más corta que el mínimo, una credencial solo con letras o solo con
dígitos, o una credencial con separadores dentro de cada fragmento quedan fuera. Puede haber falsos
positivos en textos que no son credenciales pero cumplen la forma.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Final

MINIMO_SIN_ETIQUETA: Final = 20
ENTROPIA_MINIMA: Final = 3.5

_ETIQUETADA: Final = re.compile(
    r"(?i)\b(?:token|secret|secreto|passwd|password|contrase[ñn]a|clave|sid|csrf|api[_-]?key)"
    r"\s*[=:]\s*\S"
    r"|[?&][A-Za-z_][\w.-]*=\S"
    r"|\bbearer\s+\S"
)
_FRAGMENTO: Final = re.compile(r"[A-Za-z0-9]+")


def entropia(texto: str) -> float:
    """Entropía de Shannon del texto, en bits por carácter."""
    if not texto:
        return 0.0
    total = len(texto)
    return -sum((n / total) * math.log2(n / total) for n in Counter(texto).values())


def _fragmento_sospechoso(fragmento: str) -> bool:
    if len(fragmento) < MINIMO_SIN_ETIQUETA:
        return False
    if not any(ch.isalpha() for ch in fragmento) or not any(ch.isdigit() for ch in fragmento):
        return False
    return entropia(fragmento) >= ENTROPIA_MINIMA


def tiene_forma_etiquetada(texto: str) -> bool:
    """Palabra sensible con valor, parámetro de consulta con valor o esquema Bearer."""
    return _ETIQUETADA.search(texto) is not None


def tiene_fragmento_sin_etiqueta(texto: str) -> bool:
    """Algún fragmento alfanumérico que parece una credencial aunque no lleve etiqueta."""
    return any(_fragmento_sospechoso(fragmento) for fragmento in _FRAGMENTO.findall(texto))


def tiene_forma_de_secreto(texto: str) -> bool:
    """Cualquiera de las dos formas. Para campos de texto libre y para rutas."""
    return tiene_forma_etiquetada(texto) or tiene_fragmento_sin_etiqueta(texto)
