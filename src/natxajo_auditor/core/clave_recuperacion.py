"""Formato de la clave de recuperación: cómo se genera, se escribe y se reconoce. No sabe nada de cuentas.

La clave tiene 160 bits aleatorios y 20 bits de control, en base 32 de Crockford (sin I, L, O ni U, que se
confunden al copiar a mano): `NXR-` y seis grupos de seis caracteres. El control detecta un error al copiarla
antes de comprobarla, así que un descuido no gasta un intento. No la protege: cualquiera puede calcularlo.
"""

from __future__ import annotations

import re
import secrets
from typing import Final

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.core.utilities import sha256_bytes

PREFIJO: Final = "NXR"
ALFABETO: Final = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_BITS_POR_CARACTER = 5
_DATOS = 32
_CONTROL = 4
_GRUPO = 6
_SEPARADORES = re.compile(r"[\s-]+")
# Letras que Crockford admite al leer porque se confunden con una cifra.
_CONFUSIONES = str.maketrans({"O": "0", "I": "1", "L": "1"})
CLAVE_EN_TEXTO: Final = re.compile(rf"\b{PREFIJO}(?:-[0-9A-Za-z]{{{_GRUPO}}}){{6}}\b")

FORMATO_NO_VALIDO: Final = "la clave de recuperación está mal escrita: compruebe que la copió entera. No ha contado como intento"


def generar_clave() -> str:
    """Clave nueva, lista para mostrarse."""
    datos = _en_base32(secrets.randbits(_DATOS * _BITS_POR_CARACTER), _DATOS)
    cuerpo = datos + _control(datos)
    grupos = [cuerpo[i : i + _GRUPO] for i in range(0, len(cuerpo), _GRUPO)]
    return "-".join((PREFIJO, *grupos))


def parece_clave(texto: str) -> bool:
    """Si el texto pretende ser una clave de recuperación, aunque esté mal copiada."""
    limpio = _SEPARADORES.sub("", texto).upper()
    return limpio.startswith(PREFIJO) and len(limpio) > len(PREFIJO) + _DATOS // 2


def normalizar_clave(texto: str) -> str:
    """Forma única de la clave, sin separadores ni diferencias de mayúsculas. Es la que se comprueba y se guarda
    como hash. Lanza ValidationError si no tiene la forma o el control correctos."""
    limpio = _SEPARADORES.sub("", texto)
    if not limpio.isascii():
        raise ValidationError(FORMATO_NO_VALIDO)
    limpio = limpio.upper()
    cuerpo = limpio.removeprefix(PREFIJO).translate(_CONFUSIONES)
    if (
        not limpio.startswith(PREFIJO)
        or len(cuerpo) != _DATOS + _CONTROL
        or any(caracter not in ALFABETO for caracter in cuerpo)
        or _control(cuerpo[:_DATOS]) != cuerpo[_DATOS:]
    ):
        raise ValidationError(FORMATO_NO_VALIDO)
    return PREFIJO + cuerpo


def _control(datos: str) -> str:
    resumen = int(sha256_bytes(f"{PREFIJO}:{datos}".encode("ascii")), 16)
    return _en_base32(resumen % (len(ALFABETO) ** _CONTROL), _CONTROL)


def _en_base32(numero: int, longitud: int) -> str:
    caracteres: list[str] = []
    for _ in range(longitud):
        numero, resto = divmod(numero, len(ALFABETO))
        caracteres.append(ALFABETO[resto])
    return "".join(reversed(caracteres))
