"""Detección de desafíos de verificación humana (CAPTCHA) en las respuestas del objetivo.

El módulo solo detecta. No resuelve, no evade y no envía nada: si una página exige verificación
humana, la prueba se registra como BLOCKED y la ejecución no sigue enviando credenciales. Los
marcadores son los widgets habituales de reCAPTCHA, hCaptcha y Turnstile, y campos llamados
«captcha».
"""

from __future__ import annotations

from typing import Final

# Cada marcador se busca en el cuerpo en minúsculas. La etiqueta es la que se muestra al operador.
# Solo cuentan los contenedores de widget visibles y los campos captcha. Un script de reCAPTCHA
# v3, que solo puntúa y nunca muestra un desafío, o un enlace a la política de un proveedor no son
# desafíos: si contaran, una página de acceso normal detendría la prueba.
_MARCADORES: Final[tuple[tuple[str, str], ...]] = (
    ("g-recaptcha", "reCAPTCHA"),
    ("h-captcha", "hCaptcha"),
    ("cf-turnstile", "Turnstile"),
    ('name="captcha', "campo captcha"),
    ("name='captcha", "campo captcha"),
)

MOTIVO_DESAFIO: Final = (
    "la página exige una verificación humana (CAPTCHA); la prueba no intenta resolverla"
)


def desafios_en(cuerpo: str) -> tuple[str, ...]:
    """Etiquetas de los desafíos encontrados en un cuerpo, sin repetir y en orden de aparición."""
    minusculas = cuerpo.lower()
    hallados: list[str] = []
    for marcador, etiqueta in _MARCADORES:
        if marcador in minusculas and etiqueta not in hallados:
            hallados.append(etiqueta)
    return tuple(hallados)


def hay_desafio(cuerpo: str) -> bool:
    """Verdadero si la página contiene algún widget o campo de verificación humana."""
    return any(marcador in cuerpo.lower() for marcador, _ in _MARCADORES)
