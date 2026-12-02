"""Construcción de los campos de cada solicitud y lectura de los formularios HTML de la aplicación.

`construir_campos` aplica la regla de los casos: un valor `None` omite el campo y una cadena vacía lo
envía vacío. Así las pruebas de «campo omitido» y «campo vacío» son distintas de verdad.
"""

from __future__ import annotations

from collections.abc import Mapping
from html.parser import HTMLParser
from typing import Final

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.pruebas.campos import valores_base_de
from natxajo_auditor.pruebas.modelo import CONTRASENA, IDENTIDAD, Formulario

_ETIQUETAS_DE_CAMPO: Final = frozenset({"input", "select", "textarea", "button"})


class _LectorDeFormulario(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ocultos: dict[str, str] = {}
        self.nombres: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag not in _ETIQUETAS_DE_CAMPO:
            return
        datos = {clave: valor or "" for clave, valor in attrs}
        nombre = datos.get("name", "")
        if not nombre:
            return
        self.nombres.add(nombre)
        if tag == "input" and datos.get("type", "").lower() == "hidden":
            self.ocultos[nombre] = datos.get("value", "")


def campos_ocultos(html: str) -> dict[str, str]:
    """Campos ocultos de una página (por ejemplo, el token CSRF) con su valor."""
    lector = _LectorDeFormulario()
    lector.feed(html)
    lector.close()
    return dict(lector.ocultos)


def nombres_de_campos(html: str) -> frozenset[str]:
    """Nombres de todos los campos de formulario de una página."""
    lector = _LectorDeFormulario()
    lector.feed(html)
    lector.close()
    return frozenset(lector.nombres)


def construir_campos(
    formulario: Formulario,
    *,
    identidad: str | None,
    contrasena: str | None,
    token: str | None = None,
    codigo_mfa: str | None = None,
    personalizados: Mapping[str, str | None] | None = None,
) -> dict[str, str]:
    """Campos de una petición. `None` omite el campo; `""` lo envía vacío.

    `personalizados` asigna a cada identificador de campo su valor. Si no se indica, la solicitud usa
    la línea base del formulario. Un campo desactivado nunca se envía, aunque figure en el mapa.
    """
    campos = dict(formulario.extra)
    if identidad is not None:
        campos[formulario.campos[IDENTIDAD]] = identidad
    if contrasena is not None:
        campos[formulario.campos[CONTRASENA]] = contrasena
    if token is not None and formulario.csrf is not None:
        campos[formulario.csrf.campo] = token
    if codigo_mfa is not None and formulario.mfa is not None:
        campos[formulario.mfa.campo] = codigo_mfa
    campos.update(_campos_personalizados(formulario, personalizados))
    return campos


def _campos_personalizados(
    formulario: Formulario, personalizados: Mapping[str, str | None] | None
) -> dict[str, str]:
    valores = valores_base_de(formulario) if personalizados is None else personalizados
    conocidos = {campo.id for campo in formulario.campos_personalizados}
    desconocidos = sorted(set(valores) - conocidos)
    if desconocidos:
        raise ValidationError("valor para un campo que el formulario no declara")
    campos: dict[str, str] = {}
    for campo in formulario.campos_personalizados:
        valor = valores.get(campo.id)
        if campo.activo and valor is not None:
            campos[campo.nombre] = valor
    return campos
