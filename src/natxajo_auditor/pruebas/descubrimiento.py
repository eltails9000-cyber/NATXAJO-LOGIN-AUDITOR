"""Descubrimiento de formularios en una página de un objetivo registrado.

Con una única petición GET se describen los formularios de la página: método, destino y campos.
No se envían credenciales ni valores de campos, y los campos ocultos aparecen solo por nombre,
porque suelen llevar tokens. Las sugerencias («contrasena», «identidad», «csrf») son orientativas:
el operador las confirma al configurar el formulario. Las funciones de este módulo no hacen red;
`separar_url` y `analizar_pagina` son puras.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Final
from urllib.parse import urljoin, urlsplit

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.pruebas.desafios import desafios_en
from natxajo_auditor.pruebas.modelo import RUTA, ruta_admisible
from natxajo_auditor.pruebas.objetivos import Origen, normalizar_origen

MAX_URL_LEN: Final = 600
_ETIQUETAS_DE_CAMPO: Final = frozenset({"input", "select", "textarea", "button"})
# Tipos de botón: el navegador solo los envía si se pulsan, así que no son datos del formulario.
_TIPOS_DE_BOTON: Final = frozenset({"submit", "button", "reset", "image"})
_TIPOS_DE_IDENTIDAD: Final = frozenset({"text", "email"})
_PISTA_DE_IDENTIDAD: Final = re.compile(r"user|usuario|mail|correo|login|identif", re.IGNORECASE)
_PISTA_DE_CSRF: Final = re.compile(r"csrf|xsrf|token|authenticity", re.IGNORECASE)


@dataclass(frozen=True)
class CampoHallado:
    nombre: str
    tipo: str
    oculto: bool
    # Sugerencia orientativa: «contrasena», «identidad», «csrf» o None.
    sugerido_como: str | None


@dataclass(frozen=True)
class FormularioHallado:
    posicion: int
    metodo: str
    # Ruta del destino, sin origen. None si el destino no es utilizable por el motor.
    destino: str | None
    # El destino lleva parámetros fijos en la URL: el operador debe configurarlos aparte.
    consulta: bool
    motivo_no_utilizable: str | None
    campos: tuple[CampoHallado, ...]

    @property
    def utilizable(self) -> bool:
        return self.motivo_no_utilizable is None


@dataclass(frozen=True)
class PaginaHallada:
    formularios: tuple[FormularioHallado, ...]
    # Desafíos humanos que muestra la página. Si hay alguno, no se debe automatizar.
    desafios: tuple[str, ...]


@dataclass
class _Bruto:
    metodo: str
    accion: str
    campos: list[tuple[str, str]] = field(default_factory=list)


class _LectorDeFormularios(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.formularios: list[_Bruto] = []
        self._actual: _Bruto | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        datos = {clave: valor or "" for clave, valor in attrs}
        if tag == "form":
            metodo = "POST" if datos.get("method", "").strip().lower() == "post" else "GET"
            self._actual = _Bruto(metodo=metodo, accion=datos.get("action", "").strip())
            self.formularios.append(self._actual)
            return
        if tag not in _ETIQUETAS_DE_CAMPO or self._actual is None:
            return
        nombre = datos.get("name", "")
        if not nombre:
            return
        self._actual.campos.append((nombre, _tipo_de(tag, datos)))

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._actual = None


def _tipo_de(etiqueta: str, datos: dict[str, str]) -> str:
    tipo = datos.get("type", "").strip().lower()
    if etiqueta == "button":
        return tipo or "submit"
    if etiqueta == "input":
        return tipo or "text"
    return etiqueta


def separar_url(texto: str) -> tuple[Origen, str]:
    """Origen y ruta de la URL de una página. Rechaza consulta, fragmento y credenciales."""
    valor = texto.strip()
    if not valor:
        raise ValidationError("la URL está vacía")
    if len(valor) > MAX_URL_LEN:
        raise ValidationError(f"la URL supera los {MAX_URL_LEN} caracteres")
    try:
        partes = urlsplit(valor)
    except ValueError as exc:
        raise ValidationError("la URL no es válida") from exc
    # Un «?» o un «#» sin nada detrás no cambia la página, pero el texto no es el que el usuario cree
    # haber escrito: se rechaza en lugar de descartarlo en silencio.
    if partes.query or partes.fragment or "?" in valor or "#" in valor:
        raise ValidationError(
            "indique la página sin consulta ni fragmento: quite lo que va desde el signo ? o #; "
            "los parámetros se configuran aparte"
        )
    if not partes.scheme:
        raise ValidationError("falta el esquema: escriba la URL con http:// o https://")
    origen = normalizar_origen(f"{partes.scheme}://{partes.netloc}")
    ruta = partes.path or "/"
    if RUTA.fullmatch(ruta) is None:
        raise ValidationError(
            "la ruta solo admite letras, números y los signos / . _ -, sin espacios ni caracteres "
            "codificados, y con 200 caracteres como máximo"
        )
    if not ruta_admisible(ruta):
        raise ValidationError(
            "la ruta de la página no es admisible: no puede llevar un segmento con forma de secreto"
        )
    return origen, ruta


def analizar_pagina(html: str, url: str) -> PaginaHallada:
    """Formularios y desafíos de una página. `url` es la URL absoluta de la página: base para
    resolver el destino de cada formulario, y lo que decide si pertenece al mismo origen."""
    lector = _LectorDeFormularios()
    lector.feed(html)
    lector.close()
    formularios = tuple(
        _formulario(posicion, bruto, url)
        for posicion, bruto in enumerate(lector.formularios, start=1)
    )
    return PaginaHallada(formularios=formularios, desafios=desafios_en(html))


def _formulario(posicion: int, bruto: _Bruto, url: str) -> FormularioHallado:
    base = urlsplit(url)
    destino = urlsplit(urljoin(url, bruto.accion))
    motivo: str | None = None
    ruta: str | None = None
    if (destino.scheme, destino.netloc) != (base.scheme, base.netloc):
        motivo = "el destino no pertenece al origen del objetivo"
    elif not ruta_admisible(destino.path or "/"):
        motivo = "la ruta del destino no es admisible para el motor de pruebas"
    else:
        ruta = destino.path or "/"
    return FormularioHallado(
        posicion=posicion,
        metodo=bruto.metodo,
        destino=ruta,
        consulta=bool(destino.query),
        motivo_no_utilizable=motivo,
        campos=_campos(bruto.campos),
    )


def _campos(pares: list[tuple[str, str]]) -> tuple[CampoHallado, ...]:
    campos: list[CampoHallado] = []
    contrasena = identidad = csrf = False
    for nombre, tipo in pares:
        if tipo in _TIPOS_DE_BOTON:
            continue
        sugerido: str | None = None
        if tipo == "password" and not contrasena:
            sugerido, contrasena = "contrasena", True
        elif tipo == "hidden" and not csrf and _PISTA_DE_CSRF.search(nombre):
            sugerido, csrf = "csrf", True
        elif (
            tipo in _TIPOS_DE_IDENTIDAD
            and not identidad
            and (tipo == "email" or _PISTA_DE_IDENTIDAD.search(nombre))
        ):
            sugerido, identidad = "identidad", True
        campos.append(
            CampoHallado(nombre=nombre, tipo=tipo, oculto=tipo == "hidden", sugerido_como=sugerido)
        )
    return tuple(campos)
