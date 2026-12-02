"""Campos personalizados de los formularios de prueba: validación por tipo, valores de línea base y
casos de prueba por campo.

Semántica (ver docs/PRUEBAS_HTTP.md, sección «Campos personalizados»):

- Un valor tiene tres estados: ausente (`None`, no se envía), vacío (`""`, se envía vacío) o valor.
- Un campo obligatorio debe estar presente y no vacío. Un campo opcional puede estar ausente o vacío
  sin error; si tiene valor, debe cumplir su tipo y sus límites.
- `false`, `0` y `""` no son ausencia: `false` y `0` son valores válidos según su tipo.
- Un campo desactivado no se envía, no se valida y no genera casos.
- La expectativa de cada caso sale de `validar_valor`, es decir, de la propia declaración.

Este módulo no hace E/S. Lo usan el esquema (al cargar), el editor (al guardar), el motor (al
construir solicitudes) y el generador de matrices (al crear casos).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import date, timedelta
from decimal import Decimal
from typing import Final

from natxajo_auditor.pruebas.modelo import (
    MAX_TEXTO_CAMPO,
    CampoPersonalizado,
    Formulario,
    TipoCampo,
)

# Valores de prueba fijos. Ningún dato real de personas.
_TEXTO_DE_PRUEBA: Final = "valor-de-prueba"
_CORREO_DE_PRUEBA: Final = "prueba@example.com"
_FECHA_DE_PRUEBA: Final = date(2026, 1, 1)
# Solo dígitos ASCII: \d también casa dígitos de otros alfabetos, que Decimal convierte en silencio.
NUMERO_DECIMAL: Final = re.compile(r"-?[0-9]{1,15}(?:\.[0-9]{1,6})?")
FECHA_ISO: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_CORREO: Final = re.compile(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_BOOLEANOS: Final = ("true", "false")
_LONGITUD_CORREO: Final = 254


@dataclass(frozen=True)
class Veredicto:
    """Resultado de validar un valor. `motivo` es un texto fijo que no repite el valor."""

    valido: bool
    motivo: str


def _ok(motivo: str) -> Veredicto:
    return Veredicto(True, motivo)


def _no(motivo: str) -> Veredicto:
    return Veredicto(False, motivo)


def validar_valor(campo: CampoPersonalizado, valor: str | None) -> Veredicto:
    """Valida un valor de campo según su estado (ausente, vacío o valor) y su tipo."""
    if valor is None:
        return _ok("opcional ausente") if not campo.obligatorio else _no("obligatorio ausente")
    if valor == "":
        return _ok("opcional vacío") if not campo.obligatorio else _no("obligatorio vacío")
    validador = _VALIDADORES[campo.tipo]
    return validador(campo, valor)


def _validar_texto(campo: CampoPersonalizado, valor: str) -> Veredicto:
    minimo = campo.longitud_minima or 0
    maximo = campo.longitud_maxima if campo.longitud_maxima is not None else MAX_TEXTO_CAMPO
    if any(ord(c) < 32 or ord(c) == 127 for c in valor):
        return _no("texto con caracteres de control")
    if not minimo <= len(valor) <= maximo:
        return _no("texto fuera de los límites de longitud")
    return _ok("texto válido")


def _validar_correo(campo: CampoPersonalizado, valor: str) -> Veredicto:
    if len(valor) > _LONGITUD_CORREO or _CORREO.fullmatch(valor) is None:
        return _no("correo con formato no válido")
    return _ok("correo válido")


def _validar_numero(campo: CampoPersonalizado, valor: str) -> Veredicto:
    if NUMERO_DECIMAL.fullmatch(valor) is None:
        return _no("número no válido")
    numero = Decimal(valor)
    if campo.minimo is not None and numero < campo.minimo:
        return _no("número fuera de los límites")
    if campo.maximo is not None and numero > campo.maximo:
        return _no("número fuera de los límites")
    return _ok("número válido")


def _validar_seleccion(campo: CampoPersonalizado, valor: str) -> Veredicto:
    if valor not in {opcion.valor for opcion in campo.opciones}:
        return _no("opción no permitida")
    return _ok("opción válida")


def _validar_fecha(campo: CampoPersonalizado, valor: str) -> Veredicto:
    if FECHA_ISO.fullmatch(valor) is None:
        return _no("fecha no válida")
    try:
        fecha = date.fromisoformat(valor)
    except ValueError:
        return _no("fecha no válida")
    if campo.fecha_minima is not None and fecha < campo.fecha_minima:
        return _no("fecha fuera de los límites")
    if campo.fecha_maxima is not None and fecha > campo.fecha_maxima:
        return _no("fecha fuera de los límites")
    return _ok("fecha válida")


def _validar_booleano(campo: CampoPersonalizado, valor: str) -> Veredicto:
    if valor not in _BOOLEANOS:
        return _no("booleano debe ser true o false")
    return _ok("booleano válido")


_VALIDADORES: Final = {
    TipoCampo.TEXTO: _validar_texto,
    TipoCampo.CORREO: _validar_correo,
    TipoCampo.NUMERO: _validar_numero,
    TipoCampo.SELECCION: _validar_seleccion,
    TipoCampo.FECHA: _validar_fecha,
    TipoCampo.BOOLEANO: _validar_booleano,
}


# ----- Valores de prueba ----------------------------------------------------------------------


def valor_de_prueba(campo: CampoPersonalizado) -> str:
    """Un valor válido del tipo del campo, dentro de sus límites."""
    if campo.tipo is TipoCampo.TEXTO:
        texto = _TEXTO_DE_PRUEBA
        minimo = campo.longitud_minima or 0
        if len(texto) < minimo:
            texto = texto.ljust(minimo, "x")
        if campo.longitud_maxima is not None:
            texto = texto[: campo.longitud_maxima]
        return texto
    if campo.tipo is TipoCampo.CORREO:
        return _CORREO_DE_PRUEBA
    if campo.tipo is TipoCampo.NUMERO:
        for candidato in _candidatos_numero(campo):
            if validar_valor(campo, candidato).valido:
                return candidato
        raise ValueError("sin valor de prueba válido para el campo numérico")
    if campo.tipo is TipoCampo.SELECCION:
        return campo.opciones[0].valor
    if campo.tipo is TipoCampo.FECHA:
        fecha = _FECHA_DE_PRUEBA
        if campo.fecha_minima is not None and fecha < campo.fecha_minima:
            fecha = campo.fecha_minima
        if campo.fecha_maxima is not None and fecha > campo.fecha_maxima:
            fecha = campo.fecha_maxima
        return fecha.isoformat()
    return "true"


def _candidatos_numero(campo: CampoPersonalizado) -> list[str]:
    candidatos = ["1"]
    if campo.minimo is not None:
        candidatos.append(texto_decimal(campo.minimo))
    if campo.maximo is not None:
        candidatos.append(texto_decimal(campo.maximo))
    return candidatos


def valor_base(campo: CampoPersonalizado) -> str | None:
    """Valor de la línea base: el predeterminado si existe; si no, un valor de prueba para los
    obligatorios y la ausencia para los opcionales. Los campos desactivados no tienen línea base."""
    if not campo.activo:
        return None
    if campo.predeterminado is not None:
        return campo.predeterminado
    return valor_de_prueba(campo) if campo.obligatorio else None


def valores_base(campos: Iterable[CampoPersonalizado]) -> dict[str, str | None]:
    """Línea base de los campos activos, por identificador. Los desactivados no aparecen."""
    return {c.id: valor_base(c) for c in campos if c.activo}


def valores_base_de(formulario: Formulario) -> dict[str, str | None]:
    return valores_base(formulario.campos_personalizados)


def campos_activos(formulario: Formulario) -> tuple[CampoPersonalizado, ...]:
    return tuple(c for c in formulario.campos_personalizados if c.activo)


# ----- Casos por campo ------------------------------------------------------------------------


def casos_del_campo(campo: CampoPersonalizado) -> list[tuple[str, str | None]]:
    """Pares (sufijo del identificador del caso, valor a enviar) para un campo activo.

    Cada par prueba una sola propiedad: el resto de campos conserva su línea base. El resultado
    esperado no se escribe aquí: lo decide `validar_valor` con la declaración del campo.
    """
    casos: list[tuple[str, str | None]] = []
    if campo.obligatorio:
        casos.append(("obligatorio-ausente", None))
        casos.append(("obligatorio-vacio", ""))
    else:
        casos.append(("opcional-omitido", None))
        casos.append(("opcional-vacio", ""))
    casos.append(("valor-valido", valor_de_prueba(campo)))
    if campo.tipo is TipoCampo.BOOLEANO:
        casos.append(("falso", "false"))
        casos.append(("tipo-incorrecto", "quizas"))
    elif campo.tipo is TipoCampo.NUMERO:
        casos.append(("cero", "0"))
        casos.append(("tipo-incorrecto", "no-numero"))
        fuera = _fuera_de_limites_numero(campo)
        if fuera is not None:
            casos.append(("fuera-de-limites", fuera))
    elif campo.tipo is TipoCampo.SELECCION:
        casos.append(("opcion-no-permitida", _opcion_inexistente(campo)))
    elif campo.tipo is TipoCampo.FECHA:
        casos.append(("tipo-incorrecto", "2026-13-45"))
        fuera = _fuera_de_limites_fecha(campo)
        if fuera is not None:
            casos.append(("fuera-de-limites", fuera))
    elif campo.tipo is TipoCampo.CORREO:
        casos.append(("tipo-incorrecto", "no-es-un-correo"))
    else:
        if campo.longitud_maxima is not None:
            casos.append(("fuera-de-limites", "x" * (campo.longitud_maxima + 1)))
        elif campo.longitud_minima is not None and campo.longitud_minima >= 2:
            casos.append(("fuera-de-limites", "x" * (campo.longitud_minima - 1)))
        casos.append(("tipo-incorrecto", "\x01"))
    return casos


def _fuera_de_limites_numero(campo: CampoPersonalizado) -> str | None:
    if campo.maximo is not None:
        return texto_decimal(campo.maximo + 1)
    if campo.minimo is not None:
        return texto_decimal(campo.minimo - 1)
    return None


def _fuera_de_limites_fecha(campo: CampoPersonalizado) -> str | None:
    if campo.fecha_maxima is not None:
        return (campo.fecha_maxima + timedelta(days=1)).isoformat()
    if campo.fecha_minima is not None:
        return (campo.fecha_minima - timedelta(days=1)).isoformat()
    return None


def _opcion_inexistente(campo: CampoPersonalizado) -> str:
    existentes = {o.valor for o in campo.opciones}
    candidato = "opcion-inexistente"
    while candidato in existentes:
        candidato += "x"
    return candidato


def texto_decimal(numero: Decimal) -> str:
    """Notación decimal sin exponente ni ceros sobrantes."""
    texto = format(numero, "f")
    if "." in texto:
        texto = texto.rstrip("0").rstrip(".")
    return texto or "0"


# ----- Definición -----------------------------------------------------------------------------


def errores_de_definicion(campo: CampoPersonalizado) -> list[str]:
    """Incoherencias internas de un campo: límites invertidos, opciones y predeterminados no válidos.
    Devuelve mensajes sin valores, para que un error no refleje datos del archivo."""
    errores: list[str] = []
    if (
        campo.longitud_minima is not None
        and campo.longitud_maxima is not None
        and campo.longitud_minima > campo.longitud_maxima
    ):
        errores.append("la longitud mínima supera a la máxima")
    if campo.minimo is not None and campo.maximo is not None and campo.minimo > campo.maximo:
        errores.append("el mínimo supera al máximo")
    if (
        campo.fecha_minima is not None
        and campo.fecha_maxima is not None
        and campo.fecha_minima > campo.fecha_maxima
    ):
        errores.append("la fecha mínima supera a la máxima")
    if campo.tipo is TipoCampo.SELECCION:
        if not campo.opciones:
            errores.append("un campo de selección necesita al menos una opción")
        valores = [o.valor for o in campo.opciones]
        if len(set(valores)) != len(valores):
            errores.append("hay opciones con el mismo valor")
        etiquetas = [o.etiqueta.casefold() for o in campo.opciones]
        if len(set(etiquetas)) != len(etiquetas):
            errores.append("hay opciones con la misma etiqueta")
    if (
        campo.predeterminado is not None
        and campo.activo
        and not validar_valor(campo, campo.predeterminado).valido
    ):
        errores.append("el valor predeterminado no cumple el tipo y los límites del campo")
    return errores


def mapa_nombres(campos: Iterable[CampoPersonalizado]) -> Mapping[str, str]:
    """Nombre real del campo en la solicitud, por identificador. Solo campos activos."""
    return {c.id: c.nombre for c in campos if c.activo}
