"""Autorización de objetivos con direcciones públicas: validación, caducidad y estado.

Hay tres registros distintos y el código los mantiene separados:

- La declaración: el administrador afirma que tiene permiso para probar el objetivo. Lleva referencia,
  motivo y caducidad. El sistema la registra; no comprueba que sea cierta.
- La verificación técnica: prueba de que quien controla el nombre o la dirección es quien pide la prueba.
  Demuestra control técnico. No demuestra permiso legal para auditar una aplicación, por eso nunca
  sustituye a la declaración.
- La revocación: detiene las siguientes peticiones. Una declaración nueva necesita su propia verificación:
  la anterior no vuelve a tener efecto.

Un destino público solo se contacta con una declaración vigente, verificada para esa misma declaración, y
solo contra las direcciones que la verificación recogió.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.core.secretos import tiene_forma_de_secreto
from natxajo_auditor.pruebas.politica import ClaseDireccion, clasificar

CADUCIDAD_MINIMA_DIAS: Final = 1
CADUCIDAD_MAXIMA_DIAS: Final = 90
CADUCIDAD_POR_DEFECTO_DIAS: Final = 30
_SHA256: Final = re.compile(r"[0-9a-f]{64}")

ESTADO_VIGENTE: Final = "vigente"


@dataclass(frozen=True)
class Declaracion:
    """Declaración registrada: quién, cuándo, con qué referencia y hasta cuándo."""

    id: str
    origen: str
    referencia: str
    motivo: str
    declarada_por: str
    declarada_en: str
    expira_en: str
    evidencia_sha256: str | None


@dataclass(frozen=True)
class Verificacion:
    """Control técnico comprobado para una declaración, con las direcciones que recogió."""

    id: str
    metodo: str
    direcciones: frozenset[str]
    verificada_por: str
    verificada_en: str


@dataclass(frozen=True)
class EstadoAutorizacion:
    """Estado de la autorización de un objetivo en un instante. Solo `vigente` permite contactar
    direcciones públicas, y únicamente las de su verificación."""

    estado: str
    motivo: str
    declaracion: Declaracion | None
    verificacion: Verificacion | None

    @property
    def direcciones(self) -> frozenset[str]:
        if self.estado != ESTADO_VIGENTE or self.verificacion is None:
            return frozenset()
        return self.verificacion.direcciones


def validar_referencia(texto: str) -> str:
    """Referencia de la autorización (ticket, contrato, expediente): de 3 a 120 caracteres, sin saltos."""
    limpio = texto.strip()
    if not 3 <= len(limpio) <= 120 or any(ord(ch) < 32 for ch in limpio):
        raise ValidationError(
            "la referencia de la autorización debe tener entre 3 y 120 caracteres"
        )
    if tiene_forma_de_secreto(limpio):
        # El mensaje no repite el texto: podría contener la credencial que se intentó guardar.
        raise ValidationError(
            "la referencia de la autorización no puede contener credenciales: use un identificador"
        )
    return limpio


def validar_caducidad(dias: int | None, *, por_defecto: int) -> int:
    """Días de vigencia. Sin valor se usa el de configuración. Fuera de 1 a 90 se rechaza, también el
    valor por defecto: la configuración ya lo limita, pero esta función no debe confiar en ello."""
    if isinstance(por_defecto, bool) or not isinstance(por_defecto, int):
        raise ValidationError("la caducidad por defecto debe ser un número entero de días")
    if not CADUCIDAD_MINIMA_DIAS <= por_defecto <= CADUCIDAD_MAXIMA_DIAS:
        raise ValidationError(
            f"la caducidad por defecto debe estar entre {CADUCIDAD_MINIMA_DIAS} y "
            f"{CADUCIDAD_MAXIMA_DIAS} días"
        )
    if dias is None:
        return por_defecto
    if isinstance(dias, bool) or not isinstance(dias, int):
        raise ValidationError("la caducidad debe ser un número entero de días")
    if not CADUCIDAD_MINIMA_DIAS <= dias <= CADUCIDAD_MAXIMA_DIAS:
        raise ValidationError(
            f"la caducidad debe estar entre {CADUCIDAD_MINIMA_DIAS} y {CADUCIDAD_MAXIMA_DIAS} días"
        )
    return dias


def validar_evidencia(valor: str | None) -> str | None:
    """Huella SHA-256 de un documento de autorización adjunto. El documento no se guarda, solo su huella."""
    if valor is None:
        return None
    limpio = valor.strip().lower()
    if not _SHA256.fullmatch(limpio):
        raise ValidationError(
            "la huella de la evidencia debe ser un SHA-256 en hexadecimal (64 caracteres)"
        )
    return limpio


def direcciones_publicas(direcciones: Iterable[str]) -> frozenset[str]:
    return frozenset(d for d in direcciones if clasificar(d) is ClaseDireccion.PUBLICA)


def evaluar_estado(
    declaracion: Declaracion | None,
    revocada: bool,
    verificacion: Verificacion | None,
    ahora: str,
) -> EstadoAutorizacion:
    """Estado de la autorización. `ahora` y las fechas van en el mismo formato ISO UTC de `to_iso`, así
    que comparar como texto coincide con comparar instantes."""
    if declaracion is None:
        return EstadoAutorizacion(
            "sin_declaracion",
            "no hay una declaración de autorización para este objetivo",
            None,
            None,
        )
    if revocada:
        return EstadoAutorizacion(
            "revocada",
            "la autorización del objetivo fue revocada: declare una nueva y verifíquela",
            declaracion,
            None,
        )
    if declaracion.expira_en <= ahora:
        return EstadoAutorizacion(
            "caducada",
            "la autorización del objetivo caducó: declare una nueva y verifíquela",
            declaracion,
            None,
        )
    if verificacion is None:
        return EstadoAutorizacion(
            "sin_verificacion",
            "la declaración no tiene verificación técnica: compruebe el control del objetivo",
            declaracion,
            None,
        )
    return EstadoAutorizacion(ESTADO_VIGENTE, "", declaracion, verificacion)
