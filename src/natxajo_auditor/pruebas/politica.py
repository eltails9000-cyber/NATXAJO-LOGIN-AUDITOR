"""Política de destinos: qué direcciones puede contactar el motor HTTP.

Las direcciones de laboratorio (bucle local o redes privadas, RFC 1918 y ULA) se admiten sin autorización
adicional. Cualquier dirección pública o de espacio compartido (100.64.0.0/10) solo se contacta si una
autorización declarada y verificada la cubre (ver autorizaciones.py). Las direcciones multicast,
reservadas, de enlace local y no especificadas no se admiten nunca.

La política se evalúa dos veces: al registrar el objetivo y antes de cada ejecución, y otra vez en
cada petición, sobre las direcciones que el nombre resuelve en ese momento. Así un cambio de DNS no
permite contactar una dirección pública que la política no admite.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from enum import StrEnum

from natxajo_auditor.core.exceptions import ValidationError


class ClaseDireccion(StrEnum):
    BUCLE_LOCAL = "bucle_local"
    PRIVADA = "privada"
    PUBLICA = "publica"
    NO_ADMITIDA = "no_admitida"


class PoliticaDestinoError(ValidationError):
    """El destino no cumple la política de direcciones."""


def clasificar(direccion: str) -> ClaseDireccion:
    """Clase de una dirección IP. Un texto que no es una IP se trata como no admitido."""
    try:
        ip = ipaddress.ip_address(direccion)
    except ValueError:
        return ClaseDireccion.NO_ADMITIDA
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    # El bucle local va antes que las reservadas: ipaddress marca ::1 como reservada (bloque ::/8).
    if ip.is_loopback:
        return ClaseDireccion.BUCLE_LOCAL
    if ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved:
        return ClaseDireccion.NO_ADMITIDA
    if ip.is_private:
        return ClaseDireccion.PRIVADA
    return ClaseDireccion.PUBLICA


def evaluar(
    direcciones: Iterable[str],
    *,
    publicas_verificadas: frozenset[str] = frozenset(),
) -> None:
    """Acepta las direcciones o lanza PoliticaDestinoError con la razón.

    Sin direcciones no hay destino que probar. Las direcciones públicas solo se aceptan si están en
    `publicas_verificadas`, que recoge la verificación técnica vigente del objetivo. Ninguna dirección
    no admitida se acepta nunca, esté o no verificada.
    """
    clases = {direccion: clasificar(direccion) for direccion in direcciones}
    if not clases:
        raise PoliticaDestinoError("el objetivo no resuelve a ninguna dirección")
    no_admitidas = sorted(d for d, clase in clases.items() if clase is ClaseDireccion.NO_ADMITIDA)
    if no_admitidas:
        raise PoliticaDestinoError(
            "dirección no admitida (multicast, reservada, enlace local o no especificada): "
            + ", ".join(no_admitidas)
        )
    sin_verificar = sorted(
        d
        for d, clase in clases.items()
        if clase is ClaseDireccion.PUBLICA and d not in publicas_verificadas
    )
    if sin_verificar:
        raise PoliticaDestinoError(
            "destino público: "
            + ", ".join(sin_verificar)
            + ". Solo se contacta con una autorización declarada y verificada para esas direcciones"
        )
