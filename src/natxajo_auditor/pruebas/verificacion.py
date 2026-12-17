"""Verificación técnica: prueba de que quien pide la prueba controla el nombre o las direcciones del objetivo.

Demuestra control técnico, no permiso legal. Superar una verificación no sustituye la declaración de
autorización (ver autorizaciones.py), y una declaración no sustituye a la verificación.

Dos métodos:

- dns_txt: el administrador publica un TXT en `_natxajo-verificacion.<host>` con el valor
  `natxajo-verificacion=<token>`. La consulta va al DNS: el objetivo no se contacta. No sirve para una
  dirección IP, porque una IP no tiene registros DNS que controlar.
- http_token: el objetivo sirve el token como cuerpo de `/.well-known/natxajo-verificacion.txt`. Exige
  HTTPS, con el certificado verificado contra el nombre: sobre HTTP en claro, quien estuviera en la ruta
  podría responder por el objetivo. Cada dirección admisible del nombre se contacta por separado, fijada a
  esa dirección, sin seguir redirecciones. Antes de cualquier conexión hace falta confirmación explícita.

El token se muestra una sola vez. El sistema guarda solo su huella SHA-256 y nunca lo escribe en auditoría.
"""

from __future__ import annotations

import hmac
import importlib
import ipaddress
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Final

from natxajo_auditor.core.contracts import (
    METODO_VERIFICACION_DNS,
    METODO_VERIFICACION_HTTP,
    METODOS_VERIFICACION,
)
from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.core.utilities import sha256_bytes
from natxajo_auditor.pruebas.objetivos import Origen

METODO_DNS: Final = METODO_VERIFICACION_DNS
METODO_HTTP: Final = METODO_VERIFICACION_HTTP
METODOS: Final = METODOS_VERIFICACION
CADUCIDAD_DESAFIO: Final = timedelta(hours=24)
PREFIJO_DNS: Final = "_natxajo-verificacion."
CLAVE_TXT: Final = "natxajo-verificacion="
RUTA_VERIFICACION: Final = "/.well-known/natxajo-verificacion.txt"
PLAZO_DNS_S: Final = 5.0

# Consulta de registros TXT de un nombre. Las pruebas la sustituyen: nunca se usa DNS real en ellas.
ConsultaTxt = Callable[[str], list[str]]


class VerificacionFallida(ValidationError):
    """La verificación no se cumplió. El motivo es un texto corto, sin contenido del objetivo."""


@dataclass(frozen=True)
class Desafio:
    """Desafío emitido para una declaración. Solo guarda la huella del token."""

    id: str
    autorizacion_id: str
    metodo: str
    huella_token: str
    creado_por: str
    creado_en: str
    expira_en: str


def nuevo_token() -> str:
    return secrets.token_urlsafe(32)


def huella(texto: str) -> str:
    return sha256_bytes(texto.encode("utf-8"))


def nombre_dns(host: str) -> str:
    return PREFIJO_DNS + host


def es_direccion_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def validar_metodo(metodo: str, origen: Origen) -> str:
    """Comprueba que el método puede usarse con este origen. No contacta nada."""
    if metodo not in METODOS:
        raise ValidationError("método de verificación no admitido: use dns_txt o http_token")
    if metodo == METODO_DNS and es_direccion_ip(origen.host):
        raise ValidationError(
            "la verificación por DNS no sirve para una dirección IP: use http_token"
        )
    if metodo == METODO_HTTP and not origen.https:
        raise ValidationError("la verificación por HTTP exige HTTPS: el token viajaría sin cifrar")
    return metodo


def instrucciones(metodo: str, origen: Origen, token: str) -> dict[str, str]:
    """Lo que el administrador debe publicar en el objetivo para que la verificación se cumpla."""
    if metodo == METODO_DNS:
        return {"tipo": "TXT", "nombre": nombre_dns(origen.host), "valor": CLAVE_TXT + token}
    return {"url": origen.texto + RUTA_VERIFICACION, "cuerpo": token}


def coincide_txt(registros: list[str], huella_esperada: str) -> bool:
    """Un registro TXT coincide si su valor, tras la clave, tiene la huella del token."""
    for registro in registros:
        if not registro.startswith(CLAVE_TXT):
            continue
        if hmac.compare_digest(huella(registro[len(CLAVE_TXT) :]), huella_esperada):
            return True
    return False


def coincide_cuerpo(cuerpo: str, huella_esperada: str) -> bool:
    return hmac.compare_digest(huella(cuerpo.strip()), huella_esperada)


def consultar_txt_del_sistema(nombre: str) -> list[str]:
    """Registros TXT de un nombre, cada uno con sus cadenas unidas. Usa dnspython, cuya importación se
    hace aquí para que el resto del módulo no dependa de él. Sin registros devuelve una lista vacía."""
    try:
        dns_resolver = importlib.import_module("dns.resolver")
        dns_exception = importlib.import_module("dns.exception")
    except ImportError as exc:
        raise ValidationError("la verificación por DNS necesita la dependencia dnspython") from exc
    try:
        # search=False: el registro debe estar en el nombre exacto del objetivo, no en un sufijo de búsqueda
        # del sistema. Así no depende del valor por defecto de dnspython.
        respuesta = dns_resolver.resolve(nombre, "TXT", lifetime=PLAZO_DNS_S, search=False)
    except (dns_resolver.NXDOMAIN, dns_resolver.NoAnswer):
        return []
    except (dns_exception.DNSException, OSError) as exc:
        raise VerificacionFallida(
            f"no se pudo consultar el DNS del objetivo ({type(exc).__name__})"
        ) from None
    return [
        b"".join(cadena for cadena in registro.strings).decode("utf-8", errors="replace")
        for registro in respuesta
    ]
