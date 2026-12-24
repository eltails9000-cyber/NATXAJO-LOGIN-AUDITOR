"""Autoridades propias para TLS en laboratorios autorizados.

Archivo `config/pruebas/autoridades.json`:

    {"version": 1, "autoridades": [{"origen": "https://127.0.0.1:8443", "archivo": "ca-laboratorio.pem"}]}

- `origen` debe ser un origen https canónico. La autoridad solo se usa para ese origen.
- `archivo` es un nombre simple dentro de config/pruebas (sin rutas), en PEM, con un certificado.
- Una configuración inválida impide la ejecución: nunca se cae a la verificación por defecto del
  sistema ni se desactiva la verificación. La verificación de cadena y de nombre sigue activa.
- Sin este archivo, el motor usa el almacén de confianza del sistema.
"""

from __future__ import annotations

import re
import ssl
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.pruebas.esquema import MAX_ARCHIVO_BYTES, leer_json
from natxajo_auditor.pruebas.objetivos import normalizar_origen

ARCHIVO_AUTORIDADES: Final = "autoridades.json"
_CLAVES_RAIZ: Final = frozenset({"version", "autoridades"})
_CLAVES_ENTRADA: Final = frozenset({"origen", "archivo"})
_NOMBRE_PEM: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.pem")
_CABECERA_CERTIFICADO: Final = "-----BEGIN CERTIFICATE-----"


def cargar_autoridades(carpeta_pruebas: Path) -> dict[str, Path]:
    """Mapa origen canónico -> archivo PEM. Lanza ValidationError si la configuración no es válida."""
    datos = leer_json(carpeta_pruebas / ARCHIVO_AUTORIDADES)
    if datos is None:
        return {}
    _solo_claves(datos, _CLAVES_RAIZ, ARCHIVO_AUTORIDADES)
    if datos.get("version") != 1:
        raise ValidationError(f"{ARCHIVO_AUTORIDADES}: version debe ser 1")
    entradas = datos.get("autoridades", [])
    if not isinstance(entradas, list):
        raise ValidationError(f"{ARCHIVO_AUTORIDADES}: autoridades debe ser una lista")
    resultado: dict[str, Path] = {}
    for entrada in entradas:
        if not isinstance(entrada, dict):
            raise ValidationError(f"{ARCHIVO_AUTORIDADES}: cada autoridad debe ser un objeto")
        _solo_claves(entrada, _CLAVES_ENTRADA, ARCHIVO_AUTORIDADES)
        origen = normalizar_origen(_texto(entrada, "origen")).texto
        if not origen.startswith("https://"):
            raise ValidationError(
                f"{ARCHIVO_AUTORIDADES}: la autoridad solo aplica a orígenes https"
            )
        if origen in resultado:
            raise ValidationError(f"{ARCHIVO_AUTORIDADES}: origen repetido: {origen}")
        resultado[origen] = _archivo_pem(carpeta_pruebas, _texto(entrada, "archivo"))
    return resultado


def contexto_para(origen: str, autoridades: dict[str, Path]) -> ssl.SSLContext | None:
    """Contexto de verificación con solo la autoridad configurada, o None si el origen no tiene una."""
    ruta = autoridades.get(origen)
    if ruta is None:
        return None
    try:
        contexto = ssl.create_default_context(cafile=str(ruta))
        # Mismo mínimo que el contexto por defecto de las pruebas: TLS 1.2, fijado de forma explícita.
        contexto.minimum_version = ssl.TLSVersion.TLSv1_2
        return contexto
    except (ssl.SSLError, OSError):
        raise ValidationError(
            f"la autoridad configurada para {origen} no es un certificado PEM válido"
        ) from None


def _archivo_pem(carpeta: Path, nombre: str) -> Path:
    if _NOMBRE_PEM.fullmatch(nombre) is None:
        raise ValidationError(
            f"{ARCHIVO_AUTORIDADES}: el archivo debe ser un nombre .pem dentro de config/pruebas"
        )
    ruta = carpeta / nombre
    if not ruta.is_file():
        raise ValidationError(f"la autoridad '{nombre}' no existe en config/pruebas")
    if ruta.stat().st_size > MAX_ARCHIVO_BYTES:
        raise ValidationError(f"la autoridad '{nombre}' supera el tamaño permitido")
    if _CABECERA_CERTIFICADO not in ruta.read_text(encoding="utf-8", errors="replace"):
        raise ValidationError(f"la autoridad '{nombre}' no contiene un certificado PEM")
    return ruta


def _texto(entrada: dict[str, Any], clave: str) -> str:
    valor = entrada.get(clave)
    if not isinstance(valor, str) or not valor.strip():
        raise ValidationError(f"{ARCHIVO_AUTORIDADES}: falta el campo '{clave}'")
    return valor.strip()


def _solo_claves(datos: Mapping[str, Any], permitidas: frozenset[str], archivo: str) -> None:
    desconocidas = sorted(set(datos) - permitidas)
    if desconocidas:
        raise ValidationError(f"{archivo}: claves no admitidas: {', '.join(desconocidas)}")
