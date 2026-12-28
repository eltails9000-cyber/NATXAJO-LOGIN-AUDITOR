"""Archivo de la clave de recuperación: dónde puede guardarse y cómo se lee. Lo usan la terminal y la CLI.

La clave nunca se guarda dentro de la carpeta de la plataforma: quien copiara la base se llevaría también la clave.
"""

from __future__ import annotations

import contextlib
from pathlib import Path
from typing import BinaryIO, Final

from natxajo_auditor.core.clave_recuperacion import CLAVE_EN_TEXTO
from natxajo_auditor.core.exceptions import ValidationError
from natxajo_auditor.core.utilities import create_private_exclusive

_TAMANO_MAXIMO: Final = 8192


class ArchivoReservado:
    """Archivo ya creado y vacío. Se reserva antes de generar la clave: si la ruta no sirve, la clave anterior no se
    ha anulado todavía."""

    def __init__(self, ruta: Path, raiz: Path) -> None:
        self.ruta = _ruta_permitida(ruta, raiz)
        try:
            self._abierto: BinaryIO = create_private_exclusive(self.ruta)
        except FileExistsError as exc:
            raise ValidationError(f"el archivo ya existe y no se sobrescribe: {self.ruta}") from exc
        except OSError as exc:
            raise ValidationError(f"no se puede crear el archivo: {self.ruta}") from exc

    def escribir(self, clave: str, cuenta: str, identificador: str, caduca: str) -> None:
        # Fin de línea de Windows y marca UTF-8: así el Bloc de notas de Windows 10 muestra bien las tildes.
        texto = "\r\n".join(
            (
                "NATXAJO · Clave de recuperación",
                "",
                f"Cuenta: {cuenta}",
                f"Clave: {clave}",
                f"Identificador: {identificador}",
                f"Caduca: {caduca}",
                "",
                "Sirve una sola vez para poner una contraseña nueva a esta cuenta. Quien la tenga y pueda",
                "usar este equipo puede tomar la cuenta. Guárdela fuera del equipo y borre este archivo.",
                "",
                f"Para usarla: natxajo recuperacion clave usar --usuario {cuenta}",
                "",
            )
        )
        with self._abierto as abierto:
            abierto.write(texto.encode("utf-8-sig"))

    def descartar(self) -> None:
        """Quita el archivo reservado cuando la clave no llegó a generarse."""
        with contextlib.suppress(OSError):
            self._abierto.close()
        with contextlib.suppress(OSError):
            self.ruta.unlink(missing_ok=True)


def leer_clave(ruta: Path) -> str:
    """Clave escrita en un archivo creado por la plataforma, o en uno de texto que solo contenga la clave."""
    try:
        with ruta.expanduser().open("rb") as abierto:
            datos = abierto.read(_TAMANO_MAXIMO + 1)
    except OSError as exc:
        raise ValidationError(f"no se puede leer el archivo: {ruta}") from exc
    if len(datos) > _TAMANO_MAXIMO:
        raise ValidationError("el archivo es demasiado grande para contener solo la clave")
    # La clave es ASCII. El resto del texto puede venir en otra codificación si se guardó de nuevo a mano.
    encontradas = set(CLAVE_EN_TEXTO.findall(datos.decode(_codificacion(datos), errors="replace")))
    if len(encontradas) != 1:
        raise ValidationError("el archivo debe contener una clave de recuperación, y solo una")
    return str(encontradas.pop())


def _codificacion(datos: bytes) -> str:
    # El Bloc de notas y PowerShell 5.1 pueden guardar en UTF-16.
    return "utf-16" if datos[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"


def _ruta_permitida(ruta: Path, raiz: Path) -> Path:
    # resolve() sigue enlaces y uniones: un enlace externo que apunte a la instalación también se rechaza.
    destino = ruta.expanduser().resolve()
    if destino.is_relative_to(raiz.resolve()):
        raise ValidationError(
            "la clave no puede guardarse dentro de la carpeta de la plataforma: quien copiara la base se "
            "llevaría también la clave. Elija otra carpeta, mejor en un dispositivo externo"
        )
    if not destino.parent.is_dir():
        raise ValidationError(f"la carpeta no existe: {destino.parent}")
    return destino
