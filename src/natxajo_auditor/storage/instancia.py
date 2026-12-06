"""Bloqueo de instancia: solo un proceso de la plataforma tiene abierta la base de datos.

El núcleo toma el bloqueo antes de abrir la base (Kernel.start) y lo libera al parar. Si el proceso
termina de forma abrupta, el sistema operativo libera el bloqueo, así que no queda uno viejo. Una
segunda instancia recibe StorageError sin tocar la base.

El bloqueo se toma sobre un archivo dentro de la carpeta de almacenamiento. En Windows se usa
msvcrt.locking y en los demás sistemas, fcntl.flock. Los dos caminos son distintos: el de Windows
solo se puede comprobar en Windows.

El bloqueo protege frente a otros procesos. Dentro del proceso, este módulo lleva además un registro
de los bloqueos tomados aquí (`bloqueado_en_este_proceso`). Así un núcleo interno que comparte el
proceso solo puede arrancar si el proceso ya tiene la instancia; uno ajeno al proceso se rechaza.
"""

from __future__ import annotations

import os
import sys
import threading
from pathlib import Path
from typing import IO, Final

from natxajo_auditor.core.exceptions import StorageError

NOMBRE_BLOQUEO: Final = "natxajo.lock"
MENSAJE_OCUPADO: Final = (
    "Otra instancia de NATXAJO tiene abierta la base de datos. "
    "Ciérrela antes de continuar; no se ha cambiado nada."
)

if sys.platform == "win32":
    import msvcrt

    def _bloquear(archivo: IO[bytes]) -> None:
        archivo.seek(0)
        msvcrt.locking(archivo.fileno(), msvcrt.LK_NBLCK, 1)

    def _desbloquear(archivo: IO[bytes]) -> None:
        archivo.seek(0)
        msvcrt.locking(archivo.fileno(), msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _bloquear(archivo: IO[bytes]) -> None:
        fcntl.flock(archivo.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _desbloquear(archivo: IO[bytes]) -> None:
        fcntl.flock(archivo.fileno(), fcntl.LOCK_UN)


_CERROJO_REGISTRO: Final = threading.Lock()
# Rutas de bloqueos que este proceso tiene tomados. Solo las anota BloqueoInstancia.
_TENIDOS: set[str] = set()


def _clave(ruta: Path) -> str:
    return os.path.normcase(str(ruta.resolve()))


def bloqueado_en_este_proceso(ruta: Path) -> bool:
    """True si este proceso tiene tomado el bloqueo de esa ruta. Un bloqueo ajeno no cuenta."""
    with _CERROJO_REGISTRO:
        return _clave(ruta) in _TENIDOS


class BloqueoInstancia:
    """Exclusión entre instancias sobre un archivo de bloqueo."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._archivo: IO[bytes] | None = None

    @property
    def adquirido(self) -> bool:
        return self._archivo is not None

    def adquirir(self) -> None:
        """Toma el bloqueo o lanza StorageError si otra instancia lo tiene."""
        if self._archivo is not None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        archivo = self.path.open("a+b")
        try:
            _bloquear(archivo)
        except OSError as exc:
            archivo.close()
            raise StorageError(MENSAJE_OCUPADO) from exc
        self._archivo = archivo
        with _CERROJO_REGISTRO:
            _TENIDOS.add(_clave(self.path))

    def liberar(self) -> None:
        """Libera el bloqueo. No hace nada si no se tenía."""
        archivo, self._archivo = self._archivo, None
        if archivo is None:
            return
        try:
            _desbloquear(archivo)
        finally:
            archivo.close()
            with _CERROJO_REGISTRO:
                _TENIDOS.discard(_clave(self.path))
