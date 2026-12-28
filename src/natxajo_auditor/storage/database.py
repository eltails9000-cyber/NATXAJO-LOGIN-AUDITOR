"""Acceso a la base de datos. Esta capa es la única que conoce sqlite3.

Cada hilo usa su propia conexión SQLite, creada por él y cerrada por él. Ninguna conexión se comparte
entre hilos y no se desactiva la comprobación de hilo de sqlite3. El estado de las transacciones
(la transacción abierta y sus callbacks de after_commit) también es propio de cada hilo.

Otros motores podrían añadirse implementando los mismos métodos; hoy solo existe SQLite.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

from natxajo_auditor.core.exceptions import StorageError
from natxajo_auditor.core.utilities import create_private_exclusive

LOG = logging.getLogger(__name__)

# Espera máxima por un bloqueo de SQLite antes de fallar. Es el valor por defecto de sqlite3, explícito.
ESPERA_BLOQUEO_S = 5.0


class _EstadoHilo(threading.local):
    """Estado propio de cada hilo: su conexión y la transacción que tiene abierta."""

    def __init__(self) -> None:
        self.conexion: sqlite3.Connection | None = None
        # None: no hay transacción abierta en este hilo. Lista: callbacks de la transacción actual.
        self.despues_de_confirmar: list[Callable[[], None]] | None = None


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._estado = _EstadoHilo()
        # Protege el registro de conexiones abiertas y la marca de apertura, compartidos por los hilos.
        self._cerrojo = threading.Lock()
        self._conexiones: set[sqlite3.Connection] = set()
        self._abierta = False

    def open(self) -> None:
        if self._abierta:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            # Una base nueva nace solo para el propietario (POSIX). Si ya existe, no se toca.
            with suppress(FileExistsError):
                create_private_exclusive(self.path).close()
        except OSError as exc:
            raise StorageError(f"No se pudo abrir la base de datos: {exc}") from exc
        with self._cerrojo:
            self._abierta = True
        try:
            self._conexion_del_hilo()
        except BaseException:
            with self._cerrojo:
                self._abierta = False
            raise

    @property
    def connection(self) -> sqlite3.Connection:
        """Conexión del hilo que la pide. La crea la primera vez que el hilo la usa."""
        return self._conexion_del_hilo()

    def execute(self, sql: str, params: Sequence[Any] = ()) -> None:
        try:
            self.connection.execute(sql, tuple(params))
        except sqlite3.Error as exc:
            raise StorageError(f"Error de base de datos: {exc}") from exc

    def fetchall(self, sql: str, params: Sequence[Any] = ()) -> list[tuple[Any, ...]]:
        try:
            return list(self.connection.execute(sql, tuple(params)).fetchall())
        except sqlite3.Error as exc:
            raise StorageError(f"Error de base de datos: {exc}") from exc

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Transacción atómica: se confirma si todo va bien y se revierte si algo falla.

        Los callbacks de after_commit se ejecutan solo después de confirmar. Si la transacción
        se revierte, se descartan. Las transacciones anidadas no están admitidas. Cualquier salida
        del bloque, incluida una excepción o un fallo al confirmar, deja la conexión del hilo sin
        transacción abierta.
        """
        estado = self._estado
        if estado.despues_de_confirmar is not None:
            raise StorageError("las transacciones anidadas no están admitidas")
        connection = self.connection
        if connection.in_transaction:
            raise StorageError("no se puede abrir una transacción dentro de otra")
        try:
            connection.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError as exc:
            # Otra escritura retuvo la base más de ESPERA_BLOQUEO_S. Aún no se ha cambiado nada. Se envuelve para
            # que la CLI y la terminal lo muestren como un error de la plataforma, no como una traza.
            raise StorageError(
                f"la base de datos está ocupada o no está disponible; inténtelo de nuevo ({exc})"
            ) from exc
        estado.despues_de_confirmar = []
        try:
            yield connection
            connection.execute("COMMIT")
        except BaseException:
            estado.despues_de_confirmar = None
            self._revertir(connection)
            raise
        callbacks, estado.despues_de_confirmar = estado.despues_de_confirmar, None
        for callback in callbacks:
            callback()

    @contextmanager
    def lectura(self) -> Iterator[sqlite3.Connection]:
        """Bloque de solo lectura con un único estado confirmado.

        Todas las consultas del bloque ven el mismo estado de la base. Se impide escribir dentro
        (query_only) y la transacción termina al salir del bloque, también si falla. Mientras dura
        mantiene un bloqueo compartido de SQLite: no debe incluir esperas ni peticiones de red.
        """
        estado = self._estado
        connection = self.connection
        if estado.despues_de_confirmar is not None or connection.in_transaction:
            raise StorageError("no se puede abrir una lectura dentro de otra transacción")
        connection.execute("BEGIN")
        try:
            connection.execute("PRAGMA query_only = ON")
            yield connection
        finally:
            self._terminar_lectura(connection)

    def snapshot(self, target: Path) -> None:
        """Copia consistente de la base con la API de copia de SQLite. No sobrescribe ningún archivo."""
        connection = self.connection
        if self._estado.despues_de_confirmar is not None or connection.in_transaction:
            raise StorageError("no se puede copiar la base dentro de una transacción")
        if target.exists():
            raise StorageError(f"la copia ya existe y no se sobrescribe: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        # Reserva exclusiva y solo para el propietario antes de que SQLite escriba: sin esto, la
        # copia quedaba con el umask (legible por otros usuarios) y podía sobrescribir una existente.
        try:
            create_private_exclusive(target).close()
        except FileExistsError as exc:
            raise StorageError(f"la copia ya existe y no se sobrescribe: {target}") from exc
        destination = sqlite3.connect(target)
        try:
            connection.backup(destination)
        except sqlite3.Error as exc:
            destination.close()
            # Una copia incompleta no debe quedar como si fuera válida.
            with suppress(OSError):
                target.unlink(missing_ok=True)
            raise StorageError(f"No se pudo copiar la base de datos: {exc}") from exc
        finally:
            destination.close()

    def after_commit(self, callback: Callable[[], None]) -> None:
        """Ejecuta callback al confirmar la transacción actual de este hilo, o de inmediato si no hay."""
        pendientes = self._estado.despues_de_confirmar
        if pendientes is None:
            callback()
        else:
            pendientes.append(callback)

    def cerrar_conexion_del_hilo(self) -> None:
        """Cierra la conexión que tiene abierta el hilo que llama, si la tiene.

        Cada hilo cierra la suya al terminar su trabajo: SQLite no permite cerrar una conexión desde
        otro hilo.
        """
        conexion = self._estado.conexion
        if conexion is not None:
            self._descartar(conexion)

    def conexiones_abiertas(self) -> int:
        """Número de conexiones abiertas en todos los hilos. Sirve para comprobar que no quedan."""
        with self._cerrojo:
            return len(self._conexiones)

    def close(self) -> None:
        """Cierra la base para el resto de hilos y cierra la conexión del hilo que llama.

        Las conexiones de los demás hilos las cierra cada uno al terminar su trabajo, y no se
        abre ninguna nueva tras cerrar la base.
        """
        with self._cerrojo:
            self._abierta = False
        self.cerrar_conexion_del_hilo()

    def cerrar_si_sin_otros_hilos(self) -> bool:
        """Cierra la base solo si ningún otro hilo tiene una conexión abierta. Comprobación y cierre van con el
        mismo cerrojo, así que ningún hilo puede abrir una conexión entre ambos.

        Devuelve False sin cambiar nada si otro hilo la tiene. Sustituir el archivo con una conexión viva lo
        dejaría escribiendo en el archivo desplazado (en POSIX) o fallaría (en Windows).
        """
        propia = self._estado.conexion
        with self._cerrojo:
            otras = len(self._conexiones) - (
                1 if propia is not None and propia in self._conexiones else 0
            )
            if otras > 0:
                return False
            self._abierta = False
        self.cerrar_conexion_del_hilo()
        return True

    def _conexion_del_hilo(self) -> sqlite3.Connection:
        conexion = self._estado.conexion
        if conexion is not None:
            return conexion
        with self._cerrojo:
            if not self._abierta:
                raise StorageError("La base de datos no está abierta")
            conexion = self._abrir_conexion()
            self._conexiones.add(conexion)
        self._estado.conexion = conexion
        return conexion

    def _abrir_conexion(self) -> sqlite3.Connection:
        try:
            # Modo autocommit: las transacciones se abren explícitamente con transaction() o lectura().
            connection = sqlite3.connect(self.path, isolation_level=None, timeout=ESPERA_BLOQUEO_S)
            connection.execute("PRAGMA foreign_keys = ON")
        except sqlite3.Error as exc:
            raise StorageError(f"No se pudo abrir la base de datos: {exc}") from exc
        return connection

    def _descartar(self, conexion: sqlite3.Connection) -> None:
        """Quita la conexión del registro y la cierra. Solo la llama el hilo que la creó."""
        self._estado.conexion = None
        with self._cerrojo:
            self._conexiones.discard(conexion)
        with suppress(sqlite3.Error):
            conexion.close()

    def _revertir(self, connection: sqlite3.Connection) -> None:
        """Revierte la transacción abierta. Si no se puede, cierra la conexión: cerrarla deshace la
        transacción y el hilo abrirá otra la próxima vez."""
        try:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
        except sqlite3.Error:
            LOG.exception("No se pudo revertir una transacción; se cierra la conexión del hilo")
            self._descartar(connection)

    def _terminar_lectura(self, connection: sqlite3.Connection) -> None:
        try:
            connection.execute("PRAGMA query_only = OFF")
            if connection.in_transaction:
                connection.execute("ROLLBACK")
        except sqlite3.Error:
            LOG.exception("No se pudo cerrar una lectura; se cierra la conexión del hilo")
            self._descartar(connection)
