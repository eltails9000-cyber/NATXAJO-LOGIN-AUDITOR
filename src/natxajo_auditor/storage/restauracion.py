"""Restauración de la base de datos desde una copia verificada, con constancia de cada paso.

Orden de una restauración autorizada. Si un paso falla, la base vuelve a su estado anterior desde la
copia previa cuando ya se había sustituido, y se registra `backup.restore_failed`:

1. Verificación de la copia: está en la carpeta de copias de la instalación, su SHA-256 coincide con
   el manifiesto, `quick_check` da ok, tiene las tablas mínimas y su control de versiones es
   admisible: ni posterior ni incompatible con las migraciones de esta instalación. Todo en solo
   lectura. Si la copia no sirve, la base actual no cambia.
2. `backup.restore_started` en el diario y en la auditoría, antes de cambiar nada.
3. Copia previa automática de la base actual, verificada con su manifiesto.
4. Copia de la copia de origen a un temporal en la misma carpeta, verificada.
5. Cierre de la base, sustitución con `os.replace` y sincronización de la carpeta.
6. Verificación posterior en solo lectura: integridad, tablas y SHA-256 igual al origen.
7. Reapertura, y en la base restaurada: `backup.restore_started` y `backup.restore_completed`.

La autorización la comprueba el guardián con `check`, que aplica permiso, ámbito, confirmación
escrita y reautenticación reciente. `check` no registra el éxito, así que el éxito lo registra este
servicio. No hay migraciones: una copia de otra versión se migra al reiniciar la plataforma.
"""

from __future__ import annotations

import contextlib
import getpass
import json
import logging
import os
import re
import shutil
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from natxajo_auditor.core.contracts import (
    BACKUP_READ_PERMISSION,
    BACKUP_RESTORE_CONFIRMATION,
    BACKUP_RESTORE_PERMISSION,
    PLATFORM_COMPANY,
    OperationGate,
)
from natxajo_auditor.core.exceptions import NatxajoError, StorageError
from natxajo_auditor.core.utilities import create_private_exclusive, sha256_file, to_iso, utc_now
from natxajo_auditor.storage.audit import AuditLog
from natxajo_auditor.storage.backups import BackupManager
from natxajo_auditor.storage.database import Database
from natxajo_auditor.storage.migrations import MIGRATIONS

LOG = logging.getLogger(__name__)

CONFIRMACION: Final = BACKUP_RESTORE_CONFIRMATION
ETIQUETA_COPIA_PREVIA: Final = "previa-restauracion"
NOMBRE_DIARIO: Final = "restauraciones.jsonl"
EVENTO_INICIO: Final = "backup.restore_started"
EVENTO_COMPLETADO: Final = "backup.restore_completed"
EVENTO_FALLIDO: Final = "backup.restore_failed"
# Tablas que toda copia restaurable debe tener. `event_outbox` hace falta para seguir registrando
# eventos después de restaurar.
TABLAS_MINIMAS: Final = ("accounts", "audit_events", "schema_migrations", "event_outbox")
_SUFIJOS_TRANSACCION: Final = ("-wal", "-shm", "-journal")
_CABECERA_SQLITE: Final = b"SQLite format 3\x00"
_MAX_MOTIVO: Final = 200
_MARCA_RUTA: Final = "<ruta>"
_MARCA_USUARIO: Final = "<usuario>"
# Ruta absoluta: unidad de Windows, ruta UNC o ruta POSIX que empieza tras un espacio o al principio.
_RUTA_ABSOLUTA: Final = re.compile(r"(?:[A-Za-z]:[\\/]|\\\\|(?<![\w.])/)[^\s'\"<>|,;()\[\]]+")


@dataclass(frozen=True)
class CopiaDisponible:
    ruta: Path
    motivo: str | None
    """Motivo por el que la copia no sirve, o None si está verificada."""


@dataclass(frozen=True)
class PlanRestauracion:
    """Lo que la restauración haría. No cambia nada. Se muestra antes de pedir confirmación."""

    archivo: str
    fecha: str
    tamano_bytes: int
    valida: bool
    motivo: str | None
    destino: str
    copia_previa_en: str
    pasos: tuple[str, ...]


@dataclass(frozen=True)
class ResultadoRestauracion:
    archivo: str
    copia_previa: str
    sha256: str


@dataclass
class _Progreso:
    """Estado de una restauración en curso, para saber qué deshacer si falla."""

    archivo: str
    actor: str
    fase: str = "verificacion_copia"
    sha256: str = ""
    previa: Path | None = None
    sha_previa: str = ""
    temporal: Path | None = None
    reemplazada: bool = False


class RestauracionService:
    """Restaura la base desde una copia. Es la única vía de restauración de la base."""

    def __init__(
        self,
        *,
        database: Database,
        copias: BackupManager,
        audit: AuditLog,
        gate: OperationGate,
    ) -> None:
        self._database = database
        self._copias = copias
        self._audit = audit
        self._gate = gate

    def listar(self, token: str) -> list[CopiaDisponible]:
        """Copias de la carpeta, con el motivo de cada una que no sirva. Solo lectura."""
        self._gate.check(token, BACKUP_READ_PERMISSION)
        return [
            CopiaDisponible(ruta=ruta, motivo=self._copias.problem(ruta))
            for ruta in self._copias.backups()
        ]

    def plan(self, token: str, origen: Path) -> PlanRestauracion:
        """Describe la restauración sin cambiar nada."""
        self._gate.check(token, BACKUP_READ_PERMISSION)
        return self._describir(origen)

    def restaurar(self, token: str, origen: Path, *, confirmacion: str) -> ResultadoRestauracion:
        """Restaura la base. Sin la confirmación escrita o sin reautenticar, no cambia nada."""
        self._gate.check(
            token,
            BACKUP_RESTORE_PERMISSION,
            confirmed=confirmacion == CONFIRMACION,
            company_id=None,
        )
        actor = self._gate.username_for(token)
        return self._restaurar(origen, actor)

    # --- Descripción -------------------------------------------------------------------------

    def _describir(self, origen: Path) -> PlanRestauracion:
        motivo = self._motivo_copia(origen)
        fecha = ""
        tamano = 0
        if origen.is_file():
            estado = origen.stat()
            fecha = to_iso(datetime.fromtimestamp(estado.st_mtime, tz=UTC))
            tamano = estado.st_size
        carpeta = self._copias.backup_dir
        pasos = (
            "1. Verificar la copia: carpeta, SHA-256 contra su manifiesto, integridad y tablas.",
            "2. Registrar el inicio en el diario y en la auditoría.",
            f"3. Guardar una copia previa verificada de la base actual en {carpeta}.",
            "4. Copiar la copia de origen a un temporal junto a la base y verificarlo.",
            "5. Cerrar la base y sustituirla por el temporal.",
            "6. Verificar la base restaurada en solo lectura, sin migraciones.",
            "7. Reabrirla y registrar el resultado. Después, reinicie la plataforma.",
        )
        return PlanRestauracion(
            archivo=origen.name,
            fecha=fecha,
            tamano_bytes=tamano,
            valida=motivo is None,
            motivo=motivo,
            destino=str(self._database.path),
            copia_previa_en=str(carpeta),
            pasos=pasos,
        )

    def _motivo_copia(self, origen: Path) -> str | None:
        """Motivo por el que la copia no sirve para restaurar, o None si sirve."""
        if not origen.is_file():
            return "no existe el archivo de copia"
        if origen.resolve().parent != self._copias.backup_dir.resolve():
            return "la copia no está en la carpeta de copias de esta instalación"
        if origen.resolve() == self._database.path.resolve():
            return "la base activa no es una copia"
        motivo = self._copias.problem(origen)
        if motivo is not None:
            return f"la copia no es válida: {motivo}"
        motivo = _verificar_sqlite(origen)
        if motivo is not None:
            return motivo
        return _verificar_version(origen)

    # --- Restauración ------------------------------------------------------------------------

    def _restaurar(self, origen: Path, actor: str) -> ResultadoRestauracion:
        progreso = _Progreso(archivo=origen.name, actor=actor)
        destino = self._database.path
        try:
            motivo = self._motivo_copia(origen)
            if motivo is not None:
                raise StorageError(f"la copia no se puede restaurar: {motivo}")
            sha = sha256_file(origen)
            progreso.sha256 = sha

            progreso.fase = "inicio"
            self._registrar_inicio(actor, origen.name, sha)

            progreso.fase = "copia_previa"
            previa = self._copias.create(destino, label=ETIQUETA_COPIA_PREVIA)
            progreso.previa = previa
            motivo = self._copias.problem(previa)
            if motivo is not None:
                raise StorageError(f"la copia previa no es válida: {motivo}")
            progreso.sha_previa = sha256_file(previa)

            progreso.fase = "temporal"
            temporal = destino.with_name(f".{destino.name}.{uuid.uuid4().hex}.restauracion.tmp")
            progreso.temporal = temporal
            _copiar_sincronizado(origen, temporal)
            if sha256_file(temporal) != sha:
                raise StorageError("el temporal no coincide con el SHA-256 de la copia")
            motivo = _verificar_sqlite(temporal)
            if motivo is not None:
                raise StorageError(f"el temporal no supera la verificación: {motivo}")

            progreso.fase = "sustitucion"
            self._comprobar_sin_transacciones()
            # Una conexión de otro hilo seguiría escribiendo en el archivo que se desplaza. Si la hay, no se
            # sustituye nada: el fallo lo deja registrado y la base se cierra como en cualquier otro fallo.
            if not self._database.cerrar_si_sin_otros_hilos():
                raise StorageError(
                    "hay conexiones abiertas a la base desde otros hilos: ciérrelas y repita la restauración"
                )
            os.replace(temporal, destino)
            progreso.reemplazada = True
            progreso.temporal = None
            _sincronizar_carpeta(destino.parent)

            progreso.fase = "verificacion_posterior"
            motivo = _verificar_sqlite(destino)
            if motivo is not None:
                raise StorageError(f"la base restaurada no supera la verificación: {motivo}")
            if sha256_file(destino) != sha:
                raise StorageError("la base restaurada no coincide con el SHA-256 de la copia")

            progreso.fase = "registro"
            self._database.open()
            # La base restaurada no tiene el inicio: se vuelve a registrar junto al resultado.
            self._audit.record(
                EVENTO_INICIO,
                {"archivo": origen.name, "sha256": sha},
                company_id=PLATFORM_COMPANY,
                actor=actor,
            )
            self._audit.record(
                EVENTO_COMPLETADO,
                {"archivo": origen.name, "sha256": sha, "copia_previa": previa.name},
                company_id=PLATFORM_COMPANY,
                actor=actor,
            )
            self._diario(
                EVENTO_COMPLETADO,
                actor,
                archivo=origen.name,
                sha256=sha,
                copia_previa=previa.name,
            )
            return ResultadoRestauracion(archivo=origen.name, copia_previa=previa.name, sha256=sha)
        except BaseException as exc:
            self._fallar(progreso, exc)
            raise

    def _registrar_inicio(self, actor: str, archivo: str, sha: str) -> None:
        # El diario va primero: si no se puede escribir, no se empieza nada.
        self._diario(EVENTO_INICIO, actor, archivo=archivo, sha256=sha)
        self._audit.record(
            EVENTO_INICIO,
            {"archivo": archivo, "sha256": sha},
            company_id=PLATFORM_COMPANY,
            actor=actor,
        )

    def _comprobar_sin_transacciones(self) -> None:
        """Una transacción a medio escribir junto a la base la corrompería al sustituirla."""
        for sufijo in _SUFIJOS_TRANSACCION:
            if self._database.path.with_name(self._database.path.name + sufijo).exists():
                raise StorageError(
                    "hay archivos de transacción junto a la base: ciérrela y repita la restauración"
                )

    def _fallar(self, progreso: _Progreso, error: BaseException) -> None:
        """Deshace lo que se pueda y deja constancia del fallo. No oculta el error original.

        El motivo se sanea aquí, antes de persistirlo. El error que se relanza no cambia.
        """
        motivo = _motivo(error, self._rutas())
        if progreso.temporal is not None:
            with contextlib.suppress(OSError):
                progreso.temporal.unlink(missing_ok=True)
        # Antes de tocar el archivo, la base debe estar cerrada: en Windows no se puede sustituir
        # un archivo abierto.
        with contextlib.suppress(sqlite3.Error, NatxajoError):
            self._database.close()
        if (
            progreso.reemplazada
            and progreso.previa is not None
            and not self._recuperar_previa(progreso.previa, progreso.sha_previa)
        ):
            motivo = f"{motivo}; no se pudo recuperar la base desde la copia previa"
        # Cada escritura de constancia puede fallar por su cuenta (base o disco). Ninguna sustituye al
        # error original: `_restaurar` lo relanza tal cual.
        with contextlib.suppress(sqlite3.Error, NatxajoError, OSError):
            self._database.open()
        datos = {"archivo": progreso.archivo, "fase": progreso.fase, "motivo": motivo}
        datos = {clave: valor[:_MAX_MOTIVO] for clave, valor in datos.items()}
        try:
            self._audit.record(
                EVENTO_FALLIDO, datos, company_id=PLATFORM_COMPANY, actor=progreso.actor
            )
        except Exception:
            LOG.exception("No se pudo registrar en la auditoría el fallo de la restauración")
        # El diario guarda además lo necesario para localizar la copia previa y la copia de origen.
        # La auditoría no admite esos campos en su catálogo, así que solo van aquí.
        diario = dict(datos)
        if progreso.sha256:
            diario["sha256"] = progreso.sha256
        if progreso.previa is not None:
            diario["copia_previa"] = progreso.previa.name
        try:
            self._diario(EVENTO_FALLIDO, progreso.actor, **diario)
        except Exception:
            LOG.exception("No se pudo escribir en el diario el fallo de la restauración")

    def _recuperar_previa(self, previa: Path, sha_previa: str) -> bool:
        """Vuelve a poner la base previa. True solo si su SHA-256 coincide con el registrado."""
        destino = self._database.path
        temporal = destino.with_name(f".{destino.name}.{uuid.uuid4().hex}.recuperacion.tmp")
        try:
            _copiar_sincronizado(previa, temporal)
            if sha256_file(temporal) != sha_previa:
                raise StorageError("la copia previa no coincide con su SHA-256")
            os.replace(temporal, destino)
            _sincronizar_carpeta(destino.parent)
            return sha256_file(destino) == sha_previa
        except (OSError, NatxajoError):
            with contextlib.suppress(OSError):
                temporal.unlink(missing_ok=True)
            return False

    def _rutas(self) -> tuple[Path, ...]:
        """Rutas locales que la constancia no debe mostrar: la base, su carpeta y la de copias."""
        base = self._database.path
        return (base, base.resolve(), base.parent, self._copias.backup_dir)

    def _diario(self, evento: str, actor: str, **datos: str) -> None:
        """Línea en el diario de restauraciones, independiente de la base. Sin contenido ni secretos."""
        registro = {"momento": to_iso(utc_now()), "evento": evento, "actor": actor, **datos}
        linea = json.dumps(registro, ensure_ascii=False, sort_keys=True) + "\n"
        try:
            with (self._database.path.parent / NOMBRE_DIARIO).open("a", encoding="utf-8") as diario:
                diario.write(linea)
                diario.flush()
                os.fsync(diario.fileno())
        except OSError as exc:
            motivo = _motivo(exc, self._rutas())
            raise StorageError(f"no se pudo escribir el diario: {motivo}") from exc


def _verificar_sqlite(path: Path) -> str | None:
    """Motivo por el que el archivo no es una base sana con el esquema mínimo, o None.

    Se abre en solo lectura: no crea, no migra y no modifica nada.
    """
    uri = f"{path.resolve().as_uri()}?mode=ro"
    try:
        with contextlib.closing(sqlite3.connect(uri, uri=True)) as conexion:
            fila = conexion.execute("PRAGMA quick_check").fetchone()
            if fila is None or fila[0] != "ok":
                return "la comprobación de integridad no es correcta"
            tablas = {
                str(fila_tabla[0])
                for fila_tabla in conexion.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
    except sqlite3.Error:
        return "el archivo no es una base de datos SQLite legible"
    faltan = [tabla for tabla in TABLAS_MINIMAS if tabla not in tablas]
    if faltan:
        return "faltan tablas del esquema mínimo: " + ", ".join(faltan)
    return None


def _verificar_version(path: Path) -> str | None:
    """Motivo por el que el control de versiones de la copia no es admisible, o None si lo es.

    Compara `schema_migrations` con MIGRATIONS. Solo lectura: no migra ni cambia nada. Una copia de
    una versión anterior es admisible, porque al arrancar la propia instalación la migra con su
    copia previa. Una de versión posterior, con migraciones desconocidas, con nombres distintos o con
    migraciones intermedias sin aplicar, se rechaza. El motivo solo indica números de versión.
    """
    conocidas = {migracion.version: migracion.name for migracion in MIGRATIONS}
    maxima = max(conocidas)
    uri = f"{path.resolve().as_uri()}?mode=ro"
    try:
        with contextlib.closing(sqlite3.connect(uri, uri=True)) as conexion:
            filas = conexion.execute("SELECT version, name FROM schema_migrations").fetchall()
    except sqlite3.Error:
        return "no se puede leer el control de versiones de la copia"
    if not filas:
        return "el control de versiones de la copia está vacío"
    aplicadas = {int(version): str(nombre) for version, nombre in filas}
    superior = max(aplicadas)
    if superior > maxima:
        return (
            f"la copia es de una versión posterior a esta instalación: migración {superior}; "
            f"esta instalación admite hasta la {maxima}"
        )
    ajenas = sorted(
        version for version, nombre in aplicadas.items() if conocidas.get(version) != nombre
    )
    if ajenas:
        return f"la migración {ajenas[0]} no coincide con las de esta instalación"
    esperadas = {version for version in conocidas if version <= superior}
    if set(aplicadas) != esperadas:
        return "el control de versiones de la copia tiene migraciones intermedias sin aplicar"
    return None


def _copiar_sincronizado(origen: Path, destino: Path) -> None:
    """Copia nueva y exclusiva, solo para el propietario: nunca sobrescribe. Se sincroniza antes de
    darla por escrita. El temporal sustituye a la base viva, así que hereda este modo."""
    with origen.open("rb") as fuente, create_private_exclusive(destino) as salida:
        shutil.copyfileobj(fuente, salida, 1 << 20)
        salida.flush()
        os.fsync(salida.fileno())


def _sincronizar_carpeta(carpeta: Path) -> None:
    """Hace durable el cambio de nombre. En Windows no se puede abrir una carpeta: se omite."""
    with contextlib.suppress(OSError):
        descriptor = os.open(carpeta, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _motivo(error: BaseException, rutas: tuple[Path, ...]) -> str:
    """Motivo corto para la constancia. Conserva el tipo y el texto útil, sin rutas ni cuenta.

    El texto de nuestros errores y el de SQLite pueden llevar rutas; el del sistema, solo su
    mensaje. Otros tipos de error se reducen a su nombre. Se sanea antes de truncar, para que una
    ruta cortada no quede a medias.
    """
    if isinstance(error, NatxajoError):
        texto = str(error)
    elif isinstance(error, OSError) and error.strerror:
        texto = error.strerror
    elif isinstance(error, sqlite3.Error):
        texto = f"{type(error).__name__}: {error}"
    else:
        return type(error).__name__
    return _sanear(texto, rutas)[:_MAX_MOTIVO]


def _sanear(texto: str, rutas: tuple[Path, ...]) -> str:
    """Sustituye rutas locales y el nombre de la cuenta del sistema por marcas.

    Primero se sustituyen las rutas que el servicio conoce, de la más larga a la más corta. Después,
    cualquier otra ruta absoluta. Así el diagnóstico conserva el mensaje y la fase, y no la carpeta
    del usuario ni su nombre de cuenta.
    """
    limpio = texto
    conocidas = {str(ruta) for ruta in rutas if str(ruta)}
    for ruta in sorted(conocidas, key=len, reverse=True):
        limpio = limpio.replace(ruta, _MARCA_RUTA)
    limpio = _RUTA_ABSOLUTA.sub(_MARCA_RUTA, limpio)
    cuenta = _cuenta_del_sistema()
    if cuenta:
        patron = rf"(?<![\w.]){re.escape(cuenta)}(?![\w.])"
        limpio = re.sub(patron, _MARCA_USUARIO, limpio, flags=re.IGNORECASE)
    return limpio


def _cuenta_del_sistema() -> str:
    """Nombre de la cuenta del sistema operativo. Vacío si no se puede leer o es demasiado corto."""
    try:
        cuenta = getpass.getuser()
    except (OSError, KeyError, ImportError):
        return ""
    return cuenta if len(cuenta) >= 3 else ""
