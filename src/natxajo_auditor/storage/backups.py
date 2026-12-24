"""Copias de seguridad con manifiesto SHA-256.

Una copia solo se restaura si su hash coincide con el registrado al crearla, y su manifiesto debe
nombrar esa copia. Cada copia nueva reserva su nombre con creación exclusiva: nunca sobrescribe una
copia existente, ni siquiera si el nombre coincide en el mismo instante. La restauración requiere
autorización explícita y nunca sobrescribe un destino existente sin confirmación adicional
(overwrite=True).
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import sqlite3
from pathlib import Path
from typing import Any

from natxajo_auditor.core.exceptions import AuthorizationError, StorageError
from natxajo_auditor.core.utilities import (
    atomic_write_bytes,
    atomic_write_text,
    create_private_exclusive,
    sha256_file,
    utc_iso,
    utc_stamp,
)

MANIFEST_SUFFIX = ".manifest.json"
# Intentos de nombre libre antes de rendirse. Con microsegundos en el nombre, basta con uno.
_MAX_NOMBRES = 1000


class BackupManager:
    def __init__(self, backup_dir: Path) -> None:
        self.backup_dir = backup_dir

    def create(self, source: Path, label: str) -> Path:
        if not source.is_file():
            raise StorageError(f"No existe el archivo a copiar: {source}")
        # Antes de tocar nada se reserva el nombre: si está ocupado, no se usa.
        target = self._reservar(f"{utc_stamp()}-{_slug(label)}", source.name)
        try:
            if _es_sqlite(source):
                # Con WAL, los cambios confirmados pueden no estar en el archivo principal.
                _copiar_sqlite(source, target)
            else:
                shutil.copy2(source, target)
            # copy2 conserva el modo del origen: la copia vuelve a quedar solo para el propietario.
            os.chmod(target, 0o600)
            manifest: dict[str, Any] = {
                "source": str(source),
                "backup": target.name,
                "sha256": sha256_file(target),
                "created_at": utc_iso(),
            }
            atomic_write_text(
                _manifest_path(target), json.dumps(manifest, ensure_ascii=False, indent=2)
            )
        except (OSError, sqlite3.Error) as exc:
            # Una copia incompleta no debe quedar. Solo se borran los archivos que esta llamada
            # reservó: una copia anterior con el mismo nombre no se toca nunca.
            with contextlib.suppress(OSError):
                target.unlink(missing_ok=True)
                _manifest_path(target).unlink(missing_ok=True)
            raise StorageError(f"No se pudo crear la copia: {_motivo(exc)}") from exc
        return target

    def _reservar(self, base: str, nombre_origen: str) -> Path:
        """Reserva un nombre libre con creación exclusiva. Nunca toma uno ya ocupado.

        Se crean vacíos la copia y su manifiesto, con modo exclusivo, y después se rellenan. Si el
        nombre está ocupado, como copia o como manifiesto huérfano, se prueba el sufijo siguiente:
        `<instante>-<etiqueta>-<n>-<origen>`. El primer intento no lleva sufijo, así que los nombres
        de las copias existentes siguen igual.
        """
        try:
            self.backup_dir.mkdir(parents=True, exist_ok=True)
            for indice in range(1, _MAX_NOMBRES + 1):
                sufijo = "" if indice == 1 else f"-{indice}"
                target = self.backup_dir / f"{base}{sufijo}-{nombre_origen}"
                try:
                    with create_private_exclusive(target):
                        pass
                except FileExistsError:
                    continue
                try:
                    with create_private_exclusive(_manifest_path(target)):
                        pass
                except FileExistsError:
                    # Manifiesto huérfano con ese nombre. La copia recién creada es nuestra.
                    target.unlink(missing_ok=True)
                    continue
                return target
        except OSError as exc:
            raise StorageError(f"No se pudo crear la copia: {_motivo(exc)}") from exc
        raise StorageError("No hay un nombre libre para la copia")

    def problem(self, backup: Path) -> str | None:
        """Devuelve el motivo por el que la copia no es válida, o None si lo es.

        Nunca lanza por un archivo ilegible: un manifiesto roto o una copia que no se puede leer
        es un problema que se devuelve, no una copia válida ni un error sin tratar.
        """
        if not backup.is_file():
            return "falta la copia"
        manifest_path = _manifest_path(backup)
        if not manifest_path.is_file():
            return "falta el manifiesto"
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            # JSONDecodeError y UnicodeDecodeError son ValueError.
            return f"manifiesto ilegible: {_motivo(exc)}"
        expected = manifest.get("sha256") if isinstance(manifest, dict) else None
        if not isinstance(expected, str):
            return "el manifiesto no contiene sha256"
        # Un manifiesto que nombra otra copia no describe esta, aunque el hash coincidiera. Solo se
        # acepta la ausencia de la clave (manifiestos anteriores, que se validan por hash). Un valor
        # nulo o de otro tipo no es ausencia: no corresponde a ninguna copia.
        if (
            isinstance(manifest, dict)
            and "backup" in manifest
            and manifest["backup"] != backup.name
        ):
            return "el manifiesto no corresponde a esta copia"
        try:
            actual = sha256_file(backup)
        except OSError as exc:
            return f"copia ilegible: {_motivo(exc)}"
        if actual != expected:
            return "el hash no coincide: la copia fue alterada"
        return None

    def restore(
        self,
        backup: Path,
        target: Path,
        *,
        authorized: bool = False,
        overwrite: bool = False,
    ) -> None:
        if not authorized:
            raise AuthorizationError("La restauración requiere autorización explícita")
        reason = self.problem(backup)
        if reason is not None:
            raise StorageError(f"La copia no se puede restaurar: {reason}")
        if target.exists() and not overwrite:
            raise StorageError(
                "El destino ya existe; sustituirlo requiere confirmación explícita (overwrite)"
            )
        try:
            content = backup.read_bytes()
            atomic_write_bytes(target, content)
        except OSError as exc:
            raise StorageError(f"No se pudo restaurar la copia: {_motivo(exc)}") from exc

    def backups(self) -> list[Path]:
        if not self.backup_dir.is_dir():
            return []
        return sorted(
            path
            for path in self.backup_dir.iterdir()
            if path.is_file() and not path.name.endswith(MANIFEST_SUFFIX)
        )

    def integrity(self) -> dict[str, object]:
        """Verifica cada copia y detecta manifiestos huérfanos."""
        problems: list[str] = []
        for backup in self.backups():
            reason = self.problem(backup)
            if reason is not None:
                problems.append(f"{backup.name}: {reason}")
        if self.backup_dir.is_dir():
            for manifest in sorted(self.backup_dir.glob(f"*{MANIFEST_SUFFIX}")):
                original = manifest.name[: -len(MANIFEST_SUFFIX)]
                if not (self.backup_dir / original).is_file():
                    problems.append(f"{manifest.name}: falta la copia")
        return {"status": "healthy" if not problems else "degraded", "problems": problems}


def _manifest_path(backup: Path) -> Path:
    return backup.with_name(backup.name + MANIFEST_SUFFIX)


def _motivo(error: BaseException) -> str:
    """Motivo legible sin rutas ni contenido: el mensaje del sistema o el tipo de error."""
    if isinstance(error, OSError) and error.strerror:
        return error.strerror
    return type(error).__name__


_CABECERA_SQLITE = b"SQLite format 3\x00"


def _es_sqlite(path: Path) -> bool:
    with path.open("rb") as archivo:
        return archivo.read(len(_CABECERA_SQLITE)) == _CABECERA_SQLITE


def _copiar_sqlite(origen: Path, destino: Path) -> None:
    """Copia con la API de copia de SQLite y comprueba la copia antes de darla por buena."""
    with (
        contextlib.closing(sqlite3.connect(origen)) as fuente,
        contextlib.closing(sqlite3.connect(destino)) as copia,
    ):
        fuente.backup(copia)
        resultado = copia.execute("PRAGMA quick_check").fetchone()
    if resultado is None or resultado[0] != "ok":
        raise sqlite3.DatabaseError("la copia no supera la comprobación de integridad")


def _slug(label: str) -> str:
    cleaned = "".join(char if char.isalnum() or char in "-_" else "-" for char in label)
    return cleaned or "copia"
