"""Actualiza el repositorio de NATXAJO-LOGIN-AUDITOR desde su rama remota, en Windows.

Uso, desde PowerShell y en cualquier carpeta:

    py D:\\NATXAJO\\NATXAJO-LOGIN-AUDITOR\\scripts\\actualizar_repositorio.py
    py D:\\NATXAJO\\NATXAJO-LOGIN-AUDITOR\\scripts\\actualizar_repositorio.py --solo-comprobar

Qué hace, en orden:
1. Comprueba que hay Git, que la carpeta es un repositorio y que la rama tiene rama remota.
2. Si hay cambios sin confirmar en archivos del repositorio, se detiene sin tocar nada.
3. Descarga la información remota con git fetch. No modifica archivos.
4. Si la rama remota tiene commits nuevos y la local no tiene commits propios: copia la base de
   datos con la API de SQLite en storage\\backups y aplica los cambios con git merge --ff-only.
5. Si existe .venv, reinstala el paquete con pip -e y comprueba que se puede importar.

Lo que no hace: no borra archivos, no usa git reset --hard ni fuerza nada, y no modifica config\\,
storage\\ ni reports\\. Solo añade copias a storage\\backups y escribe el registro
storage\\actualizaciones.log.

Códigos de salida:
    0  al día, o novedades aplicadas, o solo comprobadas
    1  error. Si el código ya se actualizó y falló la reinstalación, el mensaje lo indica
    2  hay cambios sin confirmar en archivos del repositorio
    3  la rama local y la remota han divergido

Requiere Python 3.11 o posterior y Git para Windows.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import time
import tomllib
from contextlib import closing, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

RAIZ: Final = Path(__file__).resolve().parent.parent
BASE_DATOS: Final = RAIZ / "storage" / "natxajo.db"
COPIAS: Final = RAIZ / "storage" / "backups"
REGISTRO: Final = RAIZ / "storage" / "actualizaciones.log"
TIEMPO_GIT: Final = 300
TIEMPO_PIP: Final = 900
REFERENCIA_REMOTA: Final = "@{u}"

OK: Final = 0
ERROR: Final = 1
CAMBIOS_LOCALES: Final = 2
DIVERGENCIA: Final = 3


class Parada(Exception):
    """Detiene la actualización con un mensaje y el código de salida correspondiente."""

    def __init__(self, codigo: int, mensaje: str) -> None:
        super().__init__(mensaje)
        self.codigo = codigo
        self.mensaje = mensaje


def informar(texto: str) -> None:
    print(texto, flush=True)
    registrar(texto)


def registrar(texto: str) -> None:
    marca = time.strftime("%Y-%m-%d %H:%M:%S")
    with suppress(OSError):
        REGISTRO.parent.mkdir(parents=True, exist_ok=True)
        with REGISTRO.open("a", encoding="utf-8") as archivo:
            for linea in texto.splitlines():
                archivo.write(f"{marca}  {linea}\n")


def git(*argumentos: str, tiempo: int = TIEMPO_GIT) -> str:
    """Ejecuta git en la raíz del repositorio y devuelve su salida. Lanza Parada si falla."""
    orden = ["git", "-C", str(RAIZ), *argumentos]
    entorno = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    try:
        resultado = subprocess.run(
            orden,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=tiempo,
            env=entorno,
            check=False,
        )
    except FileNotFoundError:
        raise Parada(
            ERROR, "No se encuentra git. Instale Git para Windows y abra una ventana nueva."
        ) from None
    except subprocess.TimeoutExpired:
        raise Parada(
            ERROR, f"git {argumentos[0]} tarda demasiado. Revise la conexión a Internet."
        ) from None
    if resultado.returncode != 0:
        detalle = (resultado.stderr or resultado.stdout).strip()
        raise Parada(ERROR, f"git {argumentos[0]} falló: {detalle}")
    return resultado.stdout


def version_de(texto: str | None) -> str:
    if texto is None:
        return "desconocida"
    try:
        return str(tomllib.loads(texto)["project"]["version"])
    except (tomllib.TOMLDecodeError, KeyError):
        return "desconocida"


def version_local() -> str:
    ruta = RAIZ / "pyproject.toml"
    return version_de(ruta.read_text(encoding="utf-8") if ruta.is_file() else None)


def version_remota() -> str:
    try:
        return version_de(git("show", f"{REFERENCIA_REMOTA}:pyproject.toml"))
    except Parada:
        return "desconocida"


def copiar_base_de_datos() -> Path | None:
    """Copia la base con la API de SQLite antes de cambiar el código. Sin base, no hay copia."""
    if not BASE_DATOS.is_file():
        return None
    COPIAS.mkdir(parents=True, exist_ok=True)
    destino = COPIAS / f"{datetime.now(UTC):%Y%m%d-%H%M%S-%f}-antes-de-actualizar-natxajo.db"
    try:
        with (
            closing(sqlite3.connect(BASE_DATOS)) as origen,
            closing(sqlite3.connect(destino)) as copia,
        ):
            origen.backup(copia)
            resultado = copia.execute("PRAGMA quick_check").fetchone()
    except sqlite3.Error as exc:
        with suppress(OSError):
            destino.unlink(missing_ok=True)
        raise Parada(
            ERROR,
            f"No se pudo copiar la base de datos ({type(exc).__name__}). "
            "Cierre la aplicación y vuelva a ejecutar. No se ha actualizado nada.",
        ) from None
    if resultado is None or resultado[0] != "ok":
        with suppress(OSError):
            destino.unlink(missing_ok=True)
        raise Parada(
            ERROR,
            "La copia de la base no supera la comprobación de integridad. "
            "No se ha actualizado nada.",
        )
    manifiesto = {
        "source": str(BASE_DATOS),
        "backup": destino.name,
        "sha256": hashlib.sha256(destino.read_bytes()).hexdigest(),
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    ruta_manifiesto = destino.with_name(destino.name + ".manifest.json")
    ruta_manifiesto.write_text(
        json.dumps(manifiesto, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return destino


def reinstalar() -> None:
    """Reinstala el paquete en .venv, si existe, y comprueba que se puede importar."""
    if os.name == "nt":
        python = RAIZ / ".venv" / "Scripts" / "python.exe"
    else:
        python = RAIZ / ".venv" / "bin" / "python"
    if not python.is_file():
        informar("No hay entorno .venv: ejecute .\\install.ps1 para crearlo e instalar el paquete.")
        return
    try:
        pip = subprocess.run(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "-e",
                str(RAIZ),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=TIEMPO_PIP,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise Parada(
            ERROR,
            "El código ya está actualizado, pero pip tarda demasiado. Ejecute .\\install.ps1.",
        ) from None
    if pip.returncode != 0:
        lineas = (pip.stderr or pip.stdout).strip().splitlines()
        ultima = lineas[-1] if lineas else "sin detalle"
        raise Parada(
            ERROR,
            "El código ya está actualizado, pero pip no pudo reinstalar el paquete. "
            f"Ejecute .\\install.ps1 para repararlo. Último mensaje: {ultima}",
        )
    comprobacion = subprocess.run(
        [str(python), "-c", "import natxajo_auditor"],
        capture_output=True,
        timeout=TIEMPO_PIP,
        check=False,
    )
    if comprobacion.returncode != 0:
        raise Parada(
            ERROR,
            "El código ya está actualizado, pero natxajo_auditor no se puede importar. "
            "Ejecute .\\install.ps1.",
        )
    informar("Paquete reinstalado y comprobado.")


def actualizar(solo_comprobar: bool) -> int:
    if not (RAIZ / ".git").exists():
        raise Parada(ERROR, f"{RAIZ} no es un repositorio git: falta la carpeta .git.")
    rama = git("branch", "--show-current").strip()
    if not rama:
        raise Parada(
            ERROR,
            "El repositorio no está en una rama (HEAD desacoplado). "
            "Cambie a la rama de trabajo y vuelva a ejecutar.",
        )
    try:
        remota = git("rev-parse", "--abbrev-ref", "--symbolic-full-name", REFERENCIA_REMOTA).strip()
    except Parada:
        raise Parada(
            ERROR, f"La rama {rama} no tiene rama remota asociada. No se ha actualizado nada."
        ) from None

    cambios = git("status", "--porcelain", "--untracked-files=no").splitlines()
    if cambios:
        detalle = "\n".join(f"  {linea}" for linea in cambios[:20])
        raise Parada(
            CAMBIOS_LOCALES,
            "Hay cambios sin confirmar en archivos del repositorio. No se ha actualizado nada.\n"
            f"{detalle}\n"
            "Revise esos cambios a mano: el actualizador no los descarta.",
        )

    git("fetch", "--quiet")
    adelante, detras = (
        int(cifra)
        for cifra in git(
            "rev-list", "--left-right", "--count", f"HEAD...{REFERENCIA_REMOTA}"
        ).split()
    )
    actual = version_local()
    nueva = version_remota()
    informar(
        f"Rama {rama} (remota {remota}). Versión instalada: {actual}. Versión remota: {nueva}."
    )

    if detras == 0:
        if adelante == 0:
            informar("El repositorio ya está al día.")
        else:
            informar(f"No hay novedades remotas; hay {adelante} commit(s) local(es) sin subir.")
        return OK
    if adelante > 0:
        raise Parada(
            DIVERGENCIA,
            f"La rama local y la remota han divergido ({adelante} commit(s) local(es), "
            f"{detras} remoto(s)). No se ha fusionado nada: revise la rama a mano.",
        )

    novedades = git("log", "--oneline", "--no-decorate", f"HEAD..{REFERENCIA_REMOTA}").splitlines()
    informar(f"Novedades disponibles: {detras} commit(s).")
    for linea in novedades[:20]:
        informar(f"  {linea}")
    if solo_comprobar:
        informar(
            "Solo comprobación: no se ha cambiado nada. Ejecute sin --solo-comprobar para actualizar."
        )
        return OK

    anterior = git("rev-parse", "--short", "HEAD").strip()
    copia = copiar_base_de_datos()
    if copia is None:
        informar("No hay base de datos todavía: no se hace copia.")
    else:
        informar(f"Copia de la base de datos antes de actualizar: {copia}")
    git("merge", "--ff-only", REFERENCIA_REMOTA)
    nuevo = git("rev-parse", "--short", "HEAD").strip()
    informar(f"Código actualizado de {anterior} a {nuevo}.")
    reinstalar()
    informar(f"Actualización terminada. Versión instalada: {version_local()}.")
    return OK


def main() -> int:
    analizador = argparse.ArgumentParser(
        description="Actualiza el repositorio de NATXAJO-LOGIN-AUDITOR desde su rama remota."
    )
    analizador.add_argument(
        "--solo-comprobar",
        action="store_true",
        help="informa de las novedades sin aplicarlas",
    )
    argumentos = analizador.parse_args()
    try:
        return actualizar(argumentos.solo_comprobar)
    except Parada as parada:
        informar(f"Error: {parada.mensaje}" if parada.codigo == ERROR else parada.mensaje)
        return parada.codigo
    except OSError as exc:
        informar(f"Error al leer o escribir archivos: {exc}")
        return ERROR


if __name__ == "__main__":
    raise SystemExit(main())
