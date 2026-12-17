"""Punto de entrada compartido por main.py, launcher.ps1 y el comando natxajo-auditor."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from natxajo_auditor import (
    ADVERTENCIA_PRERELEASE,
    ESTADO_PRERELEASE,
    IDENTIFICACION_PRERELEASE,
    __version__,
)
from natxajo_auditor.core.exceptions import NatxajoError
from natxajo_auditor.interfaces.cli.app import GRUPOS, ejecutar_cli, es_comando_cli
from natxajo_auditor.interfaces.gui import run_gui
from natxajo_auditor.interfaces.terminal.app import run_terminal
from natxajo_auditor.kernel.context import RuntimeContext
from natxajo_auditor.kernel.kernel import Kernel


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="natxajo-auditor",
        description=(
            "Plataforma modular de auditoría defensiva de autenticación. "
            f"{IDENTIFICACION_PRERELEASE} · {ESTADO_PRERELEASE}. {ADVERTENCIA_PRERELEASE}"
        ),
        epilog=(
            "Línea de comandos: natxajo-auditor <grupo> <acción> [opciones]. "
            f"Grupos: {', '.join(GRUPOS)}. Use '<grupo> --help' para ver sus acciones."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=(
            f"%(prog)s {__version__} ({IDENTIFICACION_PRERELEASE}; {ESTADO_PRERELEASE}). "
            f"{ADVERTENCIA_PRERELEASE}"
        ),
    )
    parser.add_argument(
        "--gui",
        action="store_true",
        help="abre la interfaz gráfica local (127.0.0.1) en lugar de la terminal",
    )
    parser.add_argument(
        "--sin-navegador",
        action="store_true",
        help="con --gui, muestra la dirección sin abrir el navegador",
    )
    return parser


# Carpeta de la instalación cuando el comando se ejecuta desde cualquier directorio. El instalador de
# Windows la define en el atajo `natxajo`. Sin ella, el comando solo funciona desde la carpeta del
# proyecto: nunca crea datos en el directorio actual, porque eso parecería una base vacía.
VARIABLE_RAIZ: Final = "NATXAJO_HOME"


def resolver_raiz(project_root: Path | None) -> Path:
    """Carpeta que contiene config/, storage/ y reports/ de la instalación.

    `python main.py` pasa su propia carpeta y no depende de la variable de entorno. El comando de
    consola (`natxajo`, `natxajo-auditor`) usa NATXAJO_HOME; si no existe, acepta el directorio actual
    solo cuando es la raíz del proyecto.
    """
    if project_root is not None:
        return project_root.resolve()
    indicada = os.environ.get(VARIABLE_RAIZ, "").strip()
    if indicada:
        raiz = Path(indicada).expanduser().resolve()
        if not _es_raiz_del_proyecto(raiz):
            raise NatxajoError(
                f"{VARIABLE_RAIZ} no apunta a una instalación de NATXAJO: {raiz}. "
                "Debe contener main.py y src/natxajo_auditor."
            )
        return raiz
    actual = Path.cwd().resolve()
    if _es_raiz_del_proyecto(actual):
        return actual
    raise NatxajoError(
        "no se encuentra la instalación de NATXAJO. Ejecute el comando desde la carpeta del proyecto "
        f"o defina la variable {VARIABLE_RAIZ} con su ruta."
    )


def _es_raiz_del_proyecto(carpeta: Path) -> bool:
    return (carpeta / "main.py").is_file() and (carpeta / "src" / "natxajo_auditor").is_dir()


def main(argv: Sequence[str] | None = None, project_root: Path | None = None) -> int:
    lista = list(sys.argv[1:] if argv is None else argv)
    if lista and es_comando_cli(lista[0]):
        return _cli(lista, project_root)
    # Se analizan los argumentos antes de tocar el disco: --version no crea archivos.
    parser = build_parser()
    args = parser.parse_args(lista)
    if args.sin_navegador and not args.gui:
        parser.error("--sin-navegador solo tiene efecto junto con --gui")
    try:
        root = resolver_raiz(project_root)
    except NatxajoError as exc:
        print(f"natxajo: {exc}", file=sys.stderr)
        return 1
    kernel = Kernel(RuntimeContext(project_root=root))
    try:
        kernel.start()
    except (NatxajoError, OSError) as exc:
        print(f"No se pudo iniciar la plataforma: {exc}", file=sys.stderr)
        return 1
    try:
        if args.gui:
            return run_gui(kernel, open_browser=not args.sin_navegador)
        try:
            return run_terminal(kernel)
        except KeyboardInterrupt:
            # Ctrl+C en el login o en la instalación: sale sin traza. Una sesión abierta ya se cierra
            # dentro de la terminal; la instalación, si no se completó, queda pendiente.
            return 130
    finally:
        kernel.stop()


def _cli(argv: Sequence[str], project_root: Path | None) -> int:
    """Comandos `natxajo <grupo> <acción>`: mismo núcleo, mismas reglas que la GUI y la terminal."""
    try:
        root = resolver_raiz(project_root)
    except NatxajoError as exc:
        print(f"natxajo: {exc}", file=sys.stderr)
        return 4
    kernel = Kernel(RuntimeContext(project_root=root))
    try:
        kernel.start()
    except (NatxajoError, OSError) as exc:
        print(f"No se pudo iniciar la plataforma: {exc}", file=sys.stderr)
        return 4
    try:
        return ejecutar_cli(kernel, argv)
    finally:
        kernel.stop()
