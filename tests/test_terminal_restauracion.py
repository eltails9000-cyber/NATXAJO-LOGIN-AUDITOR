"""Opción 35 de la terminal: restauración con palabra de confirmación y reinicio obligatorio.

Las pruebas usan una instalación temporal y lectores scripted. Ninguna toca la base real.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterable
from contextlib import closing
from pathlib import Path

from natxajo_auditor.interfaces.terminal.app import PENDING_FEATURES, run_terminal
from natxajo_auditor.kernel.kernel import Kernel
from natxajo_auditor.storage.restauracion import EVENTO_INICIO
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER

MARCA = "tras-copia"
CONTRASENA_AUDITORA = "contraseña-de-prueba-2"


def _scripted(answers: Iterable[str]) -> Callable[[str], str]:
    iterator = iter(answers)

    def read(prompt: str) -> str:
        try:
            return next(iterator)
        except StopIteration:
            raise EOFError from None

    return read


def _base(kernel: Kernel) -> Path:
    return kernel.context.storage_dir / "natxajo.db"


def _preparar(kernel: Kernel) -> None:
    """Copia de la base y un cambio posterior: restaurar devuelve la base sin ese cambio."""
    kernel.backups.create(_base(kernel), label="antes")
    kernel.audit.record("kernel.started", {"version": MARCA})


def _filas_con_marca(ruta: Path) -> int:
    uri = f"{ruta.resolve().as_uri()}?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conexion:
        fila = conexion.execute(
            "SELECT COUNT(*) FROM audit_events WHERE payload LIKE ?", (f"%{MARCA}%",)
        ).fetchone()
    return int(fila[0])


def test_la_terminal_restaura_tras_confirmar_y_exige_reiniciar(
    kernel: Kernel, admin: tuple[str, str]
) -> None:
    _preparar(kernel)
    lineas: list[str] = []
    codigo = run_terminal(
        kernel,
        read=_scripted([ADMIN_USER, "35", "1", "RESTAURAR"]),
        write=lineas.append,
        read_secret=_scripted([ADMIN_PASSWORD, ADMIN_PASSWORD]),
    )
    assert codigo == 0
    assert _filas_con_marca(_base(kernel)) == 0
    assert any(linea.startswith("Base restaurada desde") for linea in lineas)
    assert any("Reinicie la plataforma" in linea for linea in lineas)
    assert any(linea.startswith("Sesión cerrada") for linea in lineas)
    assert len(kernel.audit.events_of_type(EVENTO_INICIO)) == 1


def test_la_terminal_cancela_si_no_se_elige_copia(kernel: Kernel, admin: tuple[str, str]) -> None:
    _preparar(kernel)
    lineas: list[str] = []
    codigo = run_terminal(
        kernel,
        read=_scripted([ADMIN_USER, "35", "", "0"]),
        write=lineas.append,
        read_secret=_scripted([ADMIN_PASSWORD]),
    )
    assert codigo == 0
    assert "Restauración cancelada" in lineas
    assert _filas_con_marca(_base(kernel)) == 1
    assert kernel.audit.events_of_type(EVENTO_INICIO) == []


def test_sin_la_palabra_de_confirmacion_no_se_restaura(
    kernel: Kernel, admin: tuple[str, str]
) -> None:
    _preparar(kernel)
    lineas: list[str] = []
    codigo = run_terminal(
        kernel,
        read=_scripted([ADMIN_USER, "35", "1", "restaurar", "0"]),
        write=lineas.append,
        read_secret=_scripted([ADMIN_PASSWORD]),
    )
    assert codigo == 0
    assert "Restauración cancelada" in lineas
    assert _filas_con_marca(_base(kernel)) == 1
    assert kernel.audit.events_of_type(EVENTO_INICIO) == []


def test_una_reautenticacion_incorrecta_no_restaura(kernel: Kernel, admin: tuple[str, str]) -> None:
    _preparar(kernel)
    lineas: list[str] = []
    codigo = run_terminal(
        kernel,
        read=_scripted([ADMIN_USER, "35", "1", "RESTAURAR", "0"]),
        write=lineas.append,
        read_secret=_scripted([ADMIN_PASSWORD, "contraseña-equivocada-9"]),
    )
    assert codigo == 0
    assert any(linea.startswith("Error:") for linea in lineas)
    assert _filas_con_marca(_base(kernel)) == 1
    assert kernel.audit.events_of_type(EVENTO_INICIO) == []


def test_una_copia_no_valida_se_muestra_y_no_se_restaura(
    kernel: Kernel, admin: tuple[str, str]
) -> None:
    _preparar(kernel)
    copia = next((kernel.context.storage_dir / "backups").glob("*-antes-*.db"))
    with copia.open("ab") as salida:
        salida.write(b"alterada")
    lineas: list[str] = []
    codigo = run_terminal(
        kernel,
        read=_scripted([ADMIN_USER, "35", "1", "0"]),
        write=lineas.append,
        read_secret=_scripted([ADMIN_PASSWORD]),
    )
    assert codigo == 0
    assert any("no válida" in linea for linea in lineas)
    assert any(linea.startswith("No se puede restaurar esta copia") for linea in lineas)
    assert _filas_con_marca(_base(kernel)) == 1


def test_un_auditor_no_tiene_disponible_la_restauracion(
    kernel: Kernel, admin: tuple[str, str]
) -> None:
    kernel.security.create_account("auditora", CONTRASENA_AUDITORA, ["auditor"])
    _preparar(kernel)
    lineas: list[str] = []
    codigo = run_terminal(
        kernel,
        read=_scripted(["auditora", "35", "0"]),
        write=lineas.append,
        read_secret=_scripted([CONTRASENA_AUDITORA]),
    )
    assert codigo == 0
    assert "Opción no disponible para su cuenta" in lineas
    assert _filas_con_marca(_base(kernel)) == 1


def test_la_restauracion_ya_no_figura_como_pendiente() -> None:
    assert not any("restaur" in texto.lower() for texto in PENDING_FEATURES)
