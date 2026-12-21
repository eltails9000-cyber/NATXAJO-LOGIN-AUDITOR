"""Compatibilidad de plataforma (fase 7) comprobable en cualquier sistema.

Lo que se fija aquí no necesita Windows: que el bloqueo se libera cuando el bloque falla, que cortar un
socket que nunca se conectó no lanza nada (en Windows `shutdown` sobre un socket sin conectar falla con
WSAENOTCONN), y que los scripts de PowerShell con texto no ASCII llevan BOM UTF-8, porque Windows PowerShell
5.1 lee un archivo sin BOM como ANSI y corrompe las tildes y las eñes.

Lo que sí depende de Windows (msvcrt.locking real, shutdown sobre un recv bloqueado, PowerShell 5.1 y 7)
no se afirma aquí: está documentado en docs/PRUEBAS_HTTP.md como no verificado.
"""

from __future__ import annotations

import socket
from pathlib import Path

import pytest

from natxajo_auditor.pruebas import cliente, editor

RAIZ = Path(__file__).resolve().parent.parent


def test_el_bloqueo_se_libera_aunque_el_bloque_falle(tmp_path: Path) -> None:
    with (
        pytest.raises(RuntimeError, match="fallo dentro del bloque"),
        editor.bloqueo(tmp_path, espera=1),
    ):
        raise RuntimeError("fallo dentro del bloque")

    # Si el bloqueo quedó retenido, esta segunda entrada no se obtendría en el plazo.
    with editor.bloqueo(tmp_path, espera=1):
        pass


def test_cortar_un_socket_sin_conectar_no_lanza(tmp_path: Path) -> None:
    sin_conectar = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        cliente._cortar(sin_conectar)
    finally:
        sin_conectar.close()


def test_cortar_un_socket_ya_cerrado_no_lanza() -> None:
    cerrado = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cerrado.close()
    cliente._cortar(cerrado)


def _scripts_powershell() -> list[Path]:
    encontrados = list(RAIZ.glob("*.ps1")) + list((RAIZ / "scripts").glob("*.ps1"))
    return sorted(encontrados)


def test_los_scripts_powershell_con_texto_no_ascii_llevan_bom_utf8() -> None:
    scripts = _scripts_powershell()
    assert scripts, "no se encontró ningún script de PowerShell"
    for script in scripts:
        datos = script.read_bytes()
        if any(byte > 127 for byte in datos):
            assert datos.startswith(b"\xef\xbb\xbf"), (
                f"{script.name} tiene texto no ASCII sin BOM UTF-8: "
                "Windows PowerShell 5.1 lo leería como ANSI"
            )


def test_el_lanzador_cmd_usa_fin_de_linea_windows() -> None:
    """cmd.exe interpreta mal un .cmd con saltos de línea LF: el lanzador debe usar CRLF."""
    datos = (RAIZ / "natxajo.cmd").read_bytes()
    lineas = datos.split(b"\n")[:-1]
    assert lineas, "natxajo.cmd está vacío"
    assert all(linea.endswith(b"\r") for linea in lineas)
