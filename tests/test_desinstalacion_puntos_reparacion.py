"""uninstall.ps1 no borra a través de uniones ni enlaces simbólicos, y no declara éxito si el borrado falla.

La mayoría comprueba el texto de los scripts y su orden de ejecución. Las últimas ejecutan uninstall.ps1 de
verdad sobre una carpeta temporal: con una unión en Windows y un enlace simbólico en los demás sistemas. Solo
corren si hay PowerShell instalado.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parents[1]
UNINSTALL = RAIZ / "uninstall.ps1"
COMUN = RAIZ / "scripts" / "nt-comun.ps1"
BOM = b"\xef\xbb\xbf"
HELPER = "Test-ArbolSinPuntosDeReparacion"


def _uninstall() -> str:
    return UNINSTALL.read_bytes().decode("utf-8-sig").replace("\r\n", "\n")


def _comun() -> str:
    return COMUN.read_bytes().decode("utf-8").replace("\r\n", "\n")


def _cuerpo_del_helper() -> str:
    comun = _comun()
    inicio = comun.index(f"function {HELPER}")
    fin = comun.index("\n}\n", inicio) + 3
    return comun[inicio:fin]


def test_uninstall_keeps_its_bom_because_it_contains_non_ascii_text() -> None:
    # Windows PowerShell 5.1 lee sin BOM como ANSI: el archivo tiene acentos y debe conservar el BOM.
    assert UNINSTALL.read_bytes().startswith(BOM)


def test_the_shared_helper_is_ascii_because_its_file_has_no_bom() -> None:
    # nt-comun.ps1 se guarda sin BOM: cualquier acento se leeria mal en Windows PowerShell 5.1.
    COMUN.read_bytes().decode("ascii")


def test_the_helper_is_defined_in_the_shared_file_and_used_by_uninstall() -> None:
    assert f"function {HELPER}" in _comun()
    assert HELPER in _uninstall()


def test_the_helper_refuses_reparse_points_and_fails_closed() -> None:
    cuerpo = _cuerpo_del_helper()
    # Marca de punto de reparación en la raíz y en cada entrada del árbol.
    assert cuerpo.count("[System.IO.FileAttributes]::ReparsePoint") >= 2
    # Un error de lectura cuenta como "no seguro".
    assert "try {" in cuerpo
    assert "catch {\n        return $false" in cuerpo


def test_the_helper_never_uses_recurse_because_it_follows_junctions() -> None:
    # Se mira solo el código: el comentario del propio helper explica por qué no se usa -Recurse.
    codigo = "\n".join(
        linea for linea in _cuerpo_del_helper().splitlines() if not linea.lstrip().startswith("#")
    )
    assert "-Recurse" not in codigo
    # Recorre con una pila propia, sin entrar en las entradas que son puntos de reparación.
    assert "Stack" in codigo
    assert "PSIsContainer" in codigo


def test_the_project_root_is_checked_before_the_full_removal_and_before_the_prompt() -> None:
    texto = _uninstall()
    chequeo = texto.index(f"{HELPER} $Raiz")
    aviso = texto.index("ATENCION: se borrara TODA la carpeta")
    borrado = texto.index("Remove-Item -LiteralPath $Raiz -Recurse -Force")
    assert chequeo < aviso < borrado


def test_the_environment_is_checked_before_the_confirmation_and_before_the_removal() -> None:
    texto = _uninstall()
    chequeo = texto.index(f"{HELPER} $ruta")
    pregunta = texto.index("Read-Host 'Escriba SI para continuar'")
    borrado = texto.index("Remove-Item -LiteralPath $ruta -Recurse -Force")
    assert chequeo < pregunta < borrado


def test_the_environment_removal_reports_failures_instead_of_claiming_success() -> None:
    texto = _uninstall()
    borrado = texto.index("Remove-Item -LiteralPath $ruta -Recurse -Force")
    exito = texto.index("Write-Host 'Entorno desinstalado. Los datos se han conservado.'")
    bloque = texto[borrado:exito]
    assert "-ErrorVariable errores" in bloque
    assert "Test-Path -LiteralPath $ruta" in bloque
    assert "Stop-Natxajo" in bloque
    assert borrado < exito


def test_the_full_removal_still_checks_errors_before_declaring_success() -> None:
    texto = _uninstall()
    borrado = texto.index("Remove-Item -LiteralPath $Raiz -Recurse -Force")
    exito = texto.index("Proyecto eliminado por completo, con sus datos.")
    assert "-ErrorVariable errores" in texto[borrado:exito]
    assert "$errores.Count -gt 0" in texto[borrado:exito]


@pytest.mark.skipif(
    shutil.which("pwsh") is None and shutil.which("powershell") is None,
    reason="PowerShell no está disponible: el análisis real se hace en el runner de Windows",
)
def test_powershell_accepts_the_changed_scripts() -> None:
    interprete = shutil.which("pwsh") or shutil.which("powershell")
    assert interprete is not None
    for archivo in (UNINSTALL, COMUN):
        orden = (
            "$errores = $null; $tokens = $null; "
            "[System.Management.Automation.Language.Parser]::ParseFile("
            f"'{archivo}', [ref]$tokens, [ref]$errores) | Out-Null; "
            "if ($errores) { $errores | ForEach-Object { $_.Message }; exit 1 } else { exit 0 }"
        )
        resultado = subprocess.run(
            [interprete, "-NoProfile", "-Command", orden],
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        assert resultado.returncode == 0, resultado.stdout + resultado.stderr


# --- ejecución real -----------------------------------------------------------------------------------

POWERSHELLS = [nombre for nombre in ("powershell", "pwsh") if shutil.which(nombre)]


def _proyecto_temporal(tmp_path: Path) -> Path:
    """Copia mínima que uninstall.ps1 reconoce, con un entorno y datos que debe conservar."""
    raiz = tmp_path / "Proyecto con espacios"
    (raiz / "scripts").mkdir(parents=True)
    (raiz / "src" / "natxajo_auditor").mkdir(parents=True)
    (raiz / "storage").mkdir()
    (raiz / ".venv" / "Lib").mkdir(parents=True)
    shutil.copy2(UNINSTALL, raiz / "uninstall.ps1")
    shutil.copy2(COMUN, raiz / "scripts" / "nt-comun.ps1")
    (raiz / ".venv" / "pyvenv.cfg").write_text("home = prueba\n", encoding="utf-8")
    (raiz / ".venv" / "Lib" / "modulo.py").write_text("x = 1\n", encoding="utf-8")
    (raiz / "storage" / "natxajo.db").write_bytes(b"datos de prueba")
    return raiz


def _enlazar(enlace: Path, destino: Path) -> None:
    if sys.platform == "win32":
        # Una unión no necesita permisos de administrador, a diferencia de un enlace simbólico.
        orden = ["cmd", "/c", "mklink", "/J", str(enlace), str(destino)]
        subprocess.run(orden, check=True, capture_output=True, timeout=60)
    else:
        enlace.symlink_to(destino, target_is_directory=True)


def _desinstalar(powershell: str, raiz: Path) -> subprocess.CompletedProcess[bytes]:
    orden = [powershell, "-NoProfile"]
    if sys.platform == "win32":
        orden += ["-ExecutionPolicy", "Bypass"]
    orden += ["-File", str(raiz / "uninstall.ps1"), "-Confirmar"]
    return subprocess.run(
        orden, capture_output=True, timeout=120, check=False, stdin=subprocess.DEVNULL
    )


@pytest.mark.skipif(not POWERSHELLS, reason="PowerShell no está disponible en este sistema")
@pytest.mark.parametrize("powershell", POWERSHELLS)
def test_a_link_inside_the_environment_stops_the_uninstall_and_nothing_is_deleted(
    powershell: str, tmp_path: Path
) -> None:
    raiz = _proyecto_temporal(tmp_path)
    ajena = tmp_path / "carpeta ajena"
    ajena.mkdir()
    (ajena / "importante.txt").write_text("no borrar", encoding="utf-8")
    _enlazar(raiz / ".venv" / "Lib" / "enlace", ajena)

    resultado = _desinstalar(powershell, raiz)

    assert resultado.returncode != 0
    assert (ajena / "importante.txt").read_text(encoding="utf-8") == "no borrar"
    assert (raiz / ".venv" / "Lib" / "modulo.py").is_file()
    assert (raiz / "storage" / "natxajo.db").read_bytes() == b"datos de prueba"


@pytest.mark.skipif(not POWERSHELLS, reason="PowerShell no está disponible en este sistema")
@pytest.mark.parametrize("powershell", POWERSHELLS)
def test_without_links_the_environment_is_removed_and_the_data_is_kept(
    powershell: str, tmp_path: Path
) -> None:
    raiz = _proyecto_temporal(tmp_path)

    resultado = _desinstalar(powershell, raiz)

    assert resultado.returncode == 0, resultado.stderr
    assert not (raiz / ".venv").exists()
    assert (raiz / "storage" / "natxajo.db").read_bytes() == b"datos de prueba"
