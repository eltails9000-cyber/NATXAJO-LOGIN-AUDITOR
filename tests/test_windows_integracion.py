"""Capa de Windows: wrappers, instalador y flujo de CI, comprobados de forma estática.

Estas pruebas no ejecutan PowerShell ni CMD en Linux. Comprueban el texto de los scripts y, cuando
hay PowerShell disponible (por ejemplo, en el runner de Windows), que los scripts se analizan sin
errores. La ejecución real de los comandos en Windows la hace el flujo de CI (windows.yml).
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "launcher.ps1"
WRAPPER_CMD = ROOT / "natxajo.cmd"
WRAPPER_PS1 = ROOT / "natxajo.ps1"
INSTALLER = ROOT / "scripts" / "instalar-natxajo.ps1"
HELPER = ROOT / "scripts" / "entorno-usuario.ps1"
COMUN = ROOT / "scripts" / "nt-comun.ps1"
WORKFLOW = ROOT / ".github" / "workflows" / "windows.yml"
BOM = b"\xef\xbb\xbf"


def _texto(ruta: Path) -> str:
    return ruta.read_bytes().decode("utf-8-sig")


# ----- Wrappers ----------------------------------------------------------------------------------


def test_natxajo_cmd_delegates_to_the_launcher_and_forwards_arguments() -> None:
    texto = _texto(WRAPPER_CMD)

    assert "launcher.ps1" in texto
    assert "%*" in texto
    assert "exit /b %ERRORLEVEL%" in texto


def test_natxajo_cmd_is_ascii_with_crlf_line_endings() -> None:
    bruto = WRAPPER_CMD.read_bytes()

    assert all(byte < 0x80 for byte in bruto)
    assert b"\r\n" in bruto
    assert b"\n" not in bruto.replace(b"\r\n", b"")


def test_natxajo_ps1_delegates_to_the_launcher_and_propagates_the_exit_code() -> None:
    texto = _texto(WRAPPER_PS1)

    assert "launcher.ps1" in texto
    assert "@args" in texto
    assert texto.rstrip().endswith("exit $LASTEXITCODE")
    assert "python" not in texto.lower().replace("launcher", "")


def test_natxajo_ps1_has_a_bom_for_windows_powershell_51() -> None:
    assert WRAPPER_PS1.read_bytes().startswith(BOM)


def test_the_launcher_banner_goes_to_stderr_so_json_output_stays_clean() -> None:
    texto = _texto(LAUNCHER)

    assert '[Console]::Error.WriteLine("Python' in texto
    assert 'Write-Host "Python' not in texto


# ----- Instalador --------------------------------------------------------------------------------


def test_the_installer_uses_the_same_interpreter_candidates_as_the_launcher() -> None:
    lanzador = _texto(LAUNCHER)
    instalador = _texto(INSTALLER)
    comun = _texto(COMUN)

    # Un solo criterio de interprete: lanzador e instalador usan Find-PythonReal de nt-comun.ps1 y
    # ninguno de los dos mantiene una lista de candidatos propia.
    assert "Find-PythonReal" in lanzador
    assert "Find-PythonReal" in instalador
    assert "function Find-PythonReal" in comun
    for fragmento in ("'-3.11'", "'-3'", "Exe = 'python'", "Exe = 'python3'", "WindowsApps"):
        assert fragmento in comun, fragmento
    for texto in (lanzador, instalador):
        assert "Exe = 'py'" not in texto
        assert 'Exe = "py"' not in texto


def test_the_installer_never_removes_user_data() -> None:
    for ruta in (INSTALLER, HELPER):
        texto = _texto(ruta)
        for linea in texto.splitlines():
            if "Remove-Item" in linea:
                assert "env:" in linea, f"{ruta.name}: {linea}"
        assert "-Recurse" not in texto, ruta.name
        assert "Remove-Item -LiteralPath" not in texto, ruta.name


def test_the_installer_only_touches_the_natxajo_home_variable_at_user_scope() -> None:
    helper = _texto(HELPER)
    texto = _texto(INSTALLER)

    # Las escrituras van al registro crudo de HKCU\Environment, nunca a HKLM ni a las API de entorno.
    assert "$HomeVariable = 'NATXAJO_HOME'" in helper
    assert "$HomeMarca = 'NATXAJO_HOME_INSTALADOR'" in helper
    assert "OpenSubKey('Environment'" in helper
    # El comentario de cabecera nombra estas API para explicar que no se usan: se busca la llamada.
    assert "SetEnvironmentVariable(" not in helper
    assert "GetEnvironmentVariable(" not in helper
    assert "'Machine'" not in helper
    assert "LocalMachine" not in helper
    assert "'Machine'" not in texto
    assert "Set-UserHome" in texto
    assert "Remove-UserHome" in texto


def test_uninstall_asks_before_acting_unless_confirmed() -> None:
    texto = _texto(INSTALLER)

    assert "[switch]$Confirmar" in texto
    assert "if (-not $Confirmar)" in texto
    assert "Read-Host" in texto
    assert "se conservan" in texto


def test_the_installer_does_not_change_the_execution_policy() -> None:
    lowered = _texto(INSTALLER).lower()

    assert "set-executionpolicy" not in lowered
    assert "unrestricted" not in lowered
    assert "bypass" not in lowered.replace("-executionpolicy bypass", "")


def test_the_installer_avoids_powershell_7_only_syntax() -> None:
    texto = _texto(INSTALLER)

    assert "??" not in texto
    assert "?." not in texto
    assert not re.search(r"\?\s[^?\n]+\s:\s", texto)


# ----- CI ----------------------------------------------------------------------------------------


def _flujo() -> dict[str, Any]:
    datos = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(datos, dict)
    return datos


def test_the_workflow_is_valid_yaml_and_runs_on_windows_latest() -> None:
    flujo = _flujo()
    job = flujo["jobs"]["pruebas-windows"]

    assert job["runs-on"] == "windows-latest"


def test_the_matrix_covers_windows_powershell_51_powershell_7_and_cmd() -> None:
    matriz = _flujo()["jobs"]["pruebas-windows"]["strategy"]["matrix"]

    assert matriz["shell"] == ["powershell", "pwsh", "cmd"]


def test_each_shell_runs_the_suite_and_a_smoke_test_of_its_wrapper() -> None:
    job = _flujo()["jobs"]["pruebas-windows"]
    pasos = job["steps"]
    suites = [p for p in pasos if "pytest" in str(p.get("run", ""))]
    humos = {p["if"]: str(p["run"]) for p in pasos if "natxajo" in str(p.get("run", ""))}

    assert len(suites) == 1
    assert job["defaults"]["run"]["shell"] == "${{ matrix.shell }}"
    assert "shell" not in suites[0]  # hereda la consola de la matriz
    assert "natxajo.cmd" in humos["matrix.shell == 'cmd'"]
    assert "natxajo.ps1" in humos["matrix.shell == 'powershell'"]
    assert "natxajo.ps1" in humos["matrix.shell == 'pwsh'"]


def test_no_step_uses_an_expression_as_shell() -> None:
    """GitHub rechaza el workflow entero, sin crear jobs, si `shell` de un paso lleva una expresión."""
    for nombre, job in _flujo()["jobs"].items():
        assert job["defaults"]["run"]["shell"] == "${{ matrix.shell }}", nombre
        for paso in job["steps"]:
            assert "${{" not in str(paso.get("shell", "")), (nombre, paso.get("name"))


def test_the_workflow_has_read_only_permissions_and_no_secrets() -> None:
    flujo = _flujo()
    texto = WORKFLOW.read_text(encoding="utf-8")

    assert flujo["permissions"] == {"contents": "read"}
    assert "secrets." not in texto


# ----- Análisis real cuando hay PowerShell -------------------------------------------------------


def _powershell() -> str | None:
    return shutil.which("pwsh") or shutil.which("powershell")


@pytest.mark.parametrize("script", [WRAPPER_PS1, INSTALLER])
def test_powershell_scripts_parse_when_powershell_is_available(script: Path) -> None:
    ejecutable = _powershell()
    if ejecutable is None:
        pytest.skip(
            "PowerShell no está disponible: el análisis real se hace en el runner de Windows"
        )
    comando = (
        "$errores = $null; "
        "[void][System.Management.Automation.Language.Parser]::ParseFile("
        f"'{script}', [ref]$null, [ref]$errores); "
        "if ($errores.Count -gt 0) { $errores | ForEach-Object { $_.Message }; exit 1 }"
    )
    resultado = subprocess.run(
        [ejecutable, "-NoProfile", "-Command", comando],
        capture_output=True,
        text=True,
        check=False,
    )
    assert resultado.returncode == 0, resultado.stdout + resultado.stderr
