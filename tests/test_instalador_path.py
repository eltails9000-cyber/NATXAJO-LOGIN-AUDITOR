"""Comprobaciones estáticas del instalador de Windows (scripts/instalar-natxajo.ps1).

Estas pruebas leen el texto del script y no lo ejecutan: PowerShell no existe en Linux. Verifican las
reglas que sí se pueden comprobar sin Windows: codificación compatible con Windows PowerShell 5.1,
ámbito de usuario en el PATH, marca para no quitar entradas ajenas, ausencia de sintaxis exclusiva de
PowerShell 7 y que ninguna acción borra los datos del usuario. La ejecución real corre en la CI de
Windows (.github/workflows/windows.yml) y en los pasos de PRUEBAS_WINDOWS.md.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parents[1]
SCRIPT = RAIZ / "scripts" / "instalar-natxajo.ps1"


@pytest.fixture(scope="module")
def script_bytes() -> bytes:
    return SCRIPT.read_bytes()


@pytest.fixture(scope="module")
def script() -> str:
    return SCRIPT.read_bytes().decode("utf-8-sig")


def _funcion(texto: str, nombre: str) -> str:
    inicio = texto.index(f"function {nombre}")
    fin = texto.index("\n}\n", inicio)
    return texto[inicio:fin]


def test_el_script_tiene_bom_utf8_y_solo_ascii(script_bytes: bytes) -> None:
    # Windows PowerShell 5.1 lee un .ps1 sin BOM como ANSI: el texto debe ir en ASCII tras el BOM.
    assert script_bytes.startswith(b"\xef\xbb\xbf")
    assert all(byte < 128 for byte in script_bytes[3:])


def test_el_path_que_se_modifica_es_solo_el_del_usuario(script: str) -> None:
    assert "'Path', $valor, 'User'" in script or "'Path', $null, 'User'" in script
    assert "'Machine'" not in script
    assert "LocalMachine" not in script
    assert "HKLM" not in script


def test_la_marca_existe_y_la_desinstalacion_solo_quita_lo_que_anadio(script: str) -> None:
    cuerpo = _funcion(script, "Remove-CommandFromPath")
    assert "$PathMarker" in cuerpo
    assert cuerpo.index("if (-not $carpeta)") < cuerpo.index("Remove-UserPathEntry")


def test_no_se_duplica_ni_se_pierden_entradas_del_path(script: str) -> None:
    anadir = _funcion(script, "Add-UserPathEntry")
    assert "Test-PathEntry" in anadir
    assert "return $false" in anadir
    quitar = _funcion(script, "Remove-UserPathEntry")
    # Solo se filtran las entradas que coinciden; el resto se vuelve a escribir tal cual.
    assert "-not (Test-PathEntry" in quitar


def test_la_comparacion_expande_las_variables_de_entorno(script: str) -> None:
    # Una entrada como %APPDATA%\\Python\\Scripts ya presente debe reconocerse, no duplicarse.
    cuerpo = _funcion(script, "Test-PathEntry")
    assert cuerpo.count("ExpandEnvironmentVariables") == 2


def test_la_comparacion_de_rutas_no_distingue_mayusculas(script: str) -> None:
    cuerpo = _funcion(script, "Test-PathEntry")
    assert "OrdinalIgnoreCase" in cuerpo
    assert "TrimEnd('\\')" in cuerpo


def test_no_se_usa_sintaxis_exclusiva_de_powershell_7(script: str) -> None:
    # Operadores de PowerShell 7 que Windows PowerShell 5.1 no entiende.
    lineas = [linea for linea in script.splitlines() if not linea.lstrip().startswith("#")]
    codigo = "\n".join(lineas)
    for patron in (r"\?\?", r"&&", r"\|\|", r"-Parallel", r"\?\."):
        assert re.search(patron, codigo) is None, patron


def test_ninguna_accion_borra_la_carpeta_de_datos(script: str) -> None:
    for linea in script.splitlines():
        if "Remove-Item" in linea:
            assert "env:" in linea, linea
        assert "Remove-Item -Recurse" not in linea


def test_los_bloques_estan_equilibrados(script: str) -> None:
    assert script.count("{") == script.count("}")
    assert script.count("(") == script.count(")")
    assert script.count("[") == script.count("]")


def test_las_acciones_son_las_documentadas(script: str) -> None:
    assert "ValidateSet('instalar', 'actualizar', 'desinstalar', 'estado')" in script
    for accion in ("'instalar' {", "'actualizar' {", "'desinstalar' {", "'estado' {"):
        assert accion in script


def test_invoke_python_no_devuelve_la_salida_de_pip(script: str) -> None:
    # Regresion: sin Out-Host, la salida de pip se mezcla con el codigo de salida y las comprobaciones
    # 'if ($codigo -ne 0)' fallan aunque pip termine bien.
    cuerpo = _funcion(script, "Invoke-Python")
    assert "| Out-Host" in cuerpo
    assert cuerpo.index("| Out-Host") < cuerpo.index("return $LASTEXITCODE")


def test_la_desinstalacion_conserva_las_carpetas_de_datos(script: str) -> None:
    assert "Los datos de $ProjectRoot se conservan" in script
    assert "este script no lo hace" in script


def _bloque(texto: str, inicio: str, fin: str) -> str:
    return texto[texto.index(inicio) : texto.index(fin)]


def test_el_parametro_de_autorizacion_existe_y_la_funcion_se_define_una_vez(script: str) -> None:
    assert script.count("[switch]$ModificarEntorno") == 1
    assert script.count("function Confirm-EnvironmentChange") == 1


def test_instalar_y_actualizar_cambian_el_entorno_solo_con_autorizacion(script: str) -> None:
    bloques = (
        _bloque(script, "'instalar' {", "'actualizar' {"),
        _bloque(script, "'actualizar' {", "'desinstalar' {"),
    )
    for bloque in bloques:
        autorizacion = bloque.index("if (Confirm-EnvironmentChange)")
        assert autorizacion < bloque.index("Set-UserHome $ProjectRoot")
        assert autorizacion < bloque.index("Add-CommandToPath $Python")


def test_sin_consola_interactiva_la_confirmacion_no_cambia_nada(script: str) -> None:
    cuerpo = _funcion(script, "Confirm-EnvironmentChange")
    assert cuerpo.index("if ($ModificarEntorno) { return $true }") < cuerpo.index(
        "IsInputRedirected"
    )
    assert cuerpo.index("IsInputRedirected") < cuerpo.index("Read-Host")
    assert cuerpo.count("return $false") == 2
