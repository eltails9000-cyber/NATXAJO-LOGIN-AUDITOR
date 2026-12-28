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
HELPER = RAIZ / "scripts" / "entorno-usuario.ps1"
COMUN = RAIZ / "scripts" / "nt-comun.ps1"


@pytest.fixture(scope="module")
def script_bytes() -> bytes:
    return SCRIPT.read_bytes()


def _leer(ruta: Path, codificacion: str = "utf-8") -> str:
    """Texto con fin de línea «\\n»: en Windows, Git puede descargar los scripts con «\\r\\n»."""
    return ruta.read_bytes().decode(codificacion).replace("\r\n", "\n")


@pytest.fixture(scope="module")
def script() -> str:
    return _leer(SCRIPT, "utf-8-sig")


@pytest.fixture(scope="module")
def helper() -> str:
    return _leer(HELPER)


@pytest.fixture(scope="module")
def comun() -> str:
    return _leer(COMUN)


def _sin_comentarios(texto: str) -> str:
    texto = re.sub(r"<#.*?#>", "", texto, flags=re.DOTALL)
    return "\n".join(linea for linea in texto.splitlines() if not linea.lstrip().startswith("#"))


def _funcion(texto: str, nombre: str) -> str:
    inicio = texto.index(f"function {nombre}")
    fin = texto.index("\n}\n", inicio)
    return texto[inicio:fin]


def test_el_script_tiene_bom_utf8_y_solo_ascii(script_bytes: bytes) -> None:
    # Windows PowerShell 5.1 lee un .ps1 sin BOM como ANSI: el texto debe ir en ASCII tras el BOM.
    assert script_bytes.startswith(b"\xef\xbb\xbf")
    assert all(byte < 128 for byte in script_bytes[3:])


def test_el_path_que_se_modifica_es_solo_el_del_usuario(script: str, helper: str) -> None:
    codigo = _sin_comentarios(script) + _sin_comentarios(helper)
    assert "OpenSubKey('Environment'" in helper
    assert "'Machine'" not in codigo
    assert "LocalMachine" not in codigo
    assert "HKLM" not in codigo


def test_la_marca_existe_y_la_desinstalacion_solo_quita_lo_que_anadio(script: str) -> None:
    cuerpo = _funcion(script, "Remove-CommandFromPath")
    assert "$PathMarker" in cuerpo
    assert cuerpo.index("if (-not $carpeta)") < cuerpo.index("Remove-UserPathEntry")


def test_no_se_duplica_ni_se_pierden_entradas_del_path(helper: str) -> None:
    anadir = _funcion(helper, "Add-UserPathEntry")
    assert "Test-PathEntry" in anadir
    assert "return $false" in anadir
    quitar = _funcion(helper, "Remove-UserPathEntry")
    # Solo se filtran las entradas que coinciden; el resto se vuelve a escribir tal cual.
    assert "-not (Test-PathEntry" in quitar


def test_la_comparacion_expande_las_variables_de_entorno(helper: str) -> None:
    # Una entrada como %APPDATA%\\Python\\Scripts ya presente debe reconocerse, no duplicarse.
    cuerpo = _funcion(helper, "Test-PathEntry")
    assert cuerpo.count("ExpandEnvironmentVariables") == 2


def test_la_comparacion_de_rutas_no_distingue_mayusculas(helper: str) -> None:
    cuerpo = _funcion(helper, "Test-PathEntry")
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


def test_invoke_python_no_devuelve_la_salida_de_pip(comun: str) -> None:
    # Regresion: sin Out-Host, la salida de pip se mezcla con el codigo de salida y las comprobaciones
    # 'if ($codigo -ne 0)' fallan aunque pip termine bien. Invoke-Python vive en nt-comun.ps1.
    cuerpo = _funcion(comun, "Invoke-Python")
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


# ----- M2 y M3: propiedad de NATXAJO_HOME y escritura cruda del PATH -------------------------------


def test_el_path_se_lee_y_se_escribe_como_valor_crudo_con_su_tipo(helper: str) -> None:
    codigo = _sin_comentarios(helper)
    # Sin expandir %VAR% al leer, y con el tipo original al escribir (REG_EXPAND_SZ se conserva).
    assert "DoNotExpandEnvironmentNames" in codigo
    assert "GetValueKind" in codigo
    assert "SetValue($Nombre" in codigo
    assert "SetEnvironmentVariable" not in codigo
    assert "GetEnvironmentVariable" not in codigo


def test_la_escritura_del_path_se_verifica_y_restaura_si_falla(helper: str) -> None:
    cuerpo = _funcion(helper, "Set-PathUsuario")
    assert "verificacion" in cuerpo
    assert cuerpo.index("catch") < cuerpo.index("Valor $previo.Valor -Tipo $previo.Tipo")
    assert "throw" in cuerpo


def test_el_limite_de_longitud_del_path_se_comprueba_antes_de_escribir(helper: str) -> None:
    cuerpo = _funcion(helper, "Set-PathUsuario")
    escritura = "Set-ValorUsuarioCrudo -Clave $Clave -Nombre 'Path' -Valor $valorEscritura"
    assert cuerpo.index("$MaxUserPathLength") < cuerpo.index(escritura)


def test_la_entrada_del_path_se_anade_al_final_sin_reordenar_el_resto(helper: str) -> None:
    cuerpo = _funcion(helper, "Add-UserPathEntry")
    assert "$previo.Valor + ';' + $Carpeta" in cuerpo
    assert "$previo.Valor + $Carpeta" in cuerpo  # valor que ya acaba en ';'


def test_el_home_solo_se_reemplaza_si_lo_creo_este_script(helper: str) -> None:
    cuerpo = _funcion(helper, "Set-UserHome")
    assert "$HomeMarca" in cuerpo
    assert "if ($marca.Existe" in cuerpo
    assert cuerpo.index("if ($marca.Existe") < cuerpo.index("'actualizada'")
    # Un valor preexistente distinto no se toca: se devuelve 'conservada' sin escribir.
    assert "'ya_existia'" in cuerpo
    assert cuerpo.index("'actualizada'") < cuerpo.index("'conservada'")


def test_el_home_no_se_retira_sin_marca(helper: str) -> None:
    cuerpo = _funcion(helper, "Remove-UserHome")
    assert "if (-not $marca.Existe) { return 'no_creada' }" in cuerpo
    assert cuerpo.index("'no_creada'") < cuerpo.index("'retirada'")
    assert "'modificada'" in cuerpo


def test_desinstalar_solo_borra_la_variable_si_este_script_la_creo(script: str) -> None:
    bloque = _bloque(script, "'desinstalar' {", "'estado' {")
    assert "if ($estadoHome -in @('retirada', 'ya_no_existia'))" in bloque
    assert bloque.index("Remove-UserHome") < bloque.index("if ($estadoHome -in")


def test_instalar_usa_el_buscador_de_python_compartido(script: str, comun: str) -> None:
    assert "Find-PythonReal" in script
    assert "function Find-Python " not in script
    assert "function Invoke-Python" not in script
    assert "function Find-PythonReal" in comun
    assert ". (Join-Path $PSScriptRoot 'nt-comun.ps1')" in script
    assert ". (Join-Path $PSScriptRoot 'entorno-usuario.ps1')" in script
