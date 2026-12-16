"""M2 y M3: NATXAJO_HOME y la entrada del PATH del usuario, con PowerShell real y clave desechable.

Estas pruebas solo se ejecutan en Windows con PowerShell. En Linux se omiten. Estado: NO PROBADO en este
equipo (no hay PowerShell aquí); quedan pendientes de la validación en Windows.

Nunca tocan el PATH ni NATXAJO_HOME reales: cada prueba crea una clave desechable bajo
HKCU\\Software\\NATXAJO-Pruebas-<guid>, la pasa a las funciones con -Clave y la borra al terminar. Si alguna
función abriera HKCU\\Environment por error, la prueba lo detectaría porque el valor no aparecería en la
clave desechable.

El script se pasa como argumento codificado (-EncodedCommand), sin archivos .ps1 y sin cambiar la
directiva de ejecución. No se usa la entrada estándar (-Command -), porque Windows PowerShell 5.1
descarta en silencio los bloques de varias líneas leídos por ahí y sale con código 0 y sin salida.
"""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, Final

import pytest

RAIZ: Final = Path(__file__).resolve().parents[1]
HELPER: Final = RAIZ / "scripts" / "entorno-usuario.ps1"

PS_DISPONIBLE: Final = shutil.which("powershell") or shutil.which("pwsh")

pytestmark = [
    pytest.mark.skipif(sys.platform != "win32", reason="registro de Windows: solo en Windows"),
    pytest.mark.skipif(PS_DISPONIBLE is None, reason="PowerShell no está disponible"),
]


def _ps(valor: str) -> str:
    """Cadena literal de PowerShell entre comillas simples."""
    return "'" + valor.replace("'", "''") + "'"


def _ejecutar(cuerpo: str) -> dict[str, Any]:
    """Ejecuta un bloque de PowerShell con el helper cargado y devuelve el JSON que escribe."""
    ruta_clave = f"Software\\NATXAJO-Pruebas-{uuid.uuid4().hex}"
    guion = f"""
$ErrorActionPreference = 'Stop'
. {_ps(str(HELPER))}
$ruta = {_ps(ruta_clave)}
$clave = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($ruta)
$r = [ordered]@{{}}
try {{
{cuerpo}
}}
finally {{
    $clave.Close()
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($ruta, $false)
}}
$r | ConvertTo-Json -Compress
"""
    assert PS_DISPONIBLE is not None
    # -EncodedCommand recibe el guion en base64 de UTF-16LE. Es la forma que PowerShell ejecuta
    # completa; con la entrada estándar, los bloques de varias líneas se pierden sin ningún error.
    codificado = base64.b64encode(guion.encode("utf-16-le")).decode("ascii")
    resultado = subprocess.run(
        [PS_DISPONIBLE, "-NoProfile", "-NonInteractive", "-EncodedCommand", codificado],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert resultado.returncode == 0, resultado.stderr
    salida = resultado.stdout.strip()
    assert salida, f"PowerShell no devolvió salida. stderr: {resultado.stderr[:500]}"
    return json.loads(salida.splitlines()[-1])


# ----- M3: el PATH se escribe como valor crudo y sin reordenar -------------------------------------


def test_el_path_con_referencias_y_tipo_expand_string_se_conserva_al_anadir_y_quitar() -> None:
    datos = _ejecutar(
        r"""
    $clave.SetValue('Path', '%USERPROFILE%\bin;C:\Otra', [Microsoft.Win32.RegistryValueKind]::ExpandString)
    $r['anadida'] = Add-UserPathEntry -Carpeta 'C:\NATXAJO\bin' -Clave $clave
    $r['anadida_de_nuevo'] = Add-UserPathEntry -Carpeta 'C:\NATXAJO\bin' -Clave $clave
    $p = Get-ValorUsuarioCrudo -Clave $clave -Nombre 'Path'
    $r['path_tras_anadir'] = $p.Valor
    $r['tipo_tras_anadir'] = [string]$p.Tipo
    $r['quitada'] = Remove-UserPathEntry -Carpeta 'C:\NATXAJO\bin' -Clave $clave
    $p2 = Get-ValorUsuarioCrudo -Clave $clave -Nombre 'Path'
    $r['path_final'] = $p2.Valor
    $r['tipo_final'] = [string]$p2.Tipo
"""
    )
    assert datos["anadida"] is True
    assert datos["anadida_de_nuevo"] is False  # sin duplicar
    # La referencia %USERPROFILE% se escribe tal cual, sin expandir, y la entrada nueva va al final.
    assert datos["path_tras_anadir"] == r"%USERPROFILE%\bin;C:\Otra;C:\NATXAJO\bin"
    assert datos["tipo_tras_anadir"] == "ExpandString"
    assert datos["quitada"] is True
    assert datos["path_final"] == r"%USERPROFILE%\bin;C:\Otra"
    assert datos["tipo_final"] == "ExpandString"


def test_una_entrada_con_variable_se_reconoce_como_la_misma_carpeta_y_no_se_duplica() -> None:
    datos = _ejecutar(
        r"""
    $clave.SetValue('Path', '%USERPROFILE%\NATXAJO\bin', [Microsoft.Win32.RegistryValueKind]::ExpandString)
    $r['ya_estaba'] = Add-UserPathEntry -Carpeta ([Environment]::ExpandEnvironmentVariables('%USERPROFILE%\NATXAJO\bin')) -Clave $clave
    $p = Get-ValorUsuarioCrudo -Clave $clave -Nombre 'Path'
    $r['path'] = $p.Valor
"""
    )
    assert datos["ya_estaba"] is False
    assert datos["path"] == r"%USERPROFILE%\NATXAJO\bin"


def test_sin_path_previo_se_crea_con_la_entrada() -> None:
    datos = _ejecutar(
        r"""
    $r['anadida'] = Add-UserPathEntry -Carpeta 'C:\NATXAJO\bin' -Clave $clave
    $p = Get-ValorUsuarioCrudo -Clave $clave -Nombre 'Path'
    $r['path'] = $p.Valor
"""
    )
    assert datos["anadida"] is True
    assert datos["path"] == r"C:\NATXAJO\bin"


def test_quitar_una_entrada_que_no_esta_no_cambia_el_path() -> None:
    datos = _ejecutar(
        r"""
    $clave.SetValue('Path', 'C:\Uno;C:\Dos', [Microsoft.Win32.RegistryValueKind]::String)
    $r['quitada'] = Remove-UserPathEntry -Carpeta 'C:\NATXAJO\bin' -Clave $clave
    $p = Get-ValorUsuarioCrudo -Clave $clave -Nombre 'Path'
    $r['path'] = $p.Valor
    $r['tipo'] = [string]$p.Tipo
"""
    )
    assert datos["quitada"] is False
    assert datos["path"] == r"C:\Uno;C:\Dos"
    assert datos["tipo"] == "String"


# ----- M2: NATXAJO_HOME solo se retira si lo creó este script --------------------------------------


def test_natxajo_home_que_crea_el_script_se_retira_al_desinstalar() -> None:
    datos = _ejecutar(
        r"""
    $r['creada'] = Set-UserHome -Carpeta 'C:\NATXAJO' -Clave $clave
    $r['sin_cambios'] = Set-UserHome -Carpeta 'C:\NATXAJO' -Clave $clave
    $r['retirada'] = Remove-UserHome -Clave $clave
    $r['no_creada_tras_retirar'] = Remove-UserHome -Clave $clave
    $r['home_tras_retirar'] = $clave.GetValue('NATXAJO_HOME')
"""
    )
    assert datos["creada"] == "creada"
    assert datos["sin_cambios"] == "sin_cambios"
    assert datos["retirada"] == "retirada"
    assert datos["no_creada_tras_retirar"] == "no_creada"
    assert datos["home_tras_retirar"] is None


def test_natxajo_home_preexistente_de_otro_uso_no_se_cambia_ni_se_retira() -> None:
    datos = _ejecutar(
        r"""
    $clave.SetValue('NATXAJO_HOME', 'D:\Otra', [Microsoft.Win32.RegistryValueKind]::String)
    $r['conservada'] = Set-UserHome -Carpeta 'C:\NATXAJO' -Clave $clave
    $r['no_creada'] = Remove-UserHome -Clave $clave
    $r['valor_intacto'] = $clave.GetValue('NATXAJO_HOME')
"""
    )
    assert datos["conservada"] == "conservada"
    assert datos["no_creada"] == "no_creada"
    assert datos["valor_intacto"] == r"D:\Otra"


def test_natxajo_home_que_ya_apunta_a_la_carpeta_no_se_marca_como_propio() -> None:
    datos = _ejecutar(
        r"""
    $clave.SetValue('NATXAJO_HOME', 'C:\NATXAJO', [Microsoft.Win32.RegistryValueKind]::String)
    $r['ya_existia'] = Set-UserHome -Carpeta 'C:\NATXAJO' -Clave $clave
    $r['no_creada'] = Remove-UserHome -Clave $clave
    $r['valor_intacto'] = $clave.GetValue('NATXAJO_HOME')
"""
    )
    assert datos["ya_existia"] == "ya_existia"
    assert datos["no_creada"] == "no_creada"
    assert datos["valor_intacto"] == r"C:\NATXAJO"


def test_si_el_usuario_cambia_natxajo_home_al_desinstalar_se_conserva_su_valor() -> None:
    datos = _ejecutar(
        r"""
    $r['creada'] = Set-UserHome -Carpeta 'C:\NATXAJO' -Clave $clave
    $clave.SetValue('NATXAJO_HOME', 'E:\Mio', [Microsoft.Win32.RegistryValueKind]::String)
    $r['modificada'] = Remove-UserHome -Clave $clave
    $r['valor_intacto'] = $clave.GetValue('NATXAJO_HOME')
    $r['no_creada_despues'] = Remove-UserHome -Clave $clave
"""
    )
    assert datos["creada"] == "creada"
    assert datos["modificada"] == "modificada"
    assert datos["valor_intacto"] == r"E:\Mio"
    assert datos["no_creada_despues"] == "no_creada"


def test_si_la_variable_ya_no_existe_se_limpia_la_marca() -> None:
    datos = _ejecutar(
        r"""
    $r['creada'] = Set-UserHome -Carpeta 'C:\NATXAJO' -Clave $clave
    $clave.DeleteValue('NATXAJO_HOME', $false)
    $r['ya_no_existia'] = Remove-UserHome -Clave $clave
    $r['no_creada_despues'] = Remove-UserHome -Clave $clave
"""
    )
    assert datos["ya_no_existia"] == "ya_no_existia"
    assert datos["no_creada_despues"] == "no_creada"


def test_el_helper_no_abre_el_entorno_real_cuando_recibe_una_clave() -> None:
    # Si una funcion ignorase -Clave y abriese HKCU\Environment, esta lectura cambiaria; se compara con
    # el valor de la clave desechable y se asegura que el PATH real no se haya tocado.
    datos = _ejecutar(
        r"""
    $r['anadida'] = Add-UserPathEntry -Carpeta 'C:\Prueba-Aislada' -Clave $clave
    $r['en_clave'] = (Get-ValorUsuarioCrudo -Clave $clave -Nombre 'Path').Valor
    $r['en_entorno_real'] = ([Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment').GetValue('Path', '', 'DoNotExpandEnvironmentNames') -like '*Prueba-Aislada*')
"""
    )
    assert datos["anadida"] is True
    assert datos["en_clave"] == r"C:\Prueba-Aislada"
    assert datos["en_entorno_real"] is False
