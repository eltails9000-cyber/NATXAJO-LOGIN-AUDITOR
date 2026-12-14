"""M1: un solo criterio para elegir el Python de Windows (64 bits y Python 3.11 o posterior).

Qué se comprueba aquí, y con qué medios:

- Estático: los scripts de Windows usan la misma función (Find-PythonReal de scripts/nt-comun.ps1), y
  la lista de candidatos y la comprobación de arquitectura existen solo en ese archivo.
- Ejecutable en Linux: el texto exacto de la comprobación que nt-comun.ps1 pasa a Python se ejecuta con
  Python real. La arquitectura y la versión se simulan parcheando struct.calcsize y sys.version_info, así
  que se prueban las dos arquitecturas aunque este equipo sea de 64 bits. No es una prueba en un Python
  de 32 bits real.

Lo que NO se prueba aquí: PowerShell no está disponible en este equipo, así que Find-PythonReal no se ha
ejecutado. Su comportamiento en Windows queda pendiente de la validación en Windows (windows.yml o
scripts/validacion-windows.ps1).
"""

from __future__ import annotations

import re
import struct
import subprocess
import sys
from pathlib import Path
from typing import Final

import pytest

RAIZ: Final = Path(__file__).resolve().parents[1]
COMUN: Final = RAIZ / "scripts" / "nt-comun.ps1"
ARCHIVOS_QUE_BUSCAN_PYTHON: Final = (
    "launcher.ps1",
    "install.ps1",
    "diagnostico.ps1",
    "scripts/instalar-natxajo.ps1",
)
# Estos patrones solo pueden existir en nt-comun.ps1: son el criterio de arquitectura y de versión.
PATRONES_DEL_CRITERIO: Final = ("calcsize", "version_info", "Exe = 'py'", 'Exe = "py"')


def _texto(ruta: Path) -> str:
    return ruta.read_bytes().decode("utf-8-sig")


def _sin_comentarios(texto: str) -> str:
    texto = re.sub(r"<#.*?#>", "", texto, flags=re.DOTALL)
    return "\n".join(linea for linea in texto.splitlines() if not linea.lstrip().startswith("#"))


def _comprobacion_de_python() -> str:
    """Extrae el texto literal que Get-ComprobacionPython devuelve a PowerShell."""
    coincidencia = re.search(
        r'function Get-ComprobacionPython \{\s*return "([^"]+)"', _texto(COMUN), re.DOTALL
    )
    assert coincidencia, "Get-ComprobacionPython no devuelve una cadena literal"
    return coincidencia.group(1)


def _ejecutar_comprobacion(preparacion: str) -> int:
    """Ejecuta la comprobacion real en un proceso Python, tras una preparacion que simula el entorno."""
    codigo = (
        "import struct, sys\n"
        f"{preparacion}\n"
        f"exec(compile({_comprobacion_de_python()!r}, 'comprobacion', 'exec'))\n"
    )
    resultado = subprocess.run(
        [sys.executable, "-c", codigo], capture_output=True, text=True, timeout=60, check=False
    )
    return resultado.returncode


# ----- Estático: una sola fuente del criterio ---------------------------------------------------


def test_el_criterio_de_arquitectura_y_version_solo_existe_en_nt_comun() -> None:
    for ruta in ("launcher.ps1", "install.ps1", "diagnostico.ps1", "scripts/instalar-natxajo.ps1"):
        codigo = _sin_comentarios(_texto(RAIZ / ruta))
        for patron in PATRONES_DEL_CRITERIO:
            assert patron not in codigo, f"{ruta} repite el criterio de Python: {patron}"
    comun = _sin_comentarios(_texto(COMUN))
    for patron in ("calcsize", "version_info", "Exe = 'py'"):
        assert patron in comun, patron


@pytest.mark.parametrize("ruta", ARCHIVOS_QUE_BUSCAN_PYTHON)
def test_cada_script_que_busca_python_usa_find_pythonreal(ruta: str) -> None:
    codigo = _sin_comentarios(_texto(RAIZ / ruta))
    assert "Find-PythonReal" in codigo, f"{ruta} no usa Find-PythonReal"


def test_find_pythonreal_descarta_los_alias_de_la_microsoft_store() -> None:
    comun = _sin_comentarios(_texto(COMUN))
    cuerpo = comun[
        comun.index("function Find-PythonReal") : comun.index("function Get-PythonDelEntorno")
    ]
    assert "WindowsApps" in cuerpo
    assert "-CommandType Application" in cuerpo
    assert "Test-PythonValido $python" in cuerpo


def test_el_candidato_py_3_11_se_prueba_antes_que_py_3_y_los_alias_del_sistema() -> None:
    comun = _sin_comentarios(_texto(COMUN))
    cuerpo = comun[
        comun.index("$candidatos = @(") : comun.index("foreach ($candidato in $candidatos)")
    ]
    orden = [cuerpo.index(f"'{nombre}'") for nombre in ("-3.11", "-3", "python", "python3")]
    assert orden == sorted(orden)


def test_la_comprobacion_exige_64_bits_y_3_11_o_posterior() -> None:
    comprobacion = _comprobacion_de_python()
    assert "sys.version_info >= (3, 11)" in comprobacion
    assert "struct.calcsize('P') == 8" in comprobacion
    assert "sys.exit(0 if" in comprobacion


def test_el_mensaje_de_ayuda_indica_64_bits_y_la_version_minima() -> None:
    comun = _texto(COMUN)
    cuerpo = comun[
        comun.index("function Write-AyudaPython") : comun.index("function Write-AyudaPython") + 1200
    ]
    assert "64 bits" in cuerpo
    assert "3.11" in cuerpo


# ----- Ejecutable: el texto real de la comprobacion, con las dos arquitecturas simuladas -------


def test_el_texto_de_la_comprobacion_se_extrae_de_nt_comun() -> None:
    comprobacion = _comprobacion_de_python()
    assert comprobacion.startswith("import struct, sys;")


def test_python_64_bits_y_3_11_o_posterior_se_acepta() -> None:
    prep = "struct.calcsize = lambda formato: 8\nsys.version_info = (3, 11, 0, 'final', 0)"
    assert _ejecutar_comprobacion(prep) == 0


def test_python_64_bits_3_13_se_acepta() -> None:
    prep = "struct.calcsize = lambda formato: 8\nsys.version_info = (3, 13, 1, 'final', 0)"
    assert _ejecutar_comprobacion(prep) == 0


def test_python_de_32_bits_se_rechaza_aunque_sea_reciente() -> None:
    prep = "struct.calcsize = lambda formato: 4\nsys.version_info = (3, 13, 1, 'final', 0)"
    assert _ejecutar_comprobacion(prep) == 1


def test_python_de_64_bits_anterior_a_3_11_se_rechaza() -> None:
    prep = "struct.calcsize = lambda formato: 8\nsys.version_info = (3, 10, 12, 'final', 0)"
    assert _ejecutar_comprobacion(prep) == 1


def test_python_de_32_bits_y_anterior_a_3_11_se_rechaza() -> None:
    prep = "struct.calcsize = lambda formato: 4\nsys.version_info = (3, 9, 18, 'final', 0)"
    assert _ejecutar_comprobacion(prep) == 1


def test_el_interprete_real_de_esta_prueba_coincide_con_el_criterio() -> None:
    # Sin simulacion: el resultado debe coincidir con lo que la arquitectura y la version reales dicen.
    esperado = 0 if (sys.version_info >= (3, 11) and struct.calcsize("P") == 8) else 1
    assert _ejecutar_comprobacion("") == esperado
