"""Instalación nativa en Windows: scripts de la raíz, instalador, lanzadores, diagnóstico y documentación.

Estas pruebas se ejecutan en cualquier sistema. Comprueban la forma de los scripts (sintaxis compatible con
Windows PowerShell 5.1 y PowerShell 7, codificación, qué modifican y qué no) y la documentación. No ejecutan
PowerShell: si PowerShell está disponible, además se comprueba que cada script se analiza sin errores. La
ejecución real en Windows la hace la CI (.github/workflows/windows.yml).
"""

from __future__ import annotations

import re
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Final

import pytest

RAIZ: Final = Path(__file__).resolve().parent.parent
SCRIPTS_PS: Final = (
    "install.ps1",
    "start.ps1",
    "cli.ps1",
    "uninstall.ps1",
    "diagnostico.ps1",
    "launcher.ps1",
    "natxajo.ps1",
    "scripts/nt-comun.ps1",
)
# Estos dos sí escriben el PATH (instalar, con autorización) o son la validación en Windows. Solo se
# comprueban su codificación, sintaxis y análisis; las pruebas de PATH y de directorio no los incluyen.
SCRIPTS_PS_ADICIONALES: Final = (
    "scripts/instalar-natxajo.ps1",
    "scripts/entorno-usuario.ps1",
    "scripts/validacion-windows.ps1",
)
TODOS_LOS_PS: Final = SCRIPTS_PS + SCRIPTS_PS_ADICIONALES
# Sintaxis que solo existe en PowerShell 7: no puede aparecer en ningún script de la instalación.
SINTAXIS_SOLO_PS7: Final = (
    r"\?\?",
    r"\?\.",
    r"&&",
    r"\|\|",
    r"-Parallel",
    r"\$PSStyle",
    r"-AsByteStream",
    r"-AsHashtable",
    r"-SkipCertificateCheck",
    r"-NoProxy",
    r"\?\s*\$",
)


def _leer(ruta: str) -> str:
    return (RAIZ / ruta).read_text(encoding="utf-8-sig")


def _bytes(ruta: str) -> bytes:
    return (RAIZ / ruta).read_bytes()


def _codigo(ruta: str) -> str:
    """Texto del script sin los comentarios de línea ni los bloques de ayuda, para buscar sintaxis."""
    texto = _leer(ruta)
    texto = re.sub(r"<#.*?#>", "", texto, flags=re.DOTALL)
    return "\n".join(linea for linea in texto.splitlines() if not linea.lstrip().startswith("#"))


# ----- Archivos y codificación -----------------------------------------------------------------


@pytest.mark.parametrize("ruta", TODOS_LOS_PS)
def test_el_script_existe_y_tiene_bom_si_contiene_texto_no_ascii(ruta: str) -> None:
    datos = _bytes(ruta)
    assert (RAIZ / ruta).is_file()
    if any(byte > 127 for byte in datos):
        # Windows PowerShell 5.1 lee un .ps1 sin BOM como ANSI: los acentos se corrompen.
        assert datos.startswith(b"\xef\xbb\xbf"), f"{ruta} tiene texto no ASCII sin BOM"


def test_los_scripts_de_la_raiz_no_contienen_bytes_nulos() -> None:
    for ruta in TODOS_LOS_PS:
        assert b"\x00" not in _bytes(ruta), f"{ruta} contiene bytes nulos"


@pytest.mark.parametrize("ruta", TODOS_LOS_PS)
def test_no_hay_sintaxis_exclusiva_de_powershell_7(ruta: str) -> None:
    codigo = _codigo(ruta)
    for patron in SINTAXIS_SOLO_PS7:
        assert not re.search(patron, codigo), f"{ruta} usa sintaxis de PowerShell 7: {patron}"


@pytest.mark.parametrize("ruta", SCRIPTS_PS)
def test_se_usa_siempre_la_raiz_del_script_y_no_la_carpeta_actual(ruta: str) -> None:
    codigo = _codigo(ruta)
    if ruta == "scripts/nt-comun.ps1":
        return  # libreria: la carga el script que la llama, que ya localiza la raiz
    if ruta == "launcher.ps1" or ruta == "natxajo.ps1":
        assert "$MyInvocation.MyCommand.Path" in codigo or "$PSScriptRoot" in codigo
        return
    assert "$PSScriptRoot" in codigo, f"{ruta} debe localizar la raiz con $PSScriptRoot"
    # Rutas siempre con Join-Path o -LiteralPath: nada de rutas relativas al directorio actual.
    assert not re.search(r"\.\\(scripts|src|config|storage|reports|\.venv)", codigo), ruta


def test_los_scripts_no_cambian_el_directorio_de_la_sesion_del_usuario() -> None:
    for ruta in SCRIPTS_PS:
        if ruta == "uninstall.ps1":
            continue  # excepción fijada abajo: solo -EliminarTodo sale de la carpeta que borra
        codigo = _codigo(ruta)
        assert "Set-Location" not in codigo, (
            f"{ruta} usa Set-Location, que cambia la carpeta de la sesion"
        )


def test_uninstall_solo_cambia_de_carpeta_dentro_de_eliminartodo() -> None:
    codigo = _codigo("uninstall.ps1")
    # Windows no borra la carpeta que es el directorio actual del proceso: hay que salir antes.
    assert codigo.count("Set-Location") == 1
    inicio = codigo.index("if ($EliminarTodo)")
    fin = codigo.index("$ruta = Get-RutaVenv $Raiz")
    assert inicio < codigo.index("Set-Location") < fin


# ----- Lo que no deben modificar -----------------------------------------------------------------


def test_ningun_script_de_la_instalacion_modifica_el_path_ni_las_variables_del_usuario() -> None:
    for ruta in SCRIPTS_PS:
        codigo = _codigo(ruta)
        assert "SetEnvironmentVariable" not in codigo, (
            f"{ruta} escribe variables de entorno persistentes"
        )
        assert "'Path'" not in codigo and '"Path"' not in codigo, f"{ruta} toca el PATH"


def test_ningun_script_cambia_la_politica_de_ejecucion() -> None:
    for ruta in SCRIPTS_PS:
        assert "Set-ExecutionPolicy" not in _codigo(ruta), ruta


def test_uninstall_solo_borra_el_entorno_o_el_proyecto_completo_con_eliminartodo() -> None:
    for ruta in (
        "install.ps1",
        "start.ps1",
        "cli.ps1",
        "diagnostico.ps1",
        "launcher.ps1",
        "natxajo.ps1",
    ):
        assert "Remove-Item" not in _codigo(ruta), f"{ruta} no debe borrar nada"
    codigo = _codigo("uninstall.ps1")
    borrados = re.findall(r"Remove-Item[^\n]*", codigo)
    assert borrados == [
        "Remove-Item -LiteralPath $Raiz -Recurse -Force -ErrorVariable errores -ErrorAction SilentlyContinue",
        "Remove-Item -LiteralPath $ruta -Recurse -Force -ErrorVariable errores -ErrorAction SilentlyContinue",
    ], borrados


def test_uninstall_no_nombra_las_carpetas_de_datos_como_objetivo_de_borrado() -> None:
    codigo = _codigo("uninstall.ps1")
    for carpeta in ("config", "storage", "reports", "versions", "modules"):
        assert not re.search(rf"Remove-Item[^\n]*{carpeta}", codigo), carpeta


def test_uninstall_solo_borra_entornos_virtuales_reconocidos() -> None:
    codigo = _codigo("uninstall.ps1")
    assert "pyvenv.cfg" in codigo
    assert codigo.index("pyvenv.cfg") < codigo.index("Remove-Item -LiteralPath $ruta")


def test_uninstall_pide_confirmacion_salvo_con_confirmar() -> None:
    codigo = _codigo("uninstall.ps1")
    assert "[switch]$Confirmar" in codigo
    assert "if (-not $Confirmar)" in codigo
    assert "Read-Host" in codigo
    assert "-cne 'SI'" in codigo  # coincidencia exacta; cualquier otra respuesta cancela


def test_eliminartodo_exige_escribir_eliminar_y_confirmar_no_lo_salta() -> None:
    codigo = _codigo("uninstall.ps1")
    assert "[switch]$EliminarTodo" in codigo
    inicio = codigo.index("if ($EliminarTodo)")
    fin = codigo.index("$ruta = Get-RutaVenv $Raiz")  # fin del bloque -EliminarTodo
    bloque = codigo[inicio:fin]
    assert "-cne 'ELIMINAR'" in bloque  # coincidencia exacta: no basta con SI
    assert "Read-Host" in bloque
    assert "$Confirmar" not in bloque  # -Confirmar no puede saltarse esta confirmación
    assert "IsInputRedirected" in bloque  # sin consola interactiva no borra nada
    assert bloque.index("-cne 'ELIMINAR'") < bloque.index("Remove-Item -LiteralPath $Raiz")
    assert "exit 0" in bloque  # el bloque termina aquí y no llega al borrado del entorno


def test_eliminartodo_comprueba_la_carpeta_y_sale_de_ella_antes_de_borrar() -> None:
    codigo = _codigo("uninstall.ps1")
    assert "GetPathRoot" in codigo  # nunca la raíz de una unidad
    for marca in ("pyproject.toml", "install.ps1", "uninstall.ps1", "natxajo_auditor"):
        assert marca in codigo, marca
    assert codigo.index("GetPathRoot") < codigo.index("Remove-Item -LiteralPath $Raiz")
    assert codigo.index("Set-Location") < codigo.index("Remove-Item -LiteralPath $Raiz")


# ----- Instalador: idempotencia y datos ---------------------------------------------------------


def test_install_reutiliza_el_entorno_que_funciona_y_no_lo_recrea() -> None:
    codigo = _codigo("install.ps1")
    assert "if ($estado -eq 'valido')" in codigo
    assert "reutiliza" in codigo


def test_un_entorno_roto_se_renombra_y_no_se_borra() -> None:
    codigo = _codigo("install.ps1")
    assert "Move-VenvRoto" in codigo
    assert "Remove-Item" not in codigo
    helper = _codigo("scripts/nt-comun.ps1")
    assert "Move-Item" in helper
    assert "Remove-Item -LiteralPath (Get-RutaVenv" not in helper


def test_las_carpetas_de_datos_solo_se_crean_si_faltan() -> None:
    helper = _codigo("scripts/nt-comun.ps1")
    bloque = helper[
        helper.index("function New-CarpetasDeDatos") : helper.index(
            "function Test-CarpetaEscribible"
        )
    ]
    assert "-not (Test-Path" in bloque
    assert "New-Item" in bloque
    assert "Remove-Item" not in bloque


def test_install_comprueba_permisos_python_windows_y_no_instala_versiones_incompatibles() -> None:
    codigo = _codigo("install.ps1")
    assert "Test-SistemaCompatible" in codigo
    assert "Test-CarpetaEscribible" in codigo
    assert "Find-PythonReal" in codigo
    assert "Write-AyudaPython" in codigo
    helper = _codigo("scripts/nt-comun.ps1")
    assert "sys.version_info >= (3, 11)" in helper
    assert "calcsize('P') == 8" in helper
    assert "WindowsApps" in helper


def test_install_no_usa_pip_con_un_indice_ni_descargas_externas_propias() -> None:
    codigo = _codigo("install.ps1")
    assert "-m', 'pip', 'install'" in codigo
    assert "--index-url" not in codigo and "--extra-index-url" not in codigo
    assert "Invoke-WebRequest" not in codigo and "DownloadFile" not in codigo


# ----- Lanzadores ----------------------------------------------------------------------------------


def test_start_pasa_gui_y_sin_navegador_y_devuelve_el_codigo() -> None:
    codigo = _codigo("start.ps1")
    assert "'main.py', '--gui'" in codigo
    assert "--sin-navegador" in codigo
    assert "exit $codigo" in codigo


def test_cli_pasa_todos_los_argumentos_y_muestra_ayuda_sin_ellos() -> None:
    codigo = _codigo("cli.ps1")
    assert "$args" in codigo
    assert "'--help'" in codigo
    assert "(@('main.py') + $argumentos)" in codigo
    assert "exit $codigo" in codigo


@pytest.mark.parametrize("ruta", ["start.ps1", "cli.ps1"])
def test_los_lanzadores_usan_el_entorno_y_restauran_la_carpeta(ruta: str) -> None:
    codigo = _codigo(ruta)
    assert "Get-PythonDelEntorno $Raiz" in codigo
    assert "Push-Location -LiteralPath $Raiz" in codigo
    assert "Pop-Location" in codigo
    assert "install.ps1" in codigo  # el mensaje de error indica como arreglarlo


def test_launcher_usa_el_entorno_antes_que_el_python_del_sistema() -> None:
    codigo = _codigo("launcher.ps1")
    # El entorno .venv se comprueba antes de buscar el Python del sistema, que se delega en nt-comun.ps1.
    assert "nt-comun.ps1" in codigo
    assert codigo.index("Get-PythonDelEntorno") < codigo.index("Find-PythonReal")
    assert "Aviso: no hay entorno .venv" in codigo
    assert "Push-Location -LiteralPath $ProjectRoot" in codigo
    assert "$Codigo = $LASTEXITCODE" in codigo


# ----- Diagnóstico ---------------------------------------------------------------------------------


def test_diagnostico_muestra_las_secciones_pedidas() -> None:
    codigo = _codigo("diagnostico.ps1")
    for seccion in (
        "'Sistema'",
        "'Python'",
        "'Entorno virtual'",
        "'Paquete y dependencias'",
        "'Archivos principales'",
        "'Recursos de la GUI'",
        "'Configuracion y datos'",
        "'Comprobacion de inicio'",
    ):
        assert seccion in codigo, seccion
    assert "Test-SistemaCompatible" in codigo
    assert "Find-PythonReal" in codigo


def test_diagnostico_arranca_la_gui_de_verdad_y_la_detiene() -> None:
    codigo = _codigo("diagnostico.ps1")
    assert "Start-GuiControlada" in codigo
    assert "Stop-GuiControlada" in codigo
    assert "Get-EstadoHttp" in codigo
    assert "static/app.js" in codigo
    assert "finally" in codigo
    assert "Stop-GuiControlada $control" in codigo[codigo.index("finally {") :]


def test_diagnostico_nunca_imprime_configuracion_ni_secretos() -> None:
    codigo = _codigo("diagnostico.ps1")
    assert "Write-Host $contenido" not in codigo
    assert "ConvertFrom-Json" in codigo  # solo valida el JSON
    assert "$null = Get-Content" in codigo  # el contenido se lee y se descarta; solo se valida


def test_el_arranque_controlado_usa_python_sin_bufer_para_leer_la_direccion() -> None:
    helper = _codigo("scripts/nt-comun.ps1")
    bloque = helper[
        helper.index("function Start-GuiControlada") : helper.index("function Stop-GuiControlada")
    ]
    assert "'-u'" in bloque
    assert "--sin-navegador" in bloque
    assert "-RedirectStandardOutput" in bloque
    assert "-WindowStyle Hidden" in bloque


def test_el_cliente_de_la_comprobacion_no_usa_proxy() -> None:
    helper = _codigo("scripts/nt-comun.ps1")
    bloque = helper[
        helper.index("function Get-EstadoHttp") : helper.index("function Start-GuiControlada")
    ]
    assert "$peticion.Proxy = $null" in bloque
    assert "Invoke-WebRequest" not in bloque


# ----- Documentación ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "texto",
    [
        ".\\install.ps1",
        ".\\start.ps1",
        ".\\cli.ps1 --help",
        ".\\diagnostico.ps1",
        ".\\uninstall.ps1",
        "Python 3.11",
        "64 bits",
        "PATH",
        "config",
        "storage",
        "reports",
        "versions",
        "modules",
        "natxajo.db",
    ],
)
def test_la_guia_de_instalacion_contiene_los_comandos_y_datos_necesarios(texto: str) -> None:
    guia = (RAIZ / "docs" / "INSTALACION_WINDOWS.md").read_text(encoding="utf-8")
    assert texto in guia, texto


def test_la_guia_explica_que_no_se_modifica_el_path_y_como_desinstalar_sin_perder_datos() -> None:
    guia = (RAIZ / "docs" / "INSTALACION_WINDOWS.md").read_text(encoding="utf-8")
    assert "No modifica el PATH" in guia
    assert "conserva" in guia.lower()
    assert "python.org" in guia
    assert "Microsoft Store" in guia


def test_la_guia_explica_eliminartodo_y_que_no_se_puede_deshacer() -> None:
    guia = (RAIZ / "docs" / "INSTALACION_WINDOWS.md").read_text(encoding="utf-8")
    assert ".\\uninstall.ps1 -EliminarTodo" in guia
    assert "ELIMINAR" in guia
    assert "no se puede deshacer" in guia.lower()


# ----- CI ---------------------------------------------------------------------------------------


def test_la_ci_instala_dos_veces_desinstala_sin_perder_datos_y_prueba_desde_otra_carpeta() -> None:
    yaml = pytest.importorskip("yaml")
    flujo = yaml.safe_load(
        (RAIZ / ".github" / "workflows" / "windows.yml").read_text(encoding="utf-8")
    )
    trabajos = flujo["jobs"]
    assert "instalacion" in trabajos
    job = trabajos["instalacion"]
    assert job["runs-on"] == "windows-latest"
    assert job["strategy"]["matrix"]["shell"] == ["powershell", "pwsh"]
    texto = "\n".join(str(paso.get("run", "")) for paso in job["steps"])
    assert ".\\install.ps1" in texto
    assert texto.count(".\\install.ps1") >= 2  # instalar dos veces: la segunda debe ser idempotente
    assert "diagnostico.ps1" in texto
    assert 'uninstall.ps1" -Confirmar' in texto
    assert (
        "config" in texto and "storage" in texto and "reports" in texto
    )  # datos comprobados tras desinstalar
    assert "Set-Location" in texto or "cd " in texto or "Push-Location" in texto  # otra carpeta
    assert "Mi Proyecto" in texto or "con espacios" in texto.lower()  # ruta con espacios


def test_la_ci_mantiene_permisos_de_solo_lectura_y_sin_secretos() -> None:
    yaml = pytest.importorskip("yaml")
    flujo = yaml.safe_load(
        (RAIZ / ".github" / "workflows" / "windows.yml").read_text(encoding="utf-8")
    )
    assert flujo["permissions"] == {"contents": "read"}
    texto = (RAIZ / ".github" / "workflows" / "windows.yml").read_text(encoding="utf-8")
    assert "secrets." not in texto


# ----- Comportamiento real de la GUI (Python, en cualquier sistema) ---------------------------


def _huella(ruta: Path) -> tuple[int, int] | None:
    """Tamaño y fecha de modificación de un archivo, o None si no existe."""
    if not ruta.exists():
        return None
    estado = ruta.stat()
    return (estado.st_size, estado.st_mtime_ns)


def test_la_gui_escribe_su_direccion_sin_bufer_y_responde_a_la_pagina_y_al_script(
    tmp_path: Path,
) -> None:
    """Replica la comprobación de diagnostico.ps1: la dirección llega al archivo y las páginas responden.

    main.py usa la carpeta donde está para config, storage y reports. Por eso se arranca una copia
    del código dentro de tmp_path: la prueba nunca abre ni migra la base real del repositorio.
    """
    copia = tmp_path / "copia"
    copia.mkdir()
    shutil.copy2(RAIZ / "main.py", copia / "main.py")
    shutil.copy2(RAIZ / "pyproject.toml", copia / "pyproject.toml")
    shutil.copytree(
        RAIZ / "src", copia / "src", ignore=shutil.ignore_patterns("__pycache__", "*.pyc")
    )
    base_real = RAIZ / "storage" / "natxajo.db"
    huella_antes = _huella(base_real)
    salida = tmp_path / "salida.txt"
    errores = tmp_path / "errores.txt"
    with salida.open("w", encoding="utf-8") as so, errores.open("w", encoding="utf-8") as se:
        proceso = subprocess.Popen(
            ["python", "-u", str(copia / "main.py"), "--gui", "--sin-navegador"],
            stdout=so,
            stderr=se,
            cwd=str(tmp_path),
        )
    url = None
    try:
        limite = time.time() + 60
        while time.time() < limite and proceso.poll() is None:
            # En Windows, la salida redirigida va en la codificación ANSI. La dirección es ASCII en las dos.
            texto = salida.read_text(encoding="utf-8", errors="replace") if salida.exists() else ""
            encontrado = re.search(r"http://127\.0\.0\.1:\d+/", texto)
            if encontrado:
                url = encontrado.group(0)
                break
            time.sleep(0.3)
        assert url, (
            f"la GUI no indicó su direccion: {errores.read_text(encoding='utf-8', errors='replace')[:300]}"
        )
        abridor = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with abridor.open(url, timeout=10) as pagina:
            assert pagina.status == 200
        with abridor.open(url + "static/app.js", timeout=10) as script:
            assert script.status == 200
    finally:
        proceso.terminate()
        try:
            proceso.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proceso.kill()
            proceso.wait()
    assert _huella(base_real) == huella_antes, (
        "la prueba de la GUI modificó la base real del repositorio"
    )


def test_main_help_lista_los_grupos_de_la_linea_de_comandos() -> None:
    resultado = subprocess.run(
        ["python", str(RAIZ / "main.py"), "--help"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert resultado.returncode == 0
    for grupo in (
        "forms",
        "auth",
        "security",
        "requests",
        "reports",
        "test",
        "targets",
        "accounts",
    ):
        assert grupo in resultado.stdout, grupo


# ----- Análisis real de PowerShell, solo si está disponible -------------------------------------


@pytest.mark.parametrize("interprete", ["powershell", "pwsh"])
def test_los_scripts_se_analizan_sin_errores_con_powershell(interprete: str) -> None:
    if shutil.which(interprete) is None:
        pytest.skip(f"{interprete} no está disponible en este sistema")
    for ruta in TODOS_LOS_PS:
        comando = (
            "$errores = $null; "
            f"[System.Management.Automation.Language.Parser]::ParseFile('{RAIZ / ruta}', [ref]$null, [ref]$errores) | Out-Null; "
            "if ($errores.Count -gt 0) { $errores | ForEach-Object { Write-Output $_.Message }; exit 1 }"
        )
        resultado = subprocess.run(
            [interprete, "-NoProfile", "-NonInteractive", "-Command", comando],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert resultado.returncode == 0, (
            f"{ruta}: {resultado.stdout.strip()} {resultado.stderr.strip()}"
        )
