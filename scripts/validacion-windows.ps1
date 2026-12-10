# Validacion de NATXAJO-LOGIN-AUDITOR en Windows.
# Ejecutar desde la raiz de un clon limpio del repositorio (la carpeta donde esta pyproject.toml).
# No ejecuta install.ps1 ni modifica el PATH del usuario. Los resultados quedan en .\resultados-validacion.
# Uso:
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\validacion-windows.ps1
param(
    [string]$Salida = ".\resultados-validacion"
)

$ErrorActionPreference = "Continue"

if (-not (Test-Path ".\pyproject.toml")) {
    Write-Host "Ejecute este script desde la raiz del proyecto (donde esta pyproject.toml)."
    exit 2
}

New-Item -ItemType Directory -Force -Path $Salida | Out-Null
$resumen = New-Object System.Collections.ArrayList

# Programa que provoca tres errores de SQLite para anotar sus codigos en Windows.
$codigosTexto = @'
import os
import sqlite3
import tempfile

d = tempfile.mkdtemp()
ruta = os.path.join(d, "x.db")
a = sqlite3.connect(ruta, isolation_level=None, timeout=0)
a.execute("CREATE TABLE t (x)")
a.execute("BEGIN EXCLUSIVE")
b = sqlite3.connect(ruta, isolation_level=None, timeout=0)
try:
    b.execute("SELECT * FROM t").fetchall()
    print("bloqueo: no se produjo")
except sqlite3.Error as e:
    print("bloqueo ->", getattr(e, "sqlite_errorcode", None), str(e))
a.execute("ROLLBACK")
a.close()
b.close()
c = sqlite3.connect(ruta, isolation_level=None)
c.execute("PRAGMA query_only = 1")
try:
    c.execute("CREATE TABLE u (x)")
    print("solo lectura: no se produjo")
except sqlite3.Error as e:
    print("solo lectura ->", getattr(e, "sqlite_errorcode", None), str(e))
c.close()
try:
    sqlite3.connect(os.path.join(d, "no", "existe.db"))
    print("ruta inexistente: no se produjo")
except sqlite3.Error as e:
    print("ruta inexistente ->", getattr(e, "sqlite_errorcode", None), str(e))
'@


function Anotar([string]$linea) {
    [void]$script:resumen.Add($linea)
    Write-Host $linea
}

function Ejecutar([string]$nombre, [string]$exe, [string[]]$argumentos, [string]$archivo) {
    $log = Join-Path $Salida $archivo
    Write-Host ">>> $nombre"
    if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) {
        Anotar ("FALLO  " + $nombre + " (no se encuentra " + $exe + ")")
        return
    }
    $global:LASTEXITCODE = 0
    & $exe @argumentos 2>&1 | Out-File -FilePath $log -Encoding utf8
    $codigo = $LASTEXITCODE
    if ($codigo -eq 0) {
        Anotar ("OK     " + $nombre)
    } else {
        Anotar ("FALLO  " + $nombre + " (codigo " + $codigo + ", ver " + $archivo + ")")
    }
}

# 1. Entorno
Anotar "--- Entorno"
Anotar ("Windows: " + [System.Environment]::OSVersion.VersionString)
Anotar ("PowerShell de esta sesion: " + $PSVersionTable.PSVersion.ToString())
$politica = Get-ExecutionPolicy -List | Out-String
$politica | Out-File -FilePath (Join-Path $Salida "politica.txt") -Encoding utf8
Ejecutar "Lista de versiones de Python (py -0p)" "py" @("-0p") "py-0p.txt"
if (Get-Command pwsh -ErrorAction SilentlyContinue) {
    Anotar "PowerShell 7: instalado"
} else {
    Anotar "PowerShell 7: no instalado (omitidas sus comprobaciones)"
}

# 2. Entornos virtuales y dependencias para Python 3.11 y 3.13
Anotar "--- Python"
Ejecutar "Crear .venv311" "py" @("-3.11", "-m", "venv", ".venv311") "venv-311.txt"
Ejecutar "Crear .venv313" "py" @("-3.13", "-m", "venv", ".venv313") "venv-313.txt"

foreach ($version in @("311", "313")) {
    $python = ".\.venv$version\Scripts\python.exe"
    if (-not (Test-Path $python)) {
        Anotar "OMITIDO py$version: no existe $python"
        continue
    }
    Ejecutar "Dependencias (py$version)" $python @("-m", "pip", "install", "-c", "requirements-dev.lock", "-e", ".[dev]") "pip-$version.txt"
    Ejecutar "SQLite y version de Python (py$version)" $python @("-c", "import sqlite3,sys; print(sys.version); print(sqlite3.sqlite_version)") "sqlite-$version.txt"
    $codigosPy = Join-Path $Salida "codigos-sqlite.py"
    $codigosTexto | Out-File -FilePath $codigosPy -Encoding ascii
    Ejecutar "Codigos de error SQLite en Windows (py$version)" $python @($codigosPy) "codigos-sqlite-$version.txt"

    # 3. Suite completa y pruebas de Windows
    Ejecutar "Suite completa (py$version)" $python @("-m", "pytest", "-p", "no:cacheprovider", "-rs") "pytest-$version.txt"
    Ejecutar "Scripts, lanzador, PATH, bloqueo msvcrt e integracion Windows (py$version)" $python @("-m", "pytest", "-p", "no:cacheprovider", "-rs", "-v", "tests/test_instalacion_windows.py", "tests/test_lanzador.py", "tests/test_instalador_path.py", "tests/test_windows_integracion.py", "tests/test_bloqueo_instancia.py", "tests/test_instalacion_primer_admin.py") "scripts-$version.txt"
    Ejecutar "Concurrencia y contencion SQLite (py$version)" $python @("-m", "pytest", "-p", "no:cacheprovider", "-rs", "-v", "tests/test_outbox_concurrencia.py", "tests/test_outbox_contencion.py", "tests/test_outbox_fase_b.py") "concurrencia-$version.txt"

    # 4. Calidad
    Ejecutar "Ruff check (py$version)" $python @("-m", "ruff", "check", ".") "ruff-check-$version.txt"
    Ejecutar "Ruff format --check (py$version)" $python @("-m", "ruff", "format", "--check", ".") "ruff-format-$version.txt"
    Ejecutar "Mypy estricto (py$version)" $python @("-m", "mypy", "--strict", "src") "mypy-$version.txt"
}

# 5. Lanzadores: CMD, Windows PowerShell 5.1 y PowerShell 7 (si existe)
Anotar "--- Lanzadores"
Ejecutar "natxajo.cmd --version (CMD)" "cmd.exe" @("/c", "natxajo.cmd", "--version") "lanzador-cmd.txt"
Ejecutar "natxajo.cmd forms list --help (CMD)" "cmd.exe" @("/c", "natxajo.cmd", "forms", "list", "--help") "lanzador-cmd-ayuda.txt"
Ejecutar "natxajo.ps1 --version (Windows PowerShell 5.1)" "powershell.exe" @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ".\natxajo.ps1", "--version") "lanzador-ps51.txt"
Ejecutar "natxajo.ps1 forms list --help (Windows PowerShell 5.1)" "powershell.exe" @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ".\natxajo.ps1", "forms", "list", "--help") "lanzador-ps51-ayuda.txt"
if (Get-Command pwsh -ErrorAction SilentlyContinue) {
    Ejecutar "natxajo.ps1 --version (PowerShell 7)" "pwsh" @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ".\natxajo.ps1", "--version") "lanzador-pwsh.txt"
    Ejecutar "natxajo.ps1 forms list --help (PowerShell 7)" "pwsh" @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ".\natxajo.ps1", "forms", "list", "--help") "lanzador-pwsh-ayuda.txt"
}

# 6. JavaScript de la interfaz (solo si Node.js esta instalado)
Anotar "--- JavaScript"
if (Get-Command node -ErrorAction SilentlyContinue) {
    foreach ($fichero in @("app", "components", "core", "formularios", "pages")) {
        $ruta = ".\src\natxajo_auditor\interfaces\gui\static\$fichero.js"
        Ejecutar "node --check $fichero.js" "node" @("--check", $ruta) "node-$fichero.txt"
    }
} else {
    Anotar "OMITIDO: node no instalado (la sintaxis JavaScript no se ha comprobado en Windows)"
}

# 7. Resumen
$resumen | Out-File -FilePath (Join-Path $Salida "resumen.txt") -Encoding utf8
Write-Host ""
Write-Host "Resumen guardado en: $((Resolve-Path (Join-Path $Salida 'resumen.txt')).Path)"
