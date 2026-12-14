# Lanzador de NATXAJO-LOGIN-AUDITOR para Windows 10 y 11.
#
# Uso: .\launcher.ps1 [argumentos de main.py]
#
# - Usa el entorno .venv si existe y funciona (lo crea .\install.ps1).
# - Si no hay entorno, busca un interprete Python 3.11 o posterior de 64 bits con Find-PythonReal de
#   scripts\nt-comun.ps1: py -3.11, py -3, python y python3. Avisa por stderr de que conviene ejecutar
#   .\install.ps1.
# - Ese criterio es el mismo de install.ps1, start.ps1, cli.ps1, diagnostico.ps1 e instalar-natxajo.ps1.
#   Los alias de la Microsoft Store (carpeta WindowsApps) no son instalaciones y se ignoran.
# - Ejecuta main.py desde la carpeta del proyecto, acepta sus argumentos y devuelve su codigo de
#   salida. Si el lanzador no puede empezar, devuelve 1.
# - Restaura la carpeta de la sesion al terminar: no la cambia para el usuario.
# - No cambia la politica de ejecucion de PowerShell.

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$Entry = Join-Path $ProjectRoot "main.py"
if (-not (Test-Path -LiteralPath $Entry -PathType Leaf)) {
    [Console]::Error.WriteLine("Error: no se encuentra main.py en $ProjectRoot")
    exit 1
}

. (Join-Path (Join-Path $ProjectRoot "scripts") "nt-comun.ps1")

function Find-Interpreter {
    # Get-PythonDelEntorno y Find-PythonReal ya cambian $ErrorActionPreference a Continue mientras
    # prueban cada interprete: un programa nativo que escribe en stderr no detiene el lanzador.
    $venv = Get-PythonDelEntorno $ProjectRoot
    if ($venv) {
        return @{ Exe = $venv.Exe; Prefix = $venv.Prefix; Version = (Get-VersionPython $venv); Origen = "entorno .venv" }
    }
    $rutaVenv = Join-Path (Join-Path (Join-Path $ProjectRoot ".venv") "Scripts") "python.exe"
    if (Test-Path -LiteralPath $rutaVenv -PathType Leaf) {
        [Console]::Error.WriteLine("Aviso: el entorno .venv no funciona. Ejecute .\install.ps1 para recrearlo.")
    }
    $sistema = Find-PythonReal
    if ($sistema) {
        [Console]::Error.WriteLine("Aviso: no hay entorno .venv; se usa el Python del sistema. Ejecute .\install.ps1.")
        return @{ Exe = $sistema.Exe; Prefix = $sistema.Prefix; Version = (Get-VersionPython $sistema); Origen = "sistema" }
    }
    return $null
}

$Codigo = 1
Push-Location -LiteralPath $ProjectRoot
try {
    $Interpreter = Find-Interpreter
    if (-not $Interpreter) {
        [Console]::Error.WriteLine("Error: no se encontró Python 3.11 o posterior de 64 bits en este equipo.")
        Write-AyudaPython
    } else {
        [Console]::Error.WriteLine("Python $($Interpreter.Version) ($($Interpreter.Origen): $($Interpreter.Exe))")
        & $Interpreter.Exe @($Interpreter.Prefix) $Entry @args
        $Codigo = $LASTEXITCODE
    }
}
finally {
    Pop-Location
}
exit $Codigo
