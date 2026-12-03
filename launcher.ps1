# Lanzador de NATXAJO-LOGIN-AUDITOR para Windows 10 y 11.
#
# Uso: .\launcher.ps1 [argumentos de main.py]
#
# - Usa el entorno .venv si existe y funciona (lo crea .\install.ps1).
# - Si no hay entorno, busca un interprete Python 3.11 o posterior real: py -3.11, py -3, python y python3.
#   Avisa por stderr de que conviene ejecutar .\install.ps1.
# - Ignora los alias de la Microsoft Store (carpeta WindowsApps): no son instalaciones.
# - Comprueba cada candidato ejecutandolo; un alias roto o una instalacion antigua no pasan.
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

$Check = "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"
$VersionQuery = "import sys; print('.'.join(str(part) for part in sys.version_info[:3]))"
$Candidates = @(
    @{ Exe = "py"; Prefix = @("-3.11") },
    @{ Exe = "py"; Prefix = @("-3") },
    @{ Exe = "python"; Prefix = @() },
    @{ Exe = "python3"; Prefix = @() }
)

function Find-Interpreter {
    # Los programas nativos escriben en stderr al fallar; con Stop, PowerShell lo trataria como error.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $venv = Join-Path (Join-Path (Join-Path $ProjectRoot ".venv") "Scripts") "python.exe"
        if (Test-Path -LiteralPath $venv -PathType Leaf) {
            & $venv -c $Check *> $null
            if ($LASTEXITCODE -eq 0) {
                $version = & $venv -c $VersionQuery 2>$null | Select-Object -First 1
                return @{ Exe = $venv; Prefix = @(); Version = [string]$version; Origen = "entorno .venv" }
            }
            [Console]::Error.WriteLine("Aviso: el entorno .venv no funciona. Ejecute .\install.ps1 para recrearlo.")
        }
        foreach ($candidate in $Candidates) {
            $command = Get-Command $candidate.Exe -CommandType Application -ErrorAction SilentlyContinue
            if (-not $command) { continue }
            if ($command.Source -match '\\WindowsApps\\') { continue }
            & $command.Source @($candidate.Prefix) -c $Check *> $null
            if ($LASTEXITCODE -ne 0) { continue }
            $version = & $command.Source @($candidate.Prefix) -c $VersionQuery 2>$null |
                Select-Object -First 1
            [Console]::Error.WriteLine("Aviso: no hay entorno .venv; se usa el Python del sistema. Ejecute .\install.ps1.")
            return @{
                Exe = $command.Source
                Prefix = $candidate.Prefix
                Version = [string]$version
                Origen = "sistema"
            }
        }
        return $null
    }
    finally {
        $ErrorActionPreference = $previous
    }
}

$Codigo = 1
Push-Location -LiteralPath $ProjectRoot
try {
    $Interpreter = Find-Interpreter
    if (-not $Interpreter) {
        [Console]::Error.WriteLine("Error: no se encontró Python 3.11 o posterior en este equipo.")
        [Console]::Error.WriteLine("Instálelo desde https://www.python.org/downloads/ y marque 'Add python.exe to PATH'.")
        [Console]::Error.WriteLine("Si solo aparecen alias de la Microsoft Store, desactívelos en Configuración > Aplicaciones > Configuración avanzada de aplicaciones > Alias de ejecución de aplicaciones.")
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
