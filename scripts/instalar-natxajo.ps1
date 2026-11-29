<#
.SYNOPSIS
  Instala, actualiza, desinstala o revisa NATXAJO-LOGIN-AUDITOR en Windows 10 y 11.

.DESCRIPTION
  La carpeta del proyecto guarda los datos del usuario (config/, storage/ y reports/). Ninguna
  acción de este script borra esa carpeta ni su contenido.

  - instalar: instala el comando `natxajo` con pip (en modo editable, para que una actualización
    de la carpeta se aplique al instante) y define la variable de usuario NATXAJO_HOME con la carpeta
    del proyecto, para que el comando funcione desde cualquier directorio.
  - actualizar: si la carpeta es un repositorio git, hace `git pull --ff-only`; después reinstala el
    comando. Los datos no se tocan.
  - desinstalar: quita el comando y la variable NATXAJO_HOME. Los datos se conservan.
  - estado: muestra el intérprete, la variable, la versión instalada y las carpetas de datos.

  El intérprete se busca igual que launcher.ps1: py -3.11, py -3, python y python3, ignorando los
  alias de la Microsoft Store (carpeta WindowsApps).

.PARAMETER Accion
  instalar, actualizar, desinstalar o estado.

.PARAMETER Confirmar
  Omite la pregunta de confirmación de desinstalar.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\instalar-natxajo.ps1 -Accion instalar

.NOTES
  Códigos de salida: 0 correcto o cancelado por el usuario; 1 error.
  No cambia la política de ejecución de PowerShell.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('instalar', 'actualizar', 'desinstalar', 'estado')]
    [string]$Accion,

    [switch]$Confirmar
)

$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$PackageName = 'natxajo-login-auditor'
$HomeVariable = 'NATXAJO_HOME'

function Write-Info([string]$Mensaje) { Write-Host $Mensaje }

function Write-Fail([string]$Mensaje) {
    [Console]::Error.WriteLine("Error: $Mensaje")
    exit 1
}

function Find-Python {
    # Mismos candidatos y mismo criterio que launcher.ps1: se ignoran los alias de la Store.
    $candidates = @(
        @{ Exe = 'py'; Prefix = @('-3.11') },
        @{ Exe = 'py'; Prefix = @('-3') },
        @{ Exe = 'python'; Prefix = @() },
        @{ Exe = 'python3'; Prefix = @() }
    )
    $check = 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        foreach ($candidate in $candidates) {
            $command = Get-Command $candidate.Exe -CommandType Application -ErrorAction SilentlyContinue
            if (-not $command) { continue }
            if ($command.Source -match '\\WindowsApps\\') { continue }
            & $command.Source @($candidate.Prefix) -c $check *> $null
            if ($LASTEXITCODE -ne 0) { continue }
            return @{ Exe = $command.Source; Prefix = $candidate.Prefix }
        }
        return $null
    }
    finally {
        $ErrorActionPreference = $previous
    }
}

function Invoke-Python([hashtable]$Interprete, [string[]]$Argumentos) {
    # Devuelve el código de salida; la salida del intérprete va a la consola.
    & $Interprete.Exe @($Interprete.Prefix) @Argumentos
    return $LASTEXITCODE
}

function Get-UserHome {
    return [Environment]::GetEnvironmentVariable($HomeVariable, 'User')
}

function Set-UserHome([string]$Valor) {
    [Environment]::SetEnvironmentVariable($HomeVariable, $Valor, 'User')
    Set-Item -Path "env:$HomeVariable" -Value $Valor
}

function Remove-UserHome {
    [Environment]::SetEnvironmentVariable($HomeVariable, $null, 'User')
    Remove-Item -Path "env:$HomeVariable" -ErrorAction SilentlyContinue
}

function Show-DataFolders {
    Write-Info "Datos del usuario (no se modifican):"
    foreach ($nombre in @('config', 'storage', 'reports')) {
        $ruta = Join-Path $ProjectRoot $nombre
        $estado = if (Test-Path -LiteralPath $ruta -PathType Container) { 'existe' } else { 'no creada todavia' }
        Write-Info "  $ruta  ($estado)"
    }
}

function Show-CommandLocation {
    $comando = Get-Command 'natxajo' -CommandType Application -ErrorAction SilentlyContinue
    if ($comando) {
        Write-Info "Comando natxajo: $($comando.Source)"
        return $true
    }
    Write-Info "El comando natxajo no esta en el PATH de esta ventana."
    Write-Info "Abra una ventana nueva. Si sigue sin aparecer, anada la carpeta de scripts del usuario al PATH."
    return $false
}

if (-not (Test-Path -LiteralPath (Join-Path $ProjectRoot 'main.py') -PathType Leaf)) {
    Write-Fail "no se encuentra main.py en $ProjectRoot. Ejecute el script desde la carpeta del proyecto."
}

$Python = Find-Python
if (-not $Python) {
    Write-Fail "no se encontro Python 3.11 o posterior. Instale Python desde https://www.python.org/downloads/ y active 'Add python.exe to PATH'."
}

switch ($Accion) {
    'instalar' {
        Write-Info "Instalando $PackageName (editable) desde $ProjectRoot"
        $codigo = Invoke-Python $Python @('-m', 'pip', 'install', '--user', '--upgrade', '-e', $ProjectRoot)
        if ($codigo -ne 0) { Write-Fail "pip no pudo instalar el paquete (codigo $codigo)." }
        Set-UserHome $ProjectRoot
        Write-Info "$HomeVariable = $ProjectRoot (variable de usuario)"
        [void](Show-CommandLocation)
        Show-DataFolders
        Write-Info "Pruebe: natxajo --version"
    }

    'actualizar' {
        if (Test-Path -LiteralPath (Join-Path $ProjectRoot '.git')) {
            $git = Get-Command 'git' -CommandType Application -ErrorAction SilentlyContinue
            if (-not $git) { Write-Fail "la carpeta es un repositorio git, pero git no esta disponible." }
            Write-Info "Actualizando el codigo con git pull --ff-only"
            & $git.Source -C $ProjectRoot pull --ff-only
            if ($LASTEXITCODE -ne 0) { Write-Fail "git no pudo actualizar sin combinar cambios. Nada se ha reinstalado." }
        }
        else {
            Write-Info "La carpeta no es un repositorio git: se reinstala lo que haya en ella."
        }
        $codigo = Invoke-Python $Python @('-m', 'pip', 'install', '--user', '--upgrade', '-e', $ProjectRoot)
        if ($codigo -ne 0) { Write-Fail "pip no pudo reinstalar el paquete (codigo $codigo)." }
        Set-UserHome $ProjectRoot
        Show-DataFolders
        Write-Info "Actualizacion terminada. Los datos del usuario no se han modificado."
    }

    'desinstalar' {
        if (-not $Confirmar) {
            $respuesta = Read-Host "Se quitara el comando natxajo y la variable $HomeVariable. Los datos de $ProjectRoot se conservan. Continuar? (s/N)"
            if ($respuesta -notmatch '^[sS]') {
                Write-Info "Desinstalacion cancelada."
                exit 0
            }
        }
        $codigo = Invoke-Python $Python @('-m', 'pip', 'uninstall', '-y', $PackageName)
        if ($codigo -ne 0) { Write-Info "pip no encontro el paquete instalado (codigo $codigo); se continua." }
        Remove-UserHome
        Write-Info "Comando y variable $HomeVariable retirados."
        Show-DataFolders
        Write-Info "Para borrar tambien los datos, elimine esas carpetas a mano: este script no lo hace."
    }

    'estado' {
        Write-Info "Python: $($Python.Exe) $($Python.Prefix -join ' ')"
        Write-Info "$HomeVariable (usuario): $(Get-UserHome)"
        $version = Invoke-Python $Python @('-m', 'pip', 'show', $PackageName)
        if ($version -ne 0) { Write-Info "El paquete no esta instalado." }
        [void](Show-CommandLocation)
        Show-DataFolders
    }
}

exit 0
