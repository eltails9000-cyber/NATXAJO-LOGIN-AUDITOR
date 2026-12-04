<#
.SYNOPSIS
  Instala, actualiza, desinstala o revisa NATXAJO-LOGIN-AUDITOR en Windows 10 y 11.

.DESCRIPTION
  La carpeta del proyecto guarda los datos del usuario (config/, storage/ y reports/). Ninguna
  accion de este script borra esa carpeta ni su contenido.

  - instalar: instala el comando natxajo con pip (modo editable). Solo con autorizacion (-ModificarEntorno
    o una respuesta afirmativa en la consola) define la variable de usuario NATXAJO_HOME con la carpeta del
    proyecto y anade la carpeta de scripts de pip al PATH del usuario, para que el comando funcione desde
    cualquier directorio. Sin autorizacion instala el paquete y no cambia ninguna de las dos cosas.
  - actualizar: si la carpeta es un repositorio git, hace git pull --ff-only; reinstala el comando y
    comprueba que su carpeta esta en el PATH del usuario, con la misma autorizacion que instalar.
    Los datos no se tocan.
  - desinstalar: quita el comando, la variable NATXAJO_HOME y, solo si este script anadio la entrada,
    la entrada del PATH del usuario. Los datos se conservan.
  - estado: muestra el interprete, la variable, el PATH, la version instalada y las carpetas de datos.

  Solo se modifica el PATH del usuario (ambito User). El PATH del sistema no se toca y no hacen falta
  permisos de administrador. Una entrada que ya estaba en el PATH no se duplica ni se quita al
  desinstalar: el script guarda una marca (NATXAJO_PATH_AGREGADO) solo cuando anade la entrada.

  El interprete se busca igual que launcher.ps1: py -3.11, py -3, python y python3, ignorando los
  alias de la Microsoft Store (carpeta WindowsApps).

.PARAMETER Accion
  instalar, actualizar, desinstalar o estado.

.PARAMETER Confirmar
  Omite la pregunta de confirmacion de desinstalar.

.PARAMETER ModificarEntorno
  Autoriza a instalar y actualizar a definir NATXAJO_HOME y a anadir la carpeta de scripts de pip
  al PATH del usuario, sin preguntar. Sin este parametro, en una consola interactiva el script pregunta;
  sin consola interactiva no cambia ninguna de las dos cosas.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\instalar-natxajo.ps1 -Accion instalar

.NOTES
  Codigos de salida: 0 correcto o cancelado por el usuario; 1 error.
  No cambia la politica de ejecucion de PowerShell. Compatible con Windows PowerShell 5.1 y PowerShell 7.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('instalar', 'actualizar', 'desinstalar', 'estado')]
    [string]$Accion,

    [switch]$Confirmar,

    [switch]$ModificarEntorno
)

$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$PackageName = 'natxajo-login-auditor'
$CommandName = 'natxajo.exe'
$HomeVariable = 'NATXAJO_HOME'
$PathMarker = 'NATXAJO_PATH_AGREGADO'
$MaxUserPathLength = 32000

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
    # Devuelve el codigo de salida; la salida del interprete va a la consola.
    # La salida de pip va a la consola con Out-Host. Sin esto, la funcion devolveria el texto junto
    # con el codigo, y cualquier comparacion con 0 daria verdadero aunque la instalacion fuera bien.
    & $Interprete.Exe @($Interprete.Prefix) @Argumentos | Out-Host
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
    Write-Info "Abra una ventana nueva. Si sigue sin aparecer, revise el PATH del usuario con -Accion estado."
    return $false
}

function Get-CommandsDir([hashtable]$Interprete) {
    # Carpeta de scripts de pip --user (esquema nt_user de sysconfig), donde queda natxajo.exe.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $salida = & $Interprete.Exe @($Interprete.Prefix) -c "import sysconfig; print(sysconfig.get_path('scripts', 'nt_user'))" 2>$null
        if ($LASTEXITCODE -ne 0) { return $null }
        $linea = @($salida) | Where-Object { $_ -and "$_".Trim() } | Select-Object -First 1
        if (-not $linea) { return $null }
        return ("$linea").Trim()
    }
    finally {
        $ErrorActionPreference = $previous
    }
}

function Test-PathEntry([string]$Entrada, [string]$Carpeta) {
    # Compara sin distinguir mayusculas, sin comillas, sin la barra final y con las variables de
    # entorno expandidas: una entrada %APPDATA%\... equivale a su ruta real y no se duplica.
    $a = [Environment]::ExpandEnvironmentVariables(("$Entrada").Trim().Trim('"')).TrimEnd('\')
    $b = [Environment]::ExpandEnvironmentVariables(("$Carpeta").Trim().Trim('"')).TrimEnd('\')
    return $a.Equals($b, [StringComparison]::OrdinalIgnoreCase)
}

function Get-UserPathEntries {
    $actual = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $actual) { return @() }
    return @($actual -split ';' | Where-Object { $_.Trim() -ne '' })
}

function Set-UserPathEntries([string[]]$Entradas) {
    $valor = $Entradas -join ';'
    if ($valor.Length -gt $MaxUserPathLength) {
        Write-Fail "el PATH del usuario superaria $MaxUserPathLength caracteres; no se modifica."
    }
    if ($valor) {
        [Environment]::SetEnvironmentVariable('Path', $valor, 'User')
    }
    else {
        [Environment]::SetEnvironmentVariable('Path', $null, 'User')
    }
}

function Add-UserPathEntry([string]$Carpeta) {
    # Devuelve $true solo si la carpeta no estaba y se ha anadido.
    $entradas = Get-UserPathEntries
    foreach ($entrada in $entradas) {
        if (Test-PathEntry $entrada $Carpeta) { return $false }
    }
    Set-UserPathEntries (@($entradas) + $Carpeta)
    $enSesion = @($env:Path -split ';' | Where-Object { $_ -and (Test-PathEntry $_ $Carpeta) })
    if ($enSesion.Count -eq 0) { $env:Path = "$env:Path;$Carpeta" }
    return $true
}

function Remove-UserPathEntry([string]$Carpeta) {
    # Quita solo las entradas que coinciden con la carpeta; el resto del PATH se conserva.
    $entradas = Get-UserPathEntries
    $resto = @($entradas | Where-Object { -not (Test-PathEntry $_ $Carpeta) })
    if ($resto.Count -eq $entradas.Count) { return $false }
    Set-UserPathEntries $resto
    return $true
}

function Add-CommandToPath([hashtable]$Interprete) {
    $carpeta = Get-CommandsDir $Interprete
    if (-not $carpeta) {
        Write-Info "No se pudo calcular la carpeta de scripts de pip; el PATH no se modifica."
        return
    }
    if (-not (Test-Path -LiteralPath (Join-Path $carpeta $CommandName) -PathType Leaf)) {
        Write-Info "No aparece $CommandName en $carpeta; el PATH no se modifica."
        return
    }
    if (Add-UserPathEntry $carpeta) {
        [Environment]::SetEnvironmentVariable($PathMarker, $carpeta, 'User')
        Write-Info "Carpeta anadida al PATH del usuario: $carpeta"
        Write-Info "Abra una ventana nueva para que el cambio se aplique en otras consolas."
    }
    else {
        Write-Info "La carpeta ya estaba en el PATH del usuario: $carpeta"
    }
}

function Remove-CommandFromPath {
    $carpeta = [Environment]::GetEnvironmentVariable($PathMarker, 'User')
    if (-not $carpeta) {
        Write-Info "Este script no anadio ninguna entrada al PATH del usuario; el PATH no se cambia."
        return
    }
    if (Remove-UserPathEntry $carpeta) {
        Write-Info "Carpeta retirada del PATH del usuario: $carpeta"
    }
    else {
        Write-Info "La carpeta ya no estaba en el PATH del usuario."
    }
    [Environment]::SetEnvironmentVariable($PathMarker, $null, 'User')
}

function Show-PathState([hashtable]$Interprete) {
    $carpeta = Get-CommandsDir $Interprete
    $marca = [Environment]::GetEnvironmentVariable($PathMarker, 'User')
    $enPath = $false
    if ($carpeta) {
        $enPath = @(Get-UserPathEntries | Where-Object { Test-PathEntry $_ $carpeta }).Count -gt 0
    }
    $textoCarpeta = if ($carpeta) { $carpeta } else { 'no disponible' }
    Write-Info "Carpeta de scripts de pip: $textoCarpeta"
    Write-Info "En el PATH del usuario: $(if ($enPath) { 'si' } else { 'no' })"
    Write-Info "Anadida por este script: $(if ($marca) { 'si' } else { 'no' })"
}

function Confirm-EnvironmentChange {
    # Definir NATXAJO_HOME y cambiar el PATH del usuario requiere autorizacion: el parametro
    # -ModificarEntorno o una respuesta afirmativa en una consola interactiva. Sin ninguna de las
    # dos, no se cambia nada.
    if ($ModificarEntorno) { return $true }
    if (-not [Environment]::UserInteractive -or [Console]::IsInputRedirected) {
        Write-Info "No se cambian NATXAJO_HOME ni el PATH del usuario: falta autorizacion. Repita con -ModificarEntorno para aplicarlo."
        return $false
    }
    $respuesta = Read-Host "Se definira NATXAJO_HOME y se anadira la carpeta de scripts de pip al PATH del usuario. Continuar? (s/N)"
    if ($respuesta -match '^[sS]') { return $true }
    Write-Info "No se cambian NATXAJO_HOME ni el PATH del usuario."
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
        if (Confirm-EnvironmentChange) {
            Set-UserHome $ProjectRoot
            Write-Info "$HomeVariable = $ProjectRoot (variable de usuario)"
            Add-CommandToPath $Python
        }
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
        if (Confirm-EnvironmentChange) {
            Set-UserHome $ProjectRoot
            Add-CommandToPath $Python
        }
        Show-DataFolders
        Write-Info "Actualizacion terminada. Los datos del usuario no se han modificado."
    }

    'desinstalar' {
        if (-not $Confirmar) {
            $respuesta = Read-Host "Se quitara el comando natxajo, la variable $HomeVariable y la entrada del PATH anadida por este script. Los datos de $ProjectRoot se conservan. Continuar? (s/N)"
            if ($respuesta -notmatch '^[sS]') {
                Write-Info "Desinstalacion cancelada."
                exit 0
            }
        }
        $codigo = Invoke-Python $Python @('-m', 'pip', 'uninstall', '-y', $PackageName)
        if ($codigo -ne 0) { Write-Info "pip no encontro el paquete instalado (codigo $codigo); se continua." }
        Remove-UserHome
        Remove-CommandFromPath
        Write-Info "Comando, variable $HomeVariable y entrada del PATH retirados."
        Show-DataFolders
        Write-Info "Para borrar tambien los datos, elimine esas carpetas a mano: este script no lo hace."
    }

    'estado' {
        Write-Info "Python: $($Python.Exe) $($Python.Prefix -join ' ')"
        Write-Info "$HomeVariable (usuario): $(Get-UserHome)"
        Show-PathState $Python
        $version = Invoke-Python $Python @('-m', 'pip', 'show', $PackageName)
        if ($version -ne 0) { Write-Info "El paquete no esta instalado." }
        [void](Show-CommandLocation)
        Show-DataFolders
    }
}

exit 0
