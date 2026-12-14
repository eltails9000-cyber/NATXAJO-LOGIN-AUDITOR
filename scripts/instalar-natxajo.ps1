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
  - desinstalar: quita el comando, la variable NATXAJO_HOME solo si la creo este script, y la entrada del
    PATH del usuario solo si la anadio este script. Los datos se conservan.
  - estado: muestra el interprete, las variables, el PATH, la version instalada y las carpetas de datos.

  Solo se modifica el entorno del usuario (ambito User). El PATH del sistema no se toca y no hacen falta
  permisos de administrador. El PATH se lee y se escribe como valor crudo del registro, con su tipo
  original (REG_SZ o REG_EXPAND_SZ), sin expandir las referencias %VAR%. Si la escritura no se puede
  verificar, se restaura el valor anterior.

  Marcas: el script guarda NATXAJO_PATH_AGREGADO solo cuando anade la entrada del PATH, y
  NATXAJO_HOME_INSTALADOR solo cuando crea NATXAJO_HOME. Una variable que ya existia con otro valor no se
  cambia, y no se retira al desinstalar.

  El interprete se busca con Find-PythonReal de scripts\nt-comun.ps1: Python 3.11 o posterior de 64 bits,
  con los candidatos py -3.11, py -3, python y python3, y sin los alias de la Microsoft Store (carpeta
  WindowsApps). Es el mismo criterio de launcher.ps1, install.ps1, start.ps1, cli.ps1 y diagnostico.ps1.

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

. (Join-Path $PSScriptRoot 'nt-comun.ps1')
. (Join-Path $PSScriptRoot 'entorno-usuario.ps1')

function Write-Info([string]$Mensaje) { Write-Host $Mensaje }

function Write-Fail([string]$Mensaje) {
    [Console]::Error.WriteLine("Error: $Mensaje")
    exit 1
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

function Write-EstadoHome([string]$Estado, [string]$Carpeta) {
    switch ($Estado) {
        'creada' { Write-Info "$HomeVariable = $Carpeta (variable de usuario, creada por este script)" }
        'actualizada' { Write-Info "$HomeVariable = $Carpeta (variable de usuario, actualizada por este script)" }
        'sin_cambios' { Write-Info "$HomeVariable ya apuntaba a esta carpeta; la creo este script." }
        'ya_existia' { Write-Info "$HomeVariable ya apuntaba a esta carpeta y no la creo este script: no se retirara al desinstalar." }
        'conservada' {
            Write-Info "Aviso: $HomeVariable ya existe con otro valor y no la creo este script: no se cambia."
            Write-Info "Revise su valor con -Accion estado. Para usar esta carpeta, quite esa variable a mano y repita la instalacion."
        }
    }
}

function Write-EstadoHomeBaja([string]$Estado) {
    # Mensaje de la desinstalacion segun lo que se encontro. Solo se retira lo que creo este script.
    switch ($Estado) {
        'retirada' { Write-Info "Variable $HomeVariable retirada (la creo este script)." }
        'ya_no_existia' { Write-Info "La variable $HomeVariable ya no existia." }
        'modificada' { Write-Info "Aviso: $HomeVariable cambio despues de la instalacion: se conserva; solo se ha quitado la marca." }
        'no_creada' { Write-Info "$HomeVariable no la creo este script: se conserva." }
    }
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
    try {
        $anadida = Add-UserPathEntry -Carpeta $carpeta
        if ($anadida) {
            try {
                Set-ValorUsuarioCrudo -Nombre $PathMarker -Valor $carpeta
            }
            catch {
                # Sin marca, la entrada no se podria retirar al desinstalar: se deshace el cambio.
                Remove-UserPathEntry -Carpeta $carpeta | Out-Null
                throw
            }
        }
    }
    catch {
        Write-Fail $_.Exception.Message
    }
    if ($anadida) {
        $enSesion = @($env:Path -split ';' | Where-Object { $_ -and (Test-PathEntry $_ $carpeta) })
        if ($enSesion.Count -eq 0) { $env:Path = "$env:Path;$carpeta" }
        Write-Info "Carpeta anadida al PATH del usuario: $carpeta"
        Write-Info "Abra una ventana nueva para que el cambio se aplique en otras consolas."
    }
    else {
        Write-Info "La carpeta ya estaba en el PATH del usuario: $carpeta"
    }
}

function Remove-CommandFromPath {
    $carpeta = (Get-ValorUsuarioCrudo -Nombre $PathMarker).Valor
    if (-not $carpeta) {
        Write-Info "Este script no anadio ninguna entrada al PATH del usuario; el PATH no se cambia."
        return
    }
    try {
        if (Remove-UserPathEntry -Carpeta $carpeta) {
            Write-Info "Carpeta retirada del PATH del usuario: $carpeta"
        }
        else {
            Write-Info "La carpeta ya no estaba en el PATH del usuario."
        }
    }
    catch {
        Write-Fail $_.Exception.Message
    }
    Set-ValorUsuarioCrudo -Nombre $PathMarker -Valor $null
}

function Show-HomeState {
    $valor = (Get-ValorUsuarioCrudo -Nombre $HomeVariable).Valor
    $marca = (Get-ValorUsuarioCrudo -Nombre $HomeMarca).Valor
    $textoValor = if ($valor) { $valor } else { 'no definida' }
    Write-Info "$HomeVariable (usuario): $textoValor"
    Write-Info "Creada por este script: $(if ($marca) { 'si' } else { 'no' })"
}

function Show-PathState([hashtable]$Interprete) {
    $carpeta = Get-CommandsDir $Interprete
    $marca = (Get-ValorUsuarioCrudo -Nombre $PathMarker).Valor
    $enPath = $false
    if ($carpeta) {
        $texto = (Get-ValorUsuarioCrudo -Nombre 'Path').Valor
        $enPath = @($texto -split ';' | Where-Object { $_ -and (Test-PathEntry $_ $carpeta) }).Count -gt 0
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

$Python = Find-PythonReal
if (-not $Python) {
    Write-AyudaPython
    Write-Fail "no se encontro Python 3.11 o posterior de 64 bits."
}

switch ($Accion) {
    'instalar' {
        Write-Info "Instalando $PackageName (editable) desde $ProjectRoot"
        $codigo = Invoke-Python $Python @('-m', 'pip', 'install', '--user', '--upgrade', '-e', $ProjectRoot)
        if ($codigo -ne 0) { Write-Fail "pip no pudo instalar el paquete (codigo $codigo)." }
        if (Confirm-EnvironmentChange) {
            try { $estado = Set-UserHome $ProjectRoot } catch { Write-Fail $_.Exception.Message }
            if ($estado -ne 'conservada') { $env:NATXAJO_HOME = $ProjectRoot }
            Write-EstadoHome $estado $ProjectRoot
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
            try { $estado = Set-UserHome $ProjectRoot } catch { Write-Fail $_.Exception.Message }
            if ($estado -ne 'conservada') { $env:NATXAJO_HOME = $ProjectRoot }
            Write-EstadoHome $estado $ProjectRoot
            Add-CommandToPath $Python
        }
        Show-DataFolders
        Write-Info "Actualizacion terminada. Los datos del usuario no se han modificado."
    }

    'desinstalar' {
        if (-not $Confirmar) {
            $respuesta = Read-Host "Se quitara el comando natxajo, la variable $HomeVariable si la creo este script, y la entrada del PATH anadida por este script. Los datos de $ProjectRoot se conservan. Continuar? (s/N)"
            if ($respuesta -notmatch '^[sS]') {
                Write-Info "Desinstalacion cancelada."
                exit 0
            }
        }
        $codigo = Invoke-Python $Python @('-m', 'pip', 'uninstall', '-y', $PackageName)
        if ($codigo -ne 0) { Write-Info "pip no encontro el paquete instalado (codigo $codigo); se continua." }
        try { $estadoHome = Remove-UserHome } catch { Write-Fail $_.Exception.Message }
        if ($estadoHome -in @('retirada', 'ya_no_existia')) {
            Remove-Item -Path "env:$HomeVariable" -ErrorAction SilentlyContinue
        }
        Write-EstadoHomeBaja $estadoHome
        Remove-CommandFromPath
        Write-Info "Comando retirado."
        Show-DataFolders
        Write-Info "Para borrar tambien los datos, elimine esas carpetas a mano: este script no lo hace."
    }

    'estado' {
        Write-Info "Python: $($Python.Exe) $($Python.Prefix -join ' ')"
        Show-HomeState
        Show-PathState $Python
        $version = Invoke-Python $Python @('-m', 'pip', 'show', $PackageName)
        if ($version -ne 0) { Write-Info "El paquete no esta instalado." }
        [void](Show-CommandLocation)
        Show-DataFolders
    }
}

exit 0
