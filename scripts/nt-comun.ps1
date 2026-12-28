<#
.SYNOPSIS
  Funciones comunes de los scripts de Windows de NATXAJO-LOGIN-AUDITOR.

.DESCRIPTION
  Se carga con dot-sourcing desde la raiz del proyecto:
      . (Join-Path (Join-Path $PSScriptRoot 'scripts') 'nt-comun.ps1')

  Compatible con Windows PowerShell 5.1 y PowerShell 7. No usa sintaxis exclusiva de PowerShell 7.
  No cambia el PATH, la politica de ejecucion ni las variables de entorno del usuario. No descarga nada.
  Solo acepta interpretes Python de 64 bits, con version 3.11 o posterior, y nunca los alias de la
  Microsoft Store (carpeta WindowsApps).
#>

function Write-Paso([string]$Texto) {
    Write-Host ''
    Write-Host "== $Texto"
}

function Stop-Natxajo([string]$Mensaje, [int]$Codigo = 1) {
    [Console]::Error.WriteLine("Error: $Mensaje")
    exit $Codigo
}

function Get-ComprobacionPython {
    return "import struct, sys; sys.exit(0 if sys.version_info >= (3, 11) and struct.calcsize('P') == 8 else 1)"
}

function Test-SistemaCompatible {
    $version = [System.Environment]::OSVersion.Version
    $esWindows = [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT
    $es64 = [System.Environment]::Is64BitOperatingSystem
    $caption = [System.Environment]::OSVersion.VersionString
    try {
        $caption = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).Caption
    } catch {
        # Sin WMI se usa la version del sistema; el resultado de compatibilidad no cambia.
    }
    $bits = 'de 32 bits'
    if ($es64) { $bits = 'de 64 bits' }
    $compatible = $esWindows -and ($version.Major -ge 10) -and $es64
    $detalle = "$caption (compilacion $($version.Build)), $bits, PowerShell $($PSVersionTable.PSVersion)"
    return @{ Compatible = $compatible; Detalle = $detalle }
}

function Invoke-Python([hashtable]$Python, [string[]]$Argumentos) {
    # Devuelve solo el codigo de salida. La salida del interprete va a la consola.
    $previo = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Python.Exe @($Python.Prefix) @Argumentos | Out-Host
        return $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previo
    }
}

function Test-PythonValido([hashtable]$Python) {
    $previo = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Python.Exe @($Python.Prefix) -c (Get-ComprobacionPython) *> $null
        return ($LASTEXITCODE -eq 0)
    } finally {
        $ErrorActionPreference = $previo
    }
}

function Get-VersionPython([hashtable]$Python) {
    $previo = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $salida = & $Python.Exe @($Python.Prefix) -c "import sys; print('.'.join(str(p) for p in sys.version_info[:3]))" 2>$null
        if ($LASTEXITCODE -ne 0) { return '' }
        return ([string](@($salida) | Select-Object -First 1)).Trim()
    } finally {
        $ErrorActionPreference = $previo
    }
}

function Find-PythonReal {
    # Fuente unica del criterio de interprete: lo usan launcher.ps1, instalar-natxajo.ps1, install.ps1 y
    # diagnostico.ps1. Un alias roto, una instalacion de 32 bits o una version antigua no pasa.
    $candidatos = @(
        @{ Exe = 'py'; Prefix = @('-3.11') },
        @{ Exe = 'py'; Prefix = @('-3') },
        @{ Exe = 'python'; Prefix = @() },
        @{ Exe = 'python3'; Prefix = @() }
    )
    foreach ($candidato in $candidatos) {
        $comando = Get-Command $candidato.Exe -CommandType Application -ErrorAction SilentlyContinue
        if (-not $comando) { continue }
        if ($comando.Source -match '\\WindowsApps\\') { continue }
        $python = @{ Exe = $comando.Source; Prefix = $candidato.Prefix }
        if (Test-PythonValido $python) { return $python }
    }
    return $null
}

function Get-PythonDelEntorno([string]$Raiz) {
    # Interprete del entorno .venv del proyecto, o $null si no existe o no funciona.
    $ruta = Join-Path (Join-Path (Join-Path $Raiz '.venv') 'Scripts') 'python.exe'
    if (-not (Test-Path -LiteralPath $ruta -PathType Leaf)) { return $null }
    $python = @{ Exe = $ruta; Prefix = @() }
    if (-not (Test-PythonValido $python)) { return $null }
    return $python
}

function Enter-Proyecto([string]$Raiz) {
    # Fija la raiz para este proceso y lo ejecuta desde ella. NATXAJO_HOME solo vive en el proceso: no se
    # cambia la variable del usuario, y se devuelve el estado previo para restaurarlo al salir.
    $estado = @{ Directorio = (Get-Location).Path; Home = $env:NATXAJO_HOME }
    Push-Location -LiteralPath $Raiz
    $env:NATXAJO_HOME = $Raiz
    return $estado
}

function Exit-Proyecto([hashtable]$Estado) {
    if ($null -eq $Estado.Home) {
        Remove-Item -Path 'env:NATXAJO_HOME' -ErrorAction SilentlyContinue
    } else {
        $env:NATXAJO_HOME = $Estado.Home
    }
    Pop-Location
}

function Write-AyudaPython {
    [Console]::Error.WriteLine('No se encontro Python 3.11 o posterior de 64 bits en este equipo.')
    [Console]::Error.WriteLine('Instale la version de 64 bits desde la pagina oficial: https://www.python.org/downloads/windows/')
    [Console]::Error.WriteLine('  1. Descargue el instalador "Windows installer (64-bit)" de la version 3.11 o posterior.')
    [Console]::Error.WriteLine('  2. Ejecutelo y marque "Add python.exe to PATH".')
    [Console]::Error.WriteLine('  3. Abra una ventana nueva de PowerShell y ejecute: python --version')
    [Console]::Error.WriteLine('  4. Vuelva a ejecutar .\install.ps1')
    [Console]::Error.WriteLine('Si solo aparecen alias de la Microsoft Store, desactivelos en Configuracion > Aplicaciones > Configuracion avanzada de aplicaciones > Alias de ejecucion de aplicaciones.')
}

function Get-RutaVenv([string]$Raiz) {
    return (Join-Path $Raiz '.venv')
}

function Test-ArbolSinPuntosDeReparacion([string]$Ruta) {
    # $true solo si la carpeta y todo lo que contiene se recorren sin encontrar puntos de reparacion
    # (uniones y enlaces simbolicos). Cualquier error de lectura devuelve $false: quien llama no debe
    # borrar. Windows PowerShell 5.1 sigue las uniones al borrar con -Recurse y puede borrar lo que
    # hay en su destino, por eso se comprueba antes. No usa Get-ChildItem -Recurse, que tambien
    # entra en las uniones.
    try {
        $raiz = Get-Item -LiteralPath $Ruta -Force -ErrorAction Stop
        if (($raiz.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
        $pendientes = New-Object System.Collections.Stack
        $pendientes.Push($raiz.FullName)
        while ($pendientes.Count -gt 0) {
            $carpeta = [string]$pendientes.Pop()
            foreach ($entrada in @(Get-ChildItem -LiteralPath $carpeta -Force -ErrorAction Stop)) {
                if (($entrada.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
                if ($entrada.PSIsContainer) { $pendientes.Push($entrada.FullName) }
            }
        }
        return $true
    }
    catch {
        return $false
    }
}

function Get-EstadoVenv([string]$Raiz) {
    # 'ausente': no hay carpeta. 'valido': su Python funciona. 'roto': la carpeta existe y su Python no funciona.
    $carpeta = Get-RutaVenv $Raiz
    if (-not (Test-Path -LiteralPath $carpeta -PathType Container)) { return 'ausente' }
    if (Get-PythonDelEntorno $Raiz) { return 'valido' }
    return 'roto'
}

function Move-VenvRoto([string]$Raiz) {
    # Un entorno roto se renombra y no se borra: puede contener algo que el usuario quiera revisar.
    $destino = Join-Path $Raiz ('.venv.roto-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    Move-Item -LiteralPath (Get-RutaVenv $Raiz) -Destination $destino
    return $destino
}

function New-CarpetasDeDatos([string]$Raiz) {
    # Crea solo las carpetas de datos que faltan. Nunca borra ni cambia su contenido.
    $creadas = @()
    foreach ($nombre in @('config', 'storage', 'reports')) {
        $ruta = Join-Path $Raiz $nombre
        if (-not (Test-Path -LiteralPath $ruta -PathType Container)) {
            New-Item -ItemType Directory -Path $ruta -Force | Out-Null
            $creadas += $ruta
        }
    }
    return ,$creadas
}

function Test-CarpetaEscribible([string]$Carpeta) {
    # Escribe y borra un archivo temporal propio para comprobar los permisos. No toca nada mas.
    $prueba = Join-Path $Carpeta ('.escritura-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [System.IO.File]::WriteAllText($prueba, 'x')
        Remove-Item -LiteralPath $prueba -Force
        return $true
    } catch {
        return $false
    }
}

function Format-Argumento([string]$Valor) {
    # Start-Process en Windows PowerShell 5.1 no entrecomilla los argumentos: se hace aqui.
    if ($Valor -match '[\s"]') { return '"' + ($Valor -replace '"', '\"') + '"' }
    return $Valor
}

function Get-EstadoHttp([string]$Url) {
    # Devuelve el codigo HTTP, o 0 si no hay respuesta. Sin proxy: la comprobacion es local.
    $peticion = [System.Net.WebRequest]::Create($Url)
    $peticion.Proxy = $null
    $peticion.Timeout = 10000
    try {
        $respuesta = $peticion.GetResponse()
        $codigo = [int]$respuesta.StatusCode
        $respuesta.Close()
        return $codigo
    } catch [System.Net.WebException] {
        if ($_.Exception.Response) { return [int]$_.Exception.Response.StatusCode }
        return 0
    }
}

function Start-GuiControlada([hashtable]$Python, [string]$Raiz, [int]$Segundos = 40) {
    # Arranca la GUI sin navegador y lee su direccion de la salida. Devuelve el proceso, la URL o $null.
    # -u: sin bufer, para que la linea con la direccion llegue al archivo en cuanto se escribe.
    $base = [System.IO.Path]::GetTempPath()
    $salida = Join-Path $base ('natxajo-gui-' + [guid]::NewGuid().ToString('N') + '.txt')
    $errores = Join-Path $base ('natxajo-gui-err-' + [guid]::NewGuid().ToString('N') + '.txt')
    $argumentos = @($Python.Prefix) + @('-u', 'main.py', '--gui', '--sin-navegador')
    $lista = @($argumentos | ForEach-Object { Format-Argumento ([string]$_) })
    $proceso = Start-Process -FilePath $Python.Exe -ArgumentList $lista -WorkingDirectory $Raiz `
        -RedirectStandardOutput $salida -RedirectStandardError $errores -WindowStyle Hidden -PassThru
    $limite = (Get-Date).AddSeconds($Segundos)
    $url = $null
    while ((Get-Date) -lt $limite -and -not $proceso.HasExited) {
        if (Test-Path -LiteralPath $salida -PathType Leaf) {
            $texto = Get-Content -LiteralPath $salida -Raw -ErrorAction SilentlyContinue
            if ($texto -match 'http://127\.0\.0\.1:\d+/') {
                $url = $Matches[0]
                break
            }
        }
        Start-Sleep -Milliseconds 300
    }
    return @{ Proceso = $proceso; Url = $url; Salida = $salida; Errores = $errores }
}

function Stop-GuiControlada([hashtable]$Control) {
    # Detiene el proceso de la comprobacion y borra sus archivos temporales.
    $proceso = $Control.Proceso
    if ($proceso -and -not $proceso.HasExited) {
        Stop-Process -Id $proceso.Id -Force -ErrorAction SilentlyContinue
        $proceso.WaitForExit(5000) | Out-Null
    }
    foreach ($ruta in @($Control.Salida, $Control.Errores)) {
        if ($ruta -and (Test-Path -LiteralPath $ruta -PathType Leaf)) {
            Remove-Item -LiteralPath $ruta -Force -ErrorAction SilentlyContinue
        }
    }
}
