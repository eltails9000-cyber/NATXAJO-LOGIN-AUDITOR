#Requires -Version 5.1
<#
.SYNOPSIS
  Comprueba el estado de la instalacion de NATXAJO-LOGIN-AUDITOR y arranca la GUI de prueba.

.DESCRIPTION
  Uso:  .\diagnostico.ps1              comprueba todo, incluida una comprobacion de inicio real
        .\diagnostico.ps1 -SinInicio   no arranca la GUI

  Muestra la version de Windows y de PowerShell, la arquitectura, Python (del sistema y del entorno),
  el estado del entorno y del paquete, los archivos principales, la configuracion (solo si es JSON valido,
  nunca su contenido) y los recursos de la GUI.

  La comprobacion de inicio arranca la GUI sin navegador en 127.0.0.1, pide su pagina y sus scripts, y la
  detiene. Devuelve 1 si hay algun ERROR; los AVISO no cuentan como error.

  Nunca muestra contrasenas, tokens ni cookies: no lee las cuentas ni los valores de configuracion.

.PARAMETER SinInicio
  No arranca la GUI para la comprobacion de inicio.
#>
param([switch]$SinInicio)

$ErrorActionPreference = 'Stop'
$Raiz = $PSScriptRoot
. (Join-Path (Join-Path $Raiz 'scripts') 'nt-comun.ps1')

$script:Errores = 0
$script:Avisos = 0

function Write-Resultado([string]$Nivel, [string]$Texto) {
    if ($Nivel -eq 'ERROR') { $script:Errores++ }
    if ($Nivel -eq 'AVISO') { $script:Avisos++ }
    Write-Host ("[{0}] {1}" -f $Nivel, $Texto)
}

function Get-EstadoJson([string]$Ruta) {
    # Solo dice si el archivo existe y es JSON valido. Nunca imprime su contenido.
    if (-not (Test-Path -LiteralPath $Ruta -PathType Leaf)) { return 'ausente' }
    try {
        $null = Get-Content -LiteralPath $Ruta -Raw -Encoding UTF8 | ConvertFrom-Json
        return 'valido'
    } catch {
        return 'no valido'
    }
}

function Invoke-PythonSilencioso([hashtable]$Python, [string[]]$Argumentos) {
    $previo = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $salida = & $Python.Exe @($Python.Prefix) @Argumentos 2>$null
        return @{ Codigo = $LASTEXITCODE; Salida = @($salida) }
    } finally {
        $ErrorActionPreference = $previo
    }
}

Write-Paso 'Sistema'
$sistema = Test-SistemaCompatible
if ($sistema.Compatible) {
    Write-Resultado 'OK' $sistema.Detalle
} else {
    Write-Resultado 'ERROR' "Windows no compatible: $($sistema.Detalle). Se necesita Windows 10 u 11 de 64 bits."
}

Write-Paso 'Python'
$sistemaPython = Find-PythonReal
if ($sistemaPython) {
    Write-Resultado 'OK' "Python del sistema $(Get-VersionPython $sistemaPython): $($sistemaPython.Exe)"
} else {
    Write-Resultado 'AVISO' 'No hay Python 3.11 o posterior de 64 bits en el sistema. El entorno instalado puede funcionar igualmente.'
}

Write-Paso 'Entorno virtual'
$estadoVenv = Get-EstadoVenv $Raiz
$entorno = Get-PythonDelEntorno $Raiz
switch ($estadoVenv) {
    'valido' { Write-Resultado 'OK' "Entorno en $(Get-RutaVenv $Raiz), Python $(Get-VersionPython $entorno)" }
    'roto' { Write-Resultado 'ERROR' "El entorno en $(Get-RutaVenv $Raiz) no funciona. Ejecute .\install.ps1 para renombrarlo y crear uno nuevo." }
    default { Write-Resultado 'ERROR' 'No hay entorno instalado. Ejecute .\install.ps1.' }
}

Write-Paso 'Paquete y dependencias'
if ($entorno) {
    $paquete = Invoke-PythonSilencioso $entorno @('-m', 'pip', 'show', 'natxajo-login-auditor')
    if ($paquete.Codigo -eq 0) {
        $version = $paquete.Salida | Where-Object { $_ -like 'Version:*' } | Select-Object -First 1
        Write-Resultado 'OK' "Paquete instalado. $version"
    } else {
        Write-Resultado 'ERROR' 'El paquete no esta instalado en el entorno. Ejecute .\install.ps1.'
    }
    $lista = Invoke-PythonSilencioso $entorno @('-m', 'pip', 'list', '--format=freeze')
    if ($lista.Codigo -eq 0) {
        Write-Host ('Dependencias instaladas: ' + (($lista.Salida | ForEach-Object { [string]$_ }) -join ', '))
    }
} else {
    Write-Resultado 'AVISO' 'Sin entorno no se puede comprobar el paquete.'
}

Write-Paso 'Archivos principales'
$principales = @(
    'main.py',
    'pyproject.toml',
    'src\natxajo_auditor\main.py',
    'src\natxajo_auditor\interfaces\gui\static\index.html'
)
foreach ($relativo in $principales) {
    $ruta = Join-Path $Raiz $relativo
    if (Test-Path -LiteralPath $ruta -PathType Leaf) {
        Write-Resultado 'OK' $relativo
    } else {
        Write-Resultado 'ERROR' "falta $relativo. Vuelva a descargar el proyecto."
    }
}

Write-Paso 'Recursos de la GUI'
$recursos = @('app.css', 'core.js', 'components.js', 'pages.js', 'app.js', 'formularios.js')
$carpetaStatic = Join-Path $Raiz 'src\natxajo_auditor\interfaces\gui\static'
$faltan = @($recursos | Where-Object { -not (Test-Path -LiteralPath (Join-Path $carpetaStatic $_) -PathType Leaf) })
if ($faltan.Count -eq 0) {
    Write-Resultado 'OK' "$($recursos.Count) recursos estaticos presentes"
} else {
    Write-Resultado 'ERROR' ('faltan recursos de la GUI: ' + ($faltan -join ', '))
}

Write-Paso 'Configuracion y datos'
$configuracion = Join-Path $Raiz 'config'
foreach ($carpeta in @('config', 'storage', 'reports')) {
    $ruta = Join-Path $Raiz $carpeta
    if (Test-Path -LiteralPath $ruta -PathType Container) {
        Write-Resultado 'OK' "carpeta $carpeta presente"
    } else {
        Write-Resultado 'AVISO' "carpeta $carpeta no existe. Se crea al ejecutar .\install.ps1."
    }
}
$interfaz = Get-EstadoJson (Join-Path $configuracion 'interfaz.json')
if ($interfaz -eq 'no valido') {
    Write-Resultado 'AVISO' 'config\interfaz.json no es JSON valido: la aplicacion usara valores por defecto.'
} else {
    Write-Resultado 'OK' "config\interfaz.json: $interfaz"
}
foreach ($nombre in @('formularios.json', 'cuentas.json', 'limites.json')) {
    $estado = Get-EstadoJson (Join-Path (Join-Path $configuracion 'pruebas') $nombre)
    if ($estado -eq 'no valido') {
        Write-Resultado 'ERROR' "config\pruebas\${nombre} no es JSON valido."
    } else {
        Write-Resultado 'OK' "config\pruebas\${nombre}: $estado"
    }
}

Write-Paso 'Comprobacion de inicio'
if ($SinInicio) {
    Write-Resultado 'AVISO' 'Comprobacion de inicio omitida (-SinInicio).'
} elseif (-not $entorno) {
    Write-Resultado 'ERROR' 'No se puede arrancar la GUI sin entorno.'
} else {
    $control = Start-GuiControlada $entorno $Raiz 40
    try {
        if (-not $control.Url) {
            $detalle = ''
            if (Test-Path -LiteralPath $control.Errores -PathType Leaf) {
                $detalle = (Get-Content -LiteralPath $control.Errores -TotalCount 5 -ErrorAction SilentlyContinue) -join ' | '
            }
            Write-Resultado 'ERROR' "la GUI no ha indicado su direccion en 40 s. $detalle"
        } else {
            $pagina = Get-EstadoHttp $control.Url
            $scriptApp = Get-EstadoHttp ($control.Url + 'static/app.js')
            if ($pagina -eq 200) { Write-Resultado 'OK' "GET $($control.Url) responde 200" } else { Write-Resultado 'ERROR' "GET $($control.Url) responde $pagina" }
            if ($scriptApp -eq 200) { Write-Resultado 'OK' 'static/app.js se sirve (200)' } else { Write-Resultado 'ERROR' "static/app.js responde $scriptApp" }
        }
    } finally {
        Stop-GuiControlada $control
    }
    if ($control.Url) { Write-Host 'La GUI de comprobacion se ha detenido.' }
}

Write-Paso 'Resumen'
Write-Host "Errores: $script:Errores   Avisos: $script:Avisos"
if ($script:Errores -gt 0) {
    Write-Host 'Hay errores. Revise los puntos marcados con [ERROR] y vuelva a ejecutar .\install.ps1 si hace falta.'
    exit 1
}
Write-Host 'La instalacion parece correcta.'
exit 0
