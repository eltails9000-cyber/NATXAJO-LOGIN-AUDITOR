#Requires -Version 5.1
<#
.SYNOPSIS
  Desinstala el entorno de NATXAJO-LOGIN-AUDITOR sin borrar los datos.

.DESCRIPTION
  Uso:  .\uninstall.ps1               pide confirmacion
        .\uninstall.ps1 -Confirmar    no pregunta (para automatizacion)

  Borra solo la carpeta .venv, y solo si es un entorno virtual (tiene pyvenv.cfg). No borra config,
  storage, reports, versions ni modules, ni el codigo del proyecto. Para volver a usar el programa,
  ejecute .\install.ps1.

.PARAMETER Confirmar
  Borra el entorno sin preguntar.
#>
param([switch]$Confirmar)

$ErrorActionPreference = 'Stop'
$Raiz = $PSScriptRoot
. (Join-Path (Join-Path $Raiz 'scripts') 'nt-comun.ps1')

$ruta = Get-RutaVenv $Raiz
if (-not (Test-Path -LiteralPath $ruta -PathType Container)) {
    Write-Host 'No hay entorno que desinstalar. No se ha borrado nada.'
    exit 0
}
if (-not (Test-Path -LiteralPath (Join-Path $ruta 'pyvenv.cfg') -PathType Leaf)) {
    Stop-Natxajo "$ruta no parece un entorno virtual (falta pyvenv.cfg). No se borra."
}

if (-not $Confirmar) {
    Write-Host "Se borrara el entorno: $ruta"
    Write-Host 'Los datos (config, storage, reports, versions y modules) se conservan.'
    $respuesta = Read-Host 'Escriba SI para continuar'
    if ($respuesta -cne 'SI') {
        Write-Host 'Cancelado. No se ha borrado nada.'
        exit 0
    }
}

Remove-Item -LiteralPath $ruta -Recurse -Force
Write-Host 'Entorno desinstalado. Los datos se han conservado.'
Write-Host 'Para volver a instalarlo: .\install.ps1'
exit 0
