#Requires -Version 5.1
<#
.SYNOPSIS
  Desinstala el entorno de NATXAJO-LOGIN-AUDITOR sin borrar los datos.

.DESCRIPTION
  Uso:  .\uninstall.ps1               pide confirmacion
        .\uninstall.ps1 -Confirmar    no pregunta (para automatizacion)
        .\uninstall.ps1 -EliminarTodo   borra toda la carpeta del proyecto, con sus datos

  Borra solo la carpeta .venv, y solo si es un entorno virtual (tiene pyvenv.cfg). No borra config,
  storage, reports, versions ni modules, ni el codigo del proyecto. Para volver a usar el programa,
  ejecute .\install.ps1.

  Con -EliminarTodo borra la carpeta completa del proyecto, con sus datos: codigo, config, storage (base
  natxajo.db, auditoria y copias), reports, versions, modules y .venv. No se puede deshacer. Pide escribir
  ELIMINAR exactamente, y -Confirmar no salta esa confirmacion.

.PARAMETER Confirmar
  Borra el entorno sin preguntar. No afecta a -EliminarTodo.

.PARAMETER EliminarTodo
  Borra toda la carpeta del proyecto, incluidos los datos. Exige escribir ELIMINAR.
#>
param(
    [switch]$Confirmar,
    [switch]$EliminarTodo
)

$ErrorActionPreference = 'Stop'
$Raiz = $PSScriptRoot
. (Join-Path (Join-Path $Raiz 'scripts') 'nt-comun.ps1')

if ($EliminarTodo) {
    if ([System.IO.Path]::GetPathRoot($Raiz) -eq $Raiz) {
        Stop-Natxajo "$Raiz es la raiz de una unidad. No se borra nada."
    }
    foreach ($marca in @('pyproject.toml', 'install.ps1', 'uninstall.ps1')) {
        if (-not (Test-Path -LiteralPath (Join-Path $Raiz $marca) -PathType Leaf)) {
            Stop-Natxajo "$Raiz no parece la carpeta del proyecto (falta $marca). No se borra nada."
        }
    }
    $paquete = Join-Path (Join-Path $Raiz 'src') 'natxajo_auditor'
    if (-not (Test-Path -LiteralPath $paquete -PathType Container)) {
        Stop-Natxajo "$Raiz no parece la carpeta del proyecto (falta src\natxajo_auditor). No se borra nada."
    }

    # Antes de pedir confirmacion: si hay uniones o enlaces dentro, no se borra nada.
    if (-not (Test-ArbolSinPuntosDeReparacion $Raiz)) {
        Stop-Natxajo "$Raiz contiene puntos de reparacion (uniones o enlaces simbolicos), o no se pudo comprobar. No se borra nada. Quite esos enlaces a mano desde el Explorador y vuelva a ejecutar este comando."
    }

    Write-Host 'ATENCION: se borrara TODA la carpeta del proyecto, con sus datos:'
    Write-Host "  $Raiz"
    Write-Host '  codigo, config, storage (base natxajo.db, auditoria y copias), reports, versions, modules y .venv.'
    Write-Host 'No se puede deshacer. Si necesita los datos, copie storage y config a otra carpeta antes.'
    Write-Host 'Si ha usado scripts\instalar-natxajo.ps1, quite antes el PATH y NATXAJO_HOME con:'
    Write-Host '  scripts\instalar-natxajo.ps1 -Accion desinstalar'
    Write-Host 'Este comando no cambia el PATH ni las variables del usuario.'
    if ([Console]::IsInputRedirected) {
        Stop-Natxajo 'Para borrar todo hace falta confirmarlo en una consola interactiva. No se ha borrado nada.'
    }
    $respuesta = Read-Host 'Para borrar todo, escriba ELIMINAR en mayusculas. Cualquier otra cosa cancela'
    if ($respuesta -cne 'ELIMINAR') {
        Write-Host 'Cancelado. No se ha borrado nada.'
        exit 0
    }

    # No se puede borrar la carpeta desde dentro de ella: primero salimos a su carpeta padre.
    $padre = Split-Path -Parent $Raiz
    Set-Location -LiteralPath $padre
    Remove-Item -LiteralPath $Raiz -Recurse -Force -ErrorVariable errores -ErrorAction SilentlyContinue
    if ((Test-Path -LiteralPath $Raiz) -or ($errores.Count -gt 0)) {
        Stop-Natxajo "No se han podido borrar todos los archivos de $Raiz. Cierre los programas y ventanas que usen esa carpeta y vuelva a ejecutar .\uninstall.ps1 -EliminarTodo. Lo que quede puede borrarlo a mano."
    }
    Write-Host 'Proyecto eliminado por completo, con sus datos.'
    Write-Host "La consola queda en $padre."
    exit 0
}

$ruta = Get-RutaVenv $Raiz
if (-not (Test-Path -LiteralPath $ruta -PathType Container)) {
    Write-Host 'No hay entorno que desinstalar. No se ha borrado nada.'
    exit 0
}
if (-not (Test-Path -LiteralPath (Join-Path $ruta 'pyvenv.cfg') -PathType Leaf)) {
    Stop-Natxajo "$ruta no parece un entorno virtual (falta pyvenv.cfg). No se borra."
}
# Antes de pedir confirmacion: un entorno con uniones o enlaces dentro no se borra en automatico.
if (-not (Test-ArbolSinPuntosDeReparacion $ruta)) {
    Stop-Natxajo "$ruta contiene puntos de reparacion (uniones o enlaces simbolicos), o no se pudo comprobar. No se borra nada. Quite esos enlaces a mano desde el Explorador y vuelva a ejecutar .\uninstall.ps1."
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

Remove-Item -LiteralPath $ruta -Recurse -Force -ErrorVariable errores -ErrorAction SilentlyContinue
# Solo se declara desinstalado si la carpeta ya no existe y no hubo errores al borrarla.
if ((Test-Path -LiteralPath $ruta) -or ($errores.Count -gt 0)) {
    Stop-Natxajo "No se ha podido borrar todo el entorno $ruta. Cierre los programas que lo usen y vuelva a ejecutar .\uninstall.ps1. Lo que quede puede borrarlo a mano."
}
Write-Host 'Entorno desinstalado. Los datos se han conservado.'
Write-Host 'Para volver a instalarlo: .\install.ps1'
exit 0
