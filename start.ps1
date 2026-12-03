#Requires -Version 5.1
<#
.SYNOPSIS
  Inicia la interfaz grafica de NATXAJO-LOGIN-AUDITOR.

.DESCRIPTION
  Uso:  .\start.ps1                 abre la GUI en el navegador predeterminado
        .\start.ps1 -SinNavegador   muestra la direccion sin abrir el navegador

  La GUI escucha solo en 127.0.0.1. Para detenerla, pulse Ctrl+C en esta ventana.
  Devuelve el codigo de salida de la aplicacion. Puede ejecutarse desde cualquier carpeta.

.PARAMETER SinNavegador
  No abre el navegador; solo muestra la direccion.
#>
param([switch]$SinNavegador)

$ErrorActionPreference = 'Stop'
$Raiz = $PSScriptRoot
. (Join-Path (Join-Path $Raiz 'scripts') 'nt-comun.ps1')

$entorno = Get-PythonDelEntorno $Raiz
if (-not $entorno) {
    Stop-Natxajo 'no hay un entorno instalado o no funciona. Ejecute .\install.ps1 primero.'
}

$argumentos = @('main.py', '--gui')
if ($SinNavegador) { $argumentos += '--sin-navegador' }

Push-Location -LiteralPath $Raiz
try {
    $codigo = Invoke-Python $entorno $argumentos
} finally {
    Pop-Location
}
exit $codigo
