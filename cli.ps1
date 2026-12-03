#Requires -Version 5.1
<#
.SYNOPSIS
  Ejecuta la linea de comandos de NATXAJO-LOGIN-AUDITOR.

.DESCRIPTION
  Uso:  .\cli.ps1 --help
        .\cli.ps1 forms list --usuario admin
        .\cli.ps1 requests history --json

  Todos los argumentos se pasan tal cual a la aplicacion. Sin argumentos, o con --help, muestra la ayuda.
  Devuelve el codigo de salida de la aplicacion. Puede ejecutarse desde cualquier carpeta.
#>
$ErrorActionPreference = 'Stop'
$Raiz = $PSScriptRoot
. (Join-Path (Join-Path $Raiz 'scripts') 'nt-comun.ps1')

$entorno = Get-PythonDelEntorno $Raiz
if (-not $entorno) {
    Stop-Natxajo 'no hay un entorno instalado o no funciona. Ejecute .\install.ps1 primero.'
}

$argumentos = @($args | ForEach-Object { [string]$_ })
if ($argumentos.Count -eq 0) { $argumentos = @('--help') }

Push-Location -LiteralPath $Raiz
try {
    $codigo = Invoke-Python $entorno (@('main.py') + $argumentos)
} finally {
    Pop-Location
}
exit $codigo
