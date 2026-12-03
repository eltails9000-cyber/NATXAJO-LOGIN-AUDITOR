#Requires -Version 5.1
<#
.SYNOPSIS
  Instala NATXAJO-LOGIN-AUDITOR en esta carpeta: entorno virtual, carpetas de datos y comprobaciones.

.DESCRIPTION
  Uso:  .\install.ps1

  Comprueba Windows 10 u 11 de 64 bits y Python 3.11 o posterior de 64 bits. Crea .venv en la carpeta del
  proyecto, instala el paquete en modo editable y crea config, storage y reports si faltan.

  Es idempotente: ejecutarlo otra vez reutiliza el entorno que funciona y no borra datos. Un entorno que
  no funciona se renombra a .venv.roto-FECHA; no se borra.

  No modifica el PATH ni las variables de entorno del usuario o del sistema, y no cambia la politica de
  ejecucion de PowerShell. Puede ejecutarse desde cualquier carpeta.

.EXAMPLE
  .\install.ps1
#>
$ErrorActionPreference = 'Stop'
$Raiz = $PSScriptRoot
. (Join-Path (Join-Path $Raiz 'scripts') 'nt-comun.ps1')

Write-Paso 'Comprobando el sistema'
$sistema = Test-SistemaCompatible
Write-Host "Sistema: $($sistema.Detalle)"
if (-not $sistema.Compatible) {
    Stop-Natxajo 'se necesita Windows 10 u 11 de 64 bits.'
}
if (-not (Test-CarpetaEscribible $Raiz)) {
    Stop-Natxajo "no se puede escribir en $Raiz. Copie el proyecto a una carpeta de su usuario, por ejemplo Documentos."
}

Write-Paso 'Buscando Python 3.11 o posterior de 64 bits'
$python = Find-PythonReal
if (-not $python) {
    Write-AyudaPython
    exit 1
}
Write-Host "Python $(Get-VersionPython $python): $($python.Exe)"

Write-Paso 'Entorno virtual'
$estado = Get-EstadoVenv $Raiz
if ($estado -eq 'valido') {
    Write-Host 'El entorno existente funciona y se reutiliza.'
} else {
    if ($estado -eq 'roto') {
        $apartado = Move-VenvRoto $Raiz
        Write-Host "El entorno anterior no funcionaba. Se ha renombrado a: $apartado"
    }
    $codigo = Invoke-Python $python @('-m', 'venv', (Get-RutaVenv $Raiz))
    if ($codigo -ne 0) {
        Stop-Natxajo "no se pudo crear el entorno virtual (codigo $codigo)."
    }
    Write-Host "Entorno creado en: $(Get-RutaVenv $Raiz)"
}
$entorno = Get-PythonDelEntorno $Raiz
if (-not $entorno) {
    Stop-Natxajo 'el entorno virtual no funciona. Borre la carpeta .venv y vuelva a ejecutar .\install.ps1.'
}

Write-Paso 'Instalando el paquete y sus dependencias'
$codigo = Invoke-Python $entorno @('-m', 'pip', 'install', '--disable-pip-version-check', '-e', $Raiz)
if ($codigo -ne 0) {
    Stop-Natxajo "pip no pudo instalar el paquete (codigo $codigo). La primera instalacion necesita conexion a Internet para descargar las herramientas de empaquetado."
}

Write-Paso 'Carpetas de datos'
$creadas = New-CarpetasDeDatos $Raiz
foreach ($carpeta in $creadas) { Write-Host "Creada: $carpeta" }
if ($creadas.Count -eq 0) {
    Write-Host 'Las carpetas config, storage y reports ya existen. No se ha modificado nada en ellas.'
}

Write-Paso 'Verificando la instalacion'
$codigo = Invoke-Python $entorno @((Join-Path $Raiz 'main.py'), '--version')
if ($codigo -ne 0) {
    Stop-Natxajo "la aplicacion no responde a --version (codigo $codigo)."
}

Write-Paso 'Instalacion correcta'
Write-Host "Entorno virtual : $(Get-RutaVenv $Raiz)"
Write-Host "Configuracion   : $(Join-Path $Raiz 'config')"
Write-Host "Datos y auditoria: $(Join-Path $Raiz 'storage') (base natxajo.db, se crea al iniciar la aplicacion)"
Write-Host "Informes        : $(Join-Path $Raiz 'reports')"
Write-Host ''
Write-Host 'Para empezar:'
Write-Host '  .\start.ps1               interfaz grafica en el navegador'
Write-Host '  .\cli.ps1 --help          linea de comandos'
Write-Host '  .\diagnostico.ps1         comprueba el estado de la instalacion'
Write-Host '  .\uninstall.ps1           desinstala sin borrar los datos'
exit 0
