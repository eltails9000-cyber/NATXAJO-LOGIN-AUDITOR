# NATXAJO desde PowerShell 5.1 o 7. Delega en launcher.ps1 (mismo interprete y misma salida).
# Los argumentos se reenvian tal cual; el codigo de salida es el de main.py.
& (Join-Path $PSScriptRoot 'launcher.ps1') @args
exit $LASTEXITCODE
