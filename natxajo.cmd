@echo off
rem NATXAJO desde CMD. Delega en launcher.ps1: mismo interprete Python y misma deteccion que PowerShell.
rem Los argumentos se reenvian tal cual; el codigo de salida es el de main.py.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0launcher.ps1" %*
exit /b %ERRORLEVEL%
