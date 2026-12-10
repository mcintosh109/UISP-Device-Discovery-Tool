@echo off
rem Double-click to open the UISP Device Discovery window.
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%~dp0UISP-Discovery-GUI.ps1"
