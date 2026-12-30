@echo off
cd /d "%~dp0"
py -3 reset_xp950.py
if errorlevel 1 pause
