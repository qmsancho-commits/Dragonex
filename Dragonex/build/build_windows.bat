@echo off
setlocal
cd /d "%~dp0.."
py -3.11 -m venv .venv
call .venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
pyinstaller --noconfirm --clean --windowed --name Dragonex ^
  --collect-all PySide6 --collect-all shiboken6 ^
  --add-data "config;config" ^
  --add-data "security;security" ^
  --add-data "database;database" ^
  main.py
if errorlevel 1 exit /b 1
echo Build complete: dist\Dragonex\Dragonex.exe
echo This creates an onedir distribution. Zip the dist\Dragonex folder to distribute.
endlocal
