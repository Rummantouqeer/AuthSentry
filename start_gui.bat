@echo off
rem Double-click to start the AuthSentry dashboard.
cd /d "%~dp0"
if exist "venv\Scripts\activate.bat" call "venv\Scripts\activate.bat"
if exist "..\venv\Scripts\activate.bat" call "..\venv\Scripts\activate.bat"

python -c "import py_rete, owlready2, sklearn, numpy" >nul 2>&1
if errorlevel 1 (
  echo Installing the needed libraries - first time only, 1 to 2 minutes...
  python -m pip install -r requirements.txt
)

java -version >nul 2>&1
if errorlevel 1 (
  echo.
  echo WARNING: Java was not found. The reasoner needs Java 17 or newer: https://adoptium.net
  echo Install Java, close this window, then double-click start_gui.bat again.
  pause
  exit /b
)

python gui\gui_app.py
pause
