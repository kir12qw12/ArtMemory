@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] .venv not found. Create it first:
    echo   py -m venv .venv
    echo   .venv\Scripts\python.exe -m pip install -r requirements.txt
    exit /b 1
)

echo === Installing/updating PyInstaller ===
".venv\Scripts\python.exe" -m pip install --upgrade pyinstaller
if errorlevel 1 exit /b 1

echo === Building ArtMemory.exe ===
".venv\Scripts\python.exe" -m PyInstaller --noconfirm --clean --onefile --windowed ^
    --name ArtMemory --collect-all customtkinter --collect-all capstone main.py
if errorlevel 1 exit /b 1

echo === Building ArtMemoryTest.exe ===
".venv\Scripts\python.exe" -m PyInstaller --noconfirm --clean --onefile --windowed ^
    --name ArtMemoryTest test.py
if errorlevel 1 exit /b 1

echo.
echo Done. Output:
echo   dist\ArtMemory.exe
echo   dist\ArtMemoryTest.exe
exit /b 0
