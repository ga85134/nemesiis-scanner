@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ================================================
echo   NemesIIS 工具打包（nemesiis_scan / loghunt）
echo ================================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo 找不到 python，請先安裝 Python 並加入 PATH。
    pause
    exit /b 1
)

python -m pip show pyinstaller >nul 2>nul
if errorlevel 1 (
    echo 安裝 pyinstaller...
    python -m pip install pyinstaller
)

echo.
echo [1/2] 打包 nemesiis_scan.py ...
python -m PyInstaller --onefile --console --clean nemesiis_scan.py

echo.
echo [2/2] 打包 nemesiis_loghunt.py ...
python -m PyInstaller --onefile --console --clean nemesiis_loghunt.py

echo.
echo ================================================
echo   完成。exe 在 dist 目錄：
echo     dist\nemesiis_scan.exe
echo     dist\nemesiis_loghunt.exe
echo ================================================
pause
