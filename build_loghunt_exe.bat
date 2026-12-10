@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ================================================
echo   打包 nemesiis_loghunt.py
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
echo 打包中...
python -m PyInstaller --onefile --console --clean nemesiis_loghunt.py

echo.
echo ================================================
echo   完成。exe 在：dist\nemesiis_loghunt.exe
echo ================================================
pause
