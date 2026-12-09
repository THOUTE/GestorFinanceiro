@echo off
REM ==================================================================
REM  Gera o executavel do Gestor Financeiro em dist\GestorFinanceiro.exe
REM  Uso: de dois cliques neste arquivo (ou rode "build.bat" no CMD)
REM ==================================================================
cd /d "%~dp0"

echo.
echo [1/2] Instalando dependencias...
python -m pip install --upgrade -r requirements.txt pyinstaller || goto :erro

echo.
echo [2/2] Gerando o executavel...
python -m PyInstaller --noconfirm --clean --onefile --windowed ^
  --name GestorFinanceiro ^
  --icon assets\icone.ico ^
  --add-data "ui;ui" ^
  --add-data "assets\icons;assets\icons" ^
  GestorFinanceiro.py || goto :erro

echo.
echo Pronto! Executavel em: %~dp0dist\GestorFinanceiro.exe
pause
exit /b 0

:erro
echo.
echo Algo deu errado. Confira se o Python esta instalado e no PATH.
pause
exit /b 1
