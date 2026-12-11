@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title Tinkuy IG v1.2

rem ============================================================
rem  1) Verificar Python de 64 bits (3.9 o superior)
rem ============================================================
set PYCMD=
call :findpython

if defined PYCMD goto pythonok

echo.
echo No se encontro Python de 64 bits (3.9 o superior) en este equipo.
echo (Playwright y Chromium no funcionan con Python de 32 bits.)
echo.
choice /C SN /M "Desea instalar Python 3.12 de 64 bits ahora"
if errorlevel 2 goto sinpython

where winget >nul 2>&1
if errorlevel 1 goto sinwinget

echo.
echo Instalando Python 3.12 (64 bits) con winget. Puede tardar unos minutos...
winget install -e --id Python.Python.3.12 --architecture x64 --scope user --accept-package-agreements --accept-source-agreements
call :findpython
if defined PYCMD goto pythonok

echo.
echo Python se instalo, pero esta ventana todavia no lo reconoce.
echo Cierre esta ventana y vuelva a ejecutar ejecutar.bat.
pause
exit /b 1

:sinwinget
echo.
echo winget no esta disponible en este equipo.
echo Se abrira la pagina oficial de descarga. Descargue el instalador
echo "Windows installer (64-bit)" y marque "Add python.exe to PATH".
echo Luego vuelva a ejecutar este archivo.
start "" "https://www.python.org/downloads/windows/"
pause
exit /b 1

:sinpython
echo.
echo Python de 64 bits es necesario para ejecutar la herramienta.
pause
exit /b 1

rem ============================================================
rem  2) Entorno virtual y dependencias (solo la primera vez)
rem ============================================================
:pythonok
if not exist ".venv\Scripts\python.exe" goto crearvenv
".venv\Scripts\python.exe" -c "import sys,struct; sys.exit(0 if struct.calcsize('P')==8 else 1)" >nul 2>&1
if not errorlevel 1 goto venvok
echo.
echo Se detecto un entorno virtual creado con Python de 32 bits. Se recreara.
rmdir /s /q ".venv"

:crearvenv
echo.
echo Creando entorno virtual...
%PYCMD% -m venv .venv
if errorlevel 1 goto falla

:venvok
set VPY=.venv\Scripts\python.exe
if exist ".venv\listo.txt" goto menu

echo.
echo Instalando dependencias (solo la primera vez)...
"%VPY%" -m pip install --upgrade pip
"%VPY%" -m pip install -r requirements.txt
if errorlevel 1 goto falla
echo.
echo Descargando Chromium para Playwright...
"%VPY%" -m playwright install chromium
if errorlevel 1 goto falla
echo ok> ".venv\listo.txt"

rem ============================================================
rem  3) Menu
rem ============================================================
:menu
cls
echo ==========================================
echo   Tinkuy IG v1.2
echo ==========================================
echo.
echo   1. Iniciar sesion manualmente (opcional)
echo   2. Adquirir una publicacion
echo   3. Abrir carpeta de evidencias
echo   4. Salir
echo.
choice /C 1234 /N /M "Opcion: "
if errorlevel 4 exit /b 0
if errorlevel 3 goto abrir
if errorlevel 2 goto adquirir
if errorlevel 1 goto login

:login
"%VPY%" collector.py --login
pause
goto menu

:adquirir
echo.
set URL=
set EXP=
set OPE=
set LUG=
set CAR=
set /p URL=URL de la publicacion: 
if "%URL%"=="" goto menu
set /p EXP=Expediente (Enter para omitir): 
set /p OPE=Operador (Enter para omitir): 
set /p CAR=Cargo/titulo del operador (Enter para usar el de config.json): 
set /p LUG=Lugar de la adquisicion, para el acta (Enter para omitir): 
set ARGS=
if defined EXP set ARGS=%ARGS% --expediente "%EXP%"
if defined OPE set ARGS=%ARGS% --operador "%OPE%"
if defined CAR set ARGS=%ARGS% --cargo "%CAR%"
if defined LUG set ARGS=%ARGS% --lugar "%LUG%"
choice /C SN /M "Se adquiere con sesion iniciada en el paso 1"
if errorlevel 2 goto lanzar
set ARGS=%ARGS% --autenticada
:lanzar
echo.
"%VPY%" collector.py "%URL%" %ARGS%
echo.
pause
goto menu

:abrir
if not exist "evidencias" mkdir "evidencias"
start "" "evidencias"
goto menu

:falla
echo.
echo Ocurrio un error durante la preparacion. Revise los mensajes anteriores.
pause
exit /b 1

rem ============================================================
rem  Subrutinas: buscar un Python 3.9+ de 64 bits
rem ============================================================
:findpython
call :try "py -3.12-64"
call :try "py -3.13-64"
call :try "py -3-64"
call :try "python"
call :try "python3"
for /d %%D in ("%LocalAppData%\Programs\Python\Python3*") do call :trypath "%%~D\python.exe"
exit /b 0

:try
if defined PYCMD exit /b 0
%~1 -c "import sys,struct; sys.exit(0 if sys.version_info>=(3,9) and struct.calcsize('P')==8 else 1)" >nul 2>&1
if not errorlevel 1 set PYCMD=%~1
exit /b 0

:trypath
if defined PYCMD exit /b 0
if not exist %1 exit /b 0
%1 -c "import sys,struct; sys.exit(0 if sys.version_info>=(3,9) and struct.calcsize('P')==8 else 1)" >nul 2>&1
if not errorlevel 1 set PYCMD=%1
exit /b 0
