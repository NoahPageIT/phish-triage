@echo off
REM Double-click / drag-and-drop friendly PhishTriage.
REM   - Drag a .eml file onto this file (or its shortcut) to analyze it, OR
REM   - double-click and paste/drag a path at the prompt.
title PhishTriage
pushd "%~dp0"

REM If a file was dropped onto the icon, analyze it and pause.
if not "%~1"=="" (
  call "%~dp0phish.bat" "%~1"
  echo.
  pause
  goto end
)

echo.
echo   PhishTriage - drag a .eml file into this window and press Enter.
echo   Leave blank and press Enter to quit.
echo.
:loop
set "eml="
set /p "eml=  .eml path^> "
if "%eml%"=="" goto end
call "%~dp0phish.bat" %eml%
echo.
goto loop

:end
popd
