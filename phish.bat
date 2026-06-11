@echo off
REM Convenience launcher for PhishTriage.
REM Usage:  phish path\to\email.eml
REM         phish samples\phishing_sample.eml --html report.html
pushd "%~dp0"

REM Prefer the py launcher (skips the Microsoft Store python stub)
py -3 -c "import sys" >nul 2>nul
if %errorlevel%==0 (
  py -3 -m phishtriage %*
  goto done
)

if exist "%LOCALAPPDATA%\Programs\Python\Python313\python.exe" (
  "%LOCALAPPDATA%\Programs\Python\Python313\python.exe" -m phishtriage %*
  goto done
)

python -m phishtriage %*

:done
popd
