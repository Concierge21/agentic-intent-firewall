@echo off
title AIF
cd /d "%~dp0.."
where node >nul 2>nul
if errorlevel 1 (
  echo.
  echo   AIF needs Node.js 22.18 or newer. Install the LTS version from nodejs.org, then start AIF again.
  echo.
  pause
  exit /b 1
)
node launch\prepare.mjs
if errorlevel 1 ( pause & exit /b 1 )
node --no-warnings src\host\main.ts %*
if errorlevel 1 pause
