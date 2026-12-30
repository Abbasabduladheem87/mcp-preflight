@echo off
setlocal
cd /d "%~dp0"

where node >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Node.js 20+ is required but was not found on PATH.
  echo Install Node.js LTS from https://nodejs.org/ and run this script again.
  pause
  exit /b 1
)

set "NODE_MAJOR=0"
for /f "tokens=1 delims=v." %%a in ('node -v') do set "NODE_MAJOR=%%a"
if %NODE_MAJOR% LSS 20 (
  echo [ERROR] Node.js 20 or newer is required. Detected version:
  node -v
  pause
  exit /b 1
)

echo Starting MCP ^& Agent Skill Preflight Gate Workbench...
node src\server.mjs
if errorlevel 1 (
  echo.
  echo [ERROR] Server exited with an error.
  pause
  exit /b 1
)
