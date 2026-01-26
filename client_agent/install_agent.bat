@echo off
REM ============================================
REM  Insider Threat Detection Agent Installer
REM  Run as Administrator on Employee PCs
REM ============================================

echo.
echo ========================================
echo  INSIDER THREAT DETECTION AGENT
echo  Installing...
echo ========================================
echo.

REM Configuration - CHANGE THESE FOR YOUR NETWORK
set SOC_SERVER=http://127.0.0.1:8000
set INSTALL_DIR=C:\Program Files\InsiderThreatAgent
set POLL_INTERVAL=30

REM Check for admin rights
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo ERROR: Please run as Administrator!
    pause
    exit /b 1
)

REM Create install directory
if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"

REM Copy agent files
echo Copying agent files...
copy /Y windows_agent.py "%INSTALL_DIR%\"
copy /Y requirements.txt "%INSTALL_DIR%\"

REM Install Python dependencies
echo Installing dependencies...
pip install httpx --quiet

REM Create startup script
echo Creating startup script...
echo @echo off > "%INSTALL_DIR%\run_agent.bat"
echo set SOC_SERVER=%SOC_SERVER% >> "%INSTALL_DIR%\run_agent.bat"
echo set POLL_INTERVAL=%POLL_INTERVAL% >> "%INSTALL_DIR%\run_agent.bat"
echo cd /d "%INSTALL_DIR%" >> "%INSTALL_DIR%\run_agent.bat"
echo python windows_agent.py >> "%INSTALL_DIR%\run_agent.bat"

REM Add to Windows Startup (runs when user logs in)
echo Adding to startup...
copy "%INSTALL_DIR%\run_agent.bat" "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\"

echo.
echo ========================================
echo  Installation Complete!
echo ========================================
echo.
echo Agent installed to: %INSTALL_DIR%
echo SOC Server: %SOC_SERVER%
echo.
echo The agent will start automatically on next login.
echo To start now, run: "%INSTALL_DIR%\run_agent.bat"
echo.
pause
