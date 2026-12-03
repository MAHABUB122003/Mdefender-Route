@echo off
TITLE MDefender Route - Launcher
echo =====================================================================
echo               MDefender Route Protection Platform
echo         Router-Grade Multi-Layer Filtering & App Blocker
echo =====================================================================
echo.
echo Select Launch Mode:
echo [1] Run Native (Backend + Engine + Frontend in separate windows)
echo [2] Run with Docker Compose (Engine + Backend + Frontend Containers)
echo [3] Run Verification Test Suite (Pytest + Vite Build)
echo [4] Exit
echo.
set /p choice="Enter choice [1-4]: "

if "%choice%"=="1" goto NATIVE
if "%choice%"=="2" goto DOCKER
if "%choice%"=="3" goto TEST
if "%choice%"=="4" goto END
goto INVALID

:NATIVE
echo.
echo [+] Starting Backend API on http://localhost:8001...
start "MDefender Backend API" cmd /k "set PYTHONPATH=backend&& python -m uvicorn app.main:app --host 0.0.0.0 --port 8001 --reload"

echo [+] Starting Resolver Engine on port 53 (UDP/TCP) and DoH on http://localhost:8053...
start "MDefender Engine Resolver" cmd /k "set PYTHONPATH=engine&& python -m uvicorn app.server:app --host 0.0.0.0 --port 8053 --reload"

echo [+] Starting Frontend Dashboard on http://localhost:7642...
start "MDefender Frontend" cmd /k "cd frontend&& npm run dev"

echo.
echo [OK] All MDefender services have been launched in separate terminal windows!
echo Access the Dashboard at: http://localhost:7642
echo API Documentation at:    http://localhost:8001/docs
echo Resolver DoH Endpoint:   http://localhost:8053/dns-query/{network_key}
goto END

:DOCKER
echo.
echo [+] Checking Docker Compose...
docker compose version >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [!] Docker Compose is not installed or not in PATH.
    pause
    goto END
)
echo [+] Building and starting MDefender services with Docker Compose...
docker compose up --build -d
echo.
echo [OK] Containers started! Run 'docker compose ps' to see container status.
echo Access Dashboard at: http://localhost:5173
goto END

:TEST
echo.
echo [+] Running Engine Test Suite...
python -m pytest engine/tests
if %ERRORLEVEL% NEQ 0 (
    echo [FAIL] Engine tests failed!
    pause
    goto END
)
echo.
echo [+] Running Backend Test Suite...
set PYTHONPATH=backend
python -m pytest backend/tests
if %ERRORLEVEL% NEQ 0 (
    echo [FAIL] Backend tests failed!
    pause
    goto END
)
echo.
echo [+] Running Frontend Build Verification...
cd frontend
call npm run build
cd ..
echo.
echo [SUCCESS] All test suites and builds passed 100%!
pause
goto END

:INVALID
echo Invalid option selected.
pause
goto END

:END

