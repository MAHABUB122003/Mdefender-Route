#!/usr/bin/env bash
set -e

echo "====================================================================="
echo "              MDefender Route Protection Platform"
echo "        Router-Grade Multi-Layer Filtering & App Blocker"
echo "====================================================================="
echo ""
echo "Select Launch Mode:"
echo "[1] Run Native (Background processes with logs)"
echo "[2] Run with Docker Compose (Engine + Backend + Frontend Containers)"
echo "[3] Run Verification Test Suite (Pytest + Vite Build)"
echo "[4] Exit"
echo ""
read -p "Enter choice [1-4]: " choice

case $choice in
  1)
    echo ""
    echo "[+] Starting Backend API on http://localhost:8001..."
    PYTHONPATH=backend python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8001 &
    BACKEND_PID=$!

    echo "[+] Starting Resolver Engine on port 53 (UDP) & DoH http://localhost:8053..."
    PYTHONPATH=engine python3 -m uvicorn app.server:app --host 0.0.0.0 --port 8053 &
    ENGINE_PID=$!

    echo "[+] Starting Frontend Dashboard on http://localhost:5173..."
    (cd frontend && npm run dev) &
    FRONTEND_PID=$!

    echo ""
    echo "[OK] MDefender running! Backend PID: $BACKEND_PID, Engine PID: $ENGINE_PID, Frontend PID: $FRONTEND_PID"
    echo "Dashboard: http://localhost:5173"
    echo "API Docs:  http://localhost:8001/docs"
    echo "Press Ctrl+C to terminate all services."

    trap "kill $BACKEND_PID $ENGINE_PID $FRONTEND_PID 2>/dev/null; exit 0" INT TERM
    wait
    ;;

  2)
    echo ""
    echo "[+] Starting Docker Compose..."
    docker compose up --build -d
    echo "[OK] All services running in Docker. Dashboard: http://localhost:5173"
    ;;

  3)
    echo ""
    echo "[+] Running Engine Tests..."
    python3 -m pytest engine/tests
    echo "[+] Running Backend Tests..."
    PYTHONPATH=backend python3 -m pytest backend/tests
    echo "[+] Running Frontend Build..."
    (cd frontend && npm run build)
    echo ""
    echo "[SUCCESS] All tests and build passed successfully!"
    ;;

  4)
    exit 0
    ;;

  *)
    echo "Invalid option."
    exit 1
    ;;
esac

