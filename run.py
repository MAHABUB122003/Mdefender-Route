"""MDefender Route Unified Runner.

Usage:
    python run.py backend    # Run Backend API on Port 8001
    python run.py engine     # Run Engine Resolver on Port 8053
    python run.py test       # Run All Automated Test Suites
    python run.py            # Run both Backend & Engine concurrently
"""

import os
import subprocess
import sys


def main():
    arg = sys.argv[1].lower() if len(sys.argv) > 1 else ""

    if arg == "backend":
        print("Starting Backend Service on Port 8001...")
        subprocess.run([sys.executable, "main.py"], cwd="backend")
    elif arg == "engine":
        print("Starting Resolver Engine on Port 8053...")
        subprocess.run([sys.executable, "main.py"], cwd="engine")
    elif arg == "test":
        print("Running full test verification suite...")
        subprocess.run([sys.executable, "-m", "pytest", "engine/tests"])
        env = os.environ.copy()
        env["PYTHONPATH"] = "backend"
        subprocess.run([sys.executable, "-m", "pytest", "backend/tests"], env=env)
    else:
        print("=" * 65)
        print("🛡️  MDEFENDER ROUTE — DEVELOPMENT RUNNER")
        print("=" * 65)
        print("Options:")
        print("  1. Run Backend on Port 8001 : python run.py backend (or inside backend: python main.py)")
        print("  2. Run Engine on Port 8053  : python run.py engine  (or inside engine: python main.py)")
        print("  3. Run Tests                : python run.py test")
        print("  4. Or double-click          : start_mdefender.bat")
        print("=" * 65)


if __name__ == "__main__":
    main()

