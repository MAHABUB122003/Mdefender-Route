"""MDefender Route Backend Control Plane Entrypoint.

Allows running directly with `python main.py` or via production ASGI servers.
Automatically sets up the environment, paths, and runs Uvicorn on Port 8001.
"""

from __future__ import annotations

import os
import sys

# Ensure backend root is always on sys.path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import uvicorn

try:
    from app.core.config import settings
except ImportError:
    from backend.app.core.config import settings


def run():
    port = int(os.environ.get("MDEFENDER_PORT", 8001))
    host = os.environ.get("MDEFENDER_HOST", "0.0.0.0")

    print("=" * 70)
    print("🛡️  MDEFENDER ROUTE — BACKEND CONTROL PLANE SERVICE")
    print("=" * 70)
    print(f"🚀 Running Service   : {settings.app_name}")
    print(f"🌐 Server URL        : http://127.0.0.1:{port}")
    print(f"📖 Swagger API Docs  : http://127.0.0.1:{port}/docs")
    print(f"🛠️ ReDoc API Docs    : http://127.0.0.1:{port}/redoc")
    print(f"📦 Storage Backend   : {settings.store_backend.upper()}")
    print("=" * 70)

    uvicorn.run(
        "app.main:app",
        host=host,
        port=port,
        reload=settings.is_development,
        log_level="info",
    )


if __name__ == "__main__":
    run()
