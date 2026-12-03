"""MDefender Route Resolver Engine Entrypoint.

Allows running directly with `python main.py` or via production ASGI servers.
Automatically starts UDP/TCP DNS on Port 53 and DoH on Port 8053.
"""

from __future__ import annotations

import os
import sys

# Ensure engine root is always on sys.path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import uvicorn

try:
    from app.config import settings
except ImportError:
    from engine.app.config import settings


def run():
    print("=" * 70)
    print("⚡ MDEFENDER ROUTE — HIGH-PERFORMANCE RESOLVER ENGINE")
    print("=" * 70)
    print(f"📡 DNS UDP Resolver : {settings.udp_host}:{settings.udp_port}")
    print(f"🔒 DNS-over-HTTPS   : http://{settings.doh_host}:{settings.doh_port}")
    print(f"🎯 Upstream DNS     : {settings.upstream}:{settings.upstream_port}")
    print(f"🧠 Threat Feeds     : 5.24M Bloom Filter + Zero-Day ML Classifier")
    print("=" * 70)

    uvicorn.run(
        "app.server:app",
        host="0.0.0.0",
        port=settings.doh_port,
        reload=False,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    run()
