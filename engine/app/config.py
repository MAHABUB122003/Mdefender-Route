"""Engine configuration (environment driven)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(os.path.dirname(__file__), "..", ".env"))
    load_dotenv()
except ImportError:
    pass


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


def _find_dataset_file(filename: str) -> str:
    candidates = [
        os.path.join(os.getcwd(), "Datasets", filename),
        os.path.join(os.path.dirname(__file__), "..", "..", "Datasets", filename),
        os.path.join("/app", "Datasets", filename),
    ]
    for p in candidates:
        abs_p = os.path.abspath(p)
        if os.path.exists(abs_p):
            return abs_p
    return ""


@dataclass
class Settings:
    backend_url: str = field(default_factory=lambda: _env("MDEFENDER_BACKEND", "http://127.0.0.1:8001"))
    resolver_secret: str = field(default_factory=lambda: _env("MDEFENDER_RESOLVER_SECRET", "dev-resolver-secret-change-me"))

    udp_host: str = field(default_factory=lambda: _env("MDEFENDER_UDP_HOST", "0.0.0.0"))
    udp_port: int = field(default_factory=lambda: int(_env("MDEFENDER_UDP_PORT", "53")))
    doh_host: str = field(default_factory=lambda: _env("MDEFENDER_DOH_HOST", "0.0.0.0"))
    doh_port: int = field(default_factory=lambda: int(_env("MDEFENDER_DOH_PORT", "8053")))

    upstream: str = field(default_factory=lambda: _env("MDEFENDER_UPSTREAM", "1.1.1.1"))
    upstream_port: int = field(default_factory=lambda: int(_env("MDEFENDER_UPSTREAM_PORT", "53")))
    upstream_timeout: float = field(default_factory=lambda: float(_env("MDEFENDER_UPSTREAM_TIMEOUT", "2.0")))

    # Development convenience: the UDP listener has no way to identify a tenant
    # from the source address in a local demo.
    default_network_key: str = field(default_factory=lambda: _env("MDEFENDER_NETWORK_KEY", "default"))
    require_network_key: bool = field(
        default_factory=lambda: _env("MDEFENDER_REQUIRE_KEY", "0") == "1"
    )
    require_linked_ip: bool = field(
        default_factory=lambda: _env("MDEFENDER_REQUIRE_LINKED_IP", "0") == "1"
    )

    snapshot_ttl: float = field(default_factory=lambda: float(_env("MDEFENDER_SNAPSHOT_TTL", "10")))
    answer_cache_min_ttl: int = field(default_factory=lambda: int(_env("MDEFENDER_ANSWER_CACHE_MIN_TTL", "30")))
    answer_cache_max_ttl: int = field(default_factory=lambda: int(_env("MDEFENDER_ANSWER_CACHE_MAX_TTL", "300")))
    answer_cache_size: int = field(default_factory=lambda: int(_env("MDEFENDER_ANSWER_CACHE_SIZE", "20000")))
    event_flush_seconds: float = field(default_factory=lambda: float(_env("MDEFENDER_FLUSH_SECONDS", "1.5")))
    event_batch_size: int = field(default_factory=lambda: int(_env("MDEFENDER_BATCH", "50")))
    events_enabled: bool = field(default_factory=lambda: _env("MDEFENDER_EVENTS", "1") == "1")
    allowed_log_every: int = field(default_factory=lambda: max(0, int(_env("MDEFENDER_ALLOWED_LOG_EVERY", "1"))))

    bloom_path: str = field(
        default_factory=lambda: _env("MDEFENDER_BLOOM_PATH", _find_dataset_file("threat_bloom.bin"))
    )
    ml_model: str = field(
        default_factory=lambda: _env("MDEFENDER_ML_MODEL", _find_dataset_file("firewall_ml_model.pkl"))
    )
    rate_limit: int = field(default_factory=lambda: int(_env("MDEFENDER_RATE_LIMIT", "5000")))
    ml_threshold: float = field(default_factory=lambda: float(_env("MDEFENDER_ML_THRESHOLD", "0.97")))
    block_mode: str = field(default_factory=lambda: _env("MDEFENDER_BLOCK_MODE", "zero"))
    log_level: str = field(default_factory=lambda: _env("MDEFENDER_LOG_LEVEL", "info"))


settings = Settings()
