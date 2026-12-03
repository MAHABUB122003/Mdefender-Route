"""Store factory — one process-wide instance."""

from __future__ import annotations

from functools import lru_cache

from ..core.config import settings
from .base import Store
from .memory import MemoryStore

_store: Store | None = None


def get_store() -> Store:
    global _store
    if _store is None:
        if settings.store_backend == "mongo":
            from .mongo import MongoStore

            _store = MongoStore(settings.mongo_uri, settings.mongo_db)
        else:
            _store = MemoryStore()
    return _store


def set_store(store: Store) -> None:
    """Used by tests to inject a clean store."""
    global _store
    _store = store


async def reset_store() -> None:
    """Drop the cached store (tests that need isolation)."""
    global _store
    if _store is not None:
        await _store.close()
    _store = None
