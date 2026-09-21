"""Filesystem layout. Every path is derived from one root so tests can relocate it."""

from __future__ import annotations

import os
from pathlib import Path


def data_root() -> Path:
    """Root of the on-disk cache and database.

    Overridable with OSSCHAIN_DATA so tests never touch the real cache.
    """
    env = os.environ.get("OSSCHAIN_DATA")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[2] / "data"


def cache_dir(kind: str) -> Path:
    d = data_root() / "cache" / kind
    d.mkdir(parents=True, exist_ok=True)
    return d


def corpus_dir() -> Path:
    """Upstream provenance corpora. Derived, rebuildable, and large (~1.5 GB of
    mirrors producing a few MB of index), so kept out of the fetch cache."""
    d = data_root() / "corpus"
    d.mkdir(parents=True, exist_ok=True)
    return d


def db_path() -> Path:
    d = data_root() / "db"
    d.mkdir(parents=True, exist_ok=True)
    return d / "osschain.sqlite3"
