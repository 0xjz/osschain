"""snapshot.debian.org: earlier revisions the pool no longer carries.

sid deletes a superseded `.debian.tar.*` from the pool within days, so measuring
revision N against N-1 needs the archive of record. Used only as a fallback when
N-1 is not already in the local cache.

Rate-limited politely (sequential, backoff on 429/5xx). Everything is cached by
content hash, and the srcfiles answer by (package, version), so a second run
makes no requests.
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path

import httpx

from ..paths import cache_dir

SNAPSHOT = "https://snapshot.debian.org"
_USER_AGENT = "osschain-research"
log = logging.getLogger(__name__)


def _get(client: httpx.Client, url: str) -> httpx.Response | None:
    for attempt in range(6):
        try:
            response = client.get(url)
        except httpx.HTTPError:
            time.sleep(2**attempt)
            continue
        if response.status_code == 404:
            return None
        if response.status_code in (429, 500, 502, 503, 504):
            log.warning("snapshot rate/server %s, backoff %ss", response.status_code, 2**attempt)
            time.sleep(2**attempt)
            continue
        response.raise_for_status()
        return response
    return None


def _srcfiles(client: httpx.Client, package: str, version: str) -> dict:
    key = cache_dir("snapshot-srcfiles") / f"{package}_{version.replace(':', '%3a')}.json"
    if key.exists():
        return json.loads(key.read_text())
    response = _get(client, f"{SNAPSHOT}/mr/package/{package}/{version}/srcfiles?fileinfo=1")
    data = response.json() if response is not None else {}
    key.write_text(json.dumps(data))
    return data


def debian_tarball(package: str, version: str, *, offline: bool = False) -> Path | None:
    """The `.debian.tar.*` of one source version, or None if snapshot lacks it."""
    with httpx.Client(
        timeout=60, follow_redirects=True, headers={"User-Agent": _USER_AGENT}
    ) as client:
        meta_key = cache_dir("snapshot-srcfiles") / f"{package}_{version.replace(':', '%3a')}.json"
        if offline and not meta_key.exists():
            return None
        info = _srcfiles(client, package, version)
        for digest, entries in (info.get("fileinfo") or {}).items():
            if not any(".debian.tar." in entry.get("name", "") for entry in entries):
                continue
            dest = cache_dir("debian-tar-history") / digest
            if dest.exists():
                return dest
            if offline:
                return None
            response = _get(client, f"{SNAPSHOT}/file/{digest}")
            if response is None:
                return None
            tmp = dest.with_suffix(".part")
            tmp.write_bytes(response.content)
            tmp.replace(dest)
            return dest
    return None
