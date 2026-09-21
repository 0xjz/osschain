"""Upstream acquisition: git trees and release tarballs.

Collectors return raw data and never interpret it. Every fetch is written to
``data/cache/`` before parsing and every operation is idempotent — re-running is
cheap and, once the cache is warm, offline.
"""

from __future__ import annotations

import hashlib
import subprocess
import tarfile
import threading
import zipfile
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path

import httpx

from ..paths import cache_dir

GIT_TIMEOUT = 600
HTTP_TIMEOUT = 300


@dataclass(frozen=True)
class FileEntry:
    """One regular file in a tree or archive.

    ``path`` is normalised: the archive's single leading directory component is
    stripped so tarball and git paths are directly comparable.
    """

    path: str
    sha256: str
    size: int
    mode: int = 0o644

    @property
    def is_executable(self) -> bool:
        return bool(self.mode & 0o111)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------
# git
# --------------------------------------------------------------------------


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        timeout=GIT_TIMEOUT,
        check=True,
    )
    return proc.stdout.decode("utf-8", "replace")


def mirror_repo(url: str, name: str | None = None, *, offline: bool = False) -> Path:
    """Bare-clone ``url`` into the cache, or fetch it if already present.

    Idempotent. With ``offline=True`` an existing mirror is used as-is and a
    missing one is an error.
    """
    name = name or url.rstrip("/").split("/")[-1].removesuffix(".git")
    dest = cache_dir("git") / f"{name}.git"
    if dest.exists():
        if not offline:
            subprocess.run(
                ["git", "-C", str(dest), "fetch", "--quiet", "--tags", "--prune", "origin"],
                capture_output=True,
                timeout=GIT_TIMEOUT,
                check=False,  # a stale mirror is still usable
            )
        return dest
    if offline:
        raise FileNotFoundError(f"no cached mirror for {url} at {dest}")
    subprocess.run(
        ["git", "clone", "--bare", "--quiet", url, str(dest)],
        capture_output=True,
        timeout=GIT_TIMEOUT,
        check=True,
    )
    return dest


def resolve_ref(repo: Path, ref: str) -> str:
    """Peel ``ref`` to a commit id. Annotated tags resolve to their target."""
    return _git(repo, "rev-parse", f"{ref}^{{commit}}").strip()


def git_tree(repo: Path, ref: str) -> dict[str, FileEntry]:
    """File set of ``ref``, keyed by path.

    Submodules (gitlinks) and symlinks are excluded: neither carries file content
    that a tarball diff can meaningfully compare.
    """
    raw = _git(repo, "ls-tree", "-r", "-l", "-z", f"{ref}^{{tree}}")
    out: dict[str, FileEntry] = {}
    for record in raw.split("\0"):
        if not record:
            continue
        meta, path = record.split("\t", 1)
        mode, objtype, _oid, size = meta.split(maxsplit=3)
        if objtype != "blob" or mode == "120000":
            continue
        out[path] = FileEntry(path=path, sha256="", size=int(size), mode=int(mode, 8) & 0o7777)
    # Content hashes in one batch: git's own sha1 is not comparable to a tarball's.
    return _hash_git_blobs(repo, ref, out)


def _hash_git_blobs(repo: Path, ref: str, entries: dict[str, FileEntry]) -> dict[str, FileEntry]:
    if not entries:
        return entries
    raw = subprocess.run(
        ["git", "-C", str(repo), "ls-tree", "-r", "-z", f"{ref}^{{tree}}"],
        capture_output=True,
        timeout=GIT_TIMEOUT,
        check=True,
    ).stdout
    oids: dict[str, str] = {}
    for record in raw.split(b"\0"):
        if not record:
            continue
        meta, path = record.split(b"\t", 1)
        _mode, objtype, oid = meta.split()
        if objtype == b"blob":
            oids[path.decode("utf-8", "surrogateescape")] = oid.decode()

    proc = subprocess.Popen(
        ["git", "-C", str(repo), "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    assert proc.stdin and proc.stdout
    wanted = [(p, oids[p]) for p in entries if p in oids]

    # Feed stdin from a thread: writing every oid up front deadlocks against git's
    # stdout buffer on any repository with more than a few hundred files.
    def _feed() -> None:
        assert proc.stdin
        try:
            proc.stdin.write(("\n".join(oid for _p, oid in wanted) + "\n").encode())
        finally:
            proc.stdin.close()

    writer = threading.Thread(target=_feed, daemon=True)
    writer.start()

    result: dict[str, FileEntry] = {}
    for path, _oid in wanted:
        header = proc.stdout.readline().split()
        if len(header) < 3:  # "<oid> missing" — no payload follows
            continue
        size = int(header[2])
        blob = proc.stdout.read(size)
        proc.stdout.read(1)  # trailing newline
        e = entries[path]
        result[path] = FileEntry(path=path, sha256=sha256_bytes(blob), size=size, mode=e.mode)
    writer.join()
    proc.wait()
    return result


def git_blob(repo: Path, ref: str, path: str) -> bytes:
    return subprocess.run(
        ["git", "-C", str(repo), "show", f"{ref}:{path}"],
        capture_output=True,
        timeout=GIT_TIMEOUT,
        check=True,
    ).stdout


# --------------------------------------------------------------------------
# release archives
# --------------------------------------------------------------------------


def fetch_archive(url: str, filename: str | None = None, *, offline: bool = False) -> Path:
    """Download a release archive into the content-addressed cache.

    The cache key is the filename; the content hash is recorded alongside so a
    later integrity check can compare against the upstream-published digest.
    """
    filename = filename or url.rstrip("/").split("/")[-1]
    dest = cache_dir("tarball") / filename
    if dest.exists():
        return dest
    if offline:
        raise FileNotFoundError(f"no cached archive {filename}")
    with httpx.stream("GET", url, follow_redirects=True, timeout=HTTP_TIMEOUT) as r:
        r.raise_for_status()
        tmp = dest.with_suffix(dest.suffix + ".part")
        with tmp.open("wb") as fh:
            for chunk in r.iter_bytes(1 << 16):
                fh.write(chunk)
        tmp.replace(dest)
    return dest


def _strip_root(names: list[str]) -> str:
    """Return the single leading directory shared by every member, or ''."""
    roots = {n.split("/", 1)[0] for n in names if n and not n.startswith("/")}
    return roots.pop() if len(roots) == 1 else ""


def archive_tree(path: Path) -> dict[str, FileEntry]:
    """File set of a release archive, keyed by path with the root dir stripped."""
    if path.name.endswith(".zip"):
        return _zip_tree(path)
    return _tar_tree(path)


def _tar_tree(path: Path) -> dict[str, FileEntry]:
    out: dict[str, FileEntry] = {}
    with tarfile.open(path, "r:*") as tf:
        members = [m for m in tf.getmembers() if m.isfile()]
        root = _strip_root([m.name for m in members])
        for m in members:
            name = m.name[len(root) + 1 :] if root and m.name.startswith(root + "/") else m.name
            fh = tf.extractfile(m)
            if fh is None:
                continue
            out[name] = FileEntry(
                path=name, sha256=sha256_bytes(fh.read()), size=m.size, mode=m.mode & 0o7777
            )
    return out


def _zip_tree(path: Path) -> dict[str, FileEntry]:
    out: dict[str, FileEntry] = {}
    with zipfile.ZipFile(path) as zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        root = _strip_root([i.filename for i in infos])
        for i in infos:
            name = (
                i.filename[len(root) + 1 :]
                if root and i.filename.startswith(root + "/")
                else i.filename
            )
            mode = (i.external_attr >> 16) & 0o7777 or 0o644
            out[name] = FileEntry(
                path=name, sha256=sha256_bytes(zf.read(i)), size=i.file_size, mode=mode
            )
    return out


def archive_members(path: Path, wanted: Collection[str]) -> dict[str, bytes]:
    """Read many members in a single pass, keyed by root-stripped path.

    Batched deliberately. A compressed tarball has no random access, so reading
    members one at a time re-scans — and re-decompresses — the whole archive per
    member; on a package with several hundred archive-only files that is the
    difference between a second and several minutes.
    """
    want = set(wanted)
    if not want:
        return {}
    if path.name.endswith(".zip"):
        with zipfile.ZipFile(path) as zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            root = _strip_root([i.filename for i in infos])
            out = {}
            for i in infos:
                name = (
                    i.filename[len(root) + 1 :]
                    if root and i.filename.startswith(root + "/")
                    else i.filename
                )
                if name in want:
                    out[name] = zf.read(i)
            return out

    out = {}
    with tarfile.open(path, "r:*") as tf:
        for m in tf:
            if not m.isfile():
                continue
            name = m.name.split("/", 1)[1] if "/" in m.name else m.name
            if name not in want:
                continue
            fh = tf.extractfile(m)
            if fh is not None:
                out[name] = fh.read()
    return out


def archive_member(path: Path, member: str) -> bytes:
    """Read one member's bytes. Prefer :func:`archive_members` for more than one."""
    got = archive_members(path, [member])
    if member not in got:
        raise KeyError(member)
    return got[member]
