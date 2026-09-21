"""Offline test scaffolding.

No test touches the network or the real cache. Repositories and archives are built
on the fly from the pinned fixtures so the whole suite stays small.
"""

from __future__ import annotations

import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest

from osschain.analyze.provenance import M4Corpus

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def isolated_data(tmp_path, monkeypatch):
    """Point every path helper at a throwaway directory."""
    monkeypatch.setenv("OSSCHAIN_DATA", str(tmp_path / "data"))
    return tmp_path / "data"


@pytest.fixture
def corpus() -> M4Corpus:
    return M4Corpus.load(FIXTURES / "m4_corpus_min.json", FIXTURES / "m4_lines_min.json.gz")


#: The convention malware researchers use for shipping samples in an archive.
#: ZipCrypto is trivially breakable and is not meant as security - it exists so
#: that signature scanners on code-hosting platforms do not match the bytes of a
#: file the repository is obliged to contain in order to test against it.
SAMPLE_PASSWORD = b"infected"


@pytest.fixture
def backdoored_macro() -> bytes:
    """m4/build-to-host.m4 exactly as shipped in the xz 5.6.1 release tarball.

    Inert on its own: the macro locates its payload by grepping the source tree
    for a file matching a marker that exists only in the xz test corpus, which is
    not distributed here. Nothing is executed at any point - the tests read the
    bytes and attribute them.
    """
    with zipfile.ZipFile(FIXTURES / "backdoor-sample.zip") as archive:
        archive.setpassword(SAMPLE_PASSWORD)
        return archive.read("build-to-host.m4.backdoored")


@pytest.fixture
def gnulib_macro() -> bytes:
    """The same macro as gnulib publishes it."""
    return (FIXTURES / "build-to-host.m4.gnulib").read_bytes()


def make_repo(root: Path, files: dict[str, bytes], tag: str = "v1.0") -> Path:
    """A real git repository — the collectors shell out to git, so a fake will not do."""
    work = root / "work"
    work.mkdir(parents=True)
    for rel, data in files.items():
        p = work / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    env = {
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "PATH": "/usr/bin:/bin",
    }
    run = lambda *a: subprocess.run(  # noqa: E731
        ["git", "-C", str(work), *a], check=True, capture_output=True, env=env
    )
    run("init", "-q", "-b", "main")
    run("add", "-A")
    run("commit", "-qm", "release")
    run("tag", tag)
    return work


def make_archive(path: Path, files: dict[str, bytes], root: str = "pkg-1.0") -> Path:
    """A release tarball with the usual single leading directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tf:
        for rel, data in files.items():
            info = tarfile.TarInfo(f"{root}/{rel}")
            info.size = len(data)
            info.mode = 0o644
            import io

            tf.addfile(info, io.BytesIO(data))
    return path
