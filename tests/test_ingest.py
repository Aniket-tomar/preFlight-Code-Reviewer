"""Tests for safe ingestion and zip-slip protection."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from preflight.ingest import IngestError, ingest_target


def test_zip_ingestion_and_filtering(tmp_path: Path) -> None:
    zpath = tmp_path / "sample.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("myproj/app.py", "print('hello')\n")
        zf.writestr("myproj/.gitignore", "ignored_dir/\n")
        zf.writestr("myproj/ignored_dir/secret.py", "x = 1\n")
        zf.writestr("myproj/node_modules/pkg/index.js", "module.exports = {}\n")

    with ingest_target(str(zpath)) as ws:
        rels = sorted(f.relative_to(ws.root).as_posix() for f in ws.files)
        assert "app.py" in rels
        assert "ignored_dir/secret.py" not in rels
        assert "node_modules/pkg/index.js" not in rels


def test_zip_slip_traversal_blocked(tmp_path: Path) -> None:
    zpath = tmp_path / "evil.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("../../evil.txt", "pwned")

    with pytest.raises(IngestError, match="path traversal"):
        with ingest_target(str(zpath)):
            pass
