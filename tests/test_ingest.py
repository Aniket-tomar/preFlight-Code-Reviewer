"""Tests for safe ingestion and zip-slip protection."""

from __future__ import annotations

import base64
import zipfile
from pathlib import Path
from typing import Any

import pytest

from preflight.ingest import IngestError, _safe_clone_github, ingest_target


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


def test_safe_clone_github_uses_basic_x_access_token_and_disables_gcm(
    tmp_path: Path, monkeypatch: Any
) -> None:
    captured: dict[str, Any] = {}

    def fake_run(cmd: list[str], **kwargs: Any) -> Any:
        captured["cmd"] = cmd
        captured["env"] = kwargs["env"]
        return None

    monkeypatch.setattr("preflight.ingest.subprocess.run", fake_run)
    _safe_clone_github("https://github.com/octocat/hello-world", tmp_path / "dest", github_token="gho_secret_123")

    env = captured["env"]
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GCM_INTERACTIVE"] == "never"
    assert env["GIT_CONFIG_KEY_0"] == "credential.helper"
    assert env["GIT_CONFIG_VALUE_0"] == ""
    assert env["GIT_CONFIG_KEY_1"] == "http.https://github.com/.extraheader"
    expected_b64 = base64.b64encode(b"x-access-token:gho_secret_123").decode("ascii")
    assert env["GIT_CONFIG_VALUE_1"] == f"AUTHORIZATION: basic {expected_b64}"
    assert "gho_secret_123" not in " ".join(captured["cmd"])
