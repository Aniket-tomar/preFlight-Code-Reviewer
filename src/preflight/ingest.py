"""Safe target ingestion for local folders, ZIP archives, and GitHub URLs."""

from __future__ import annotations

import base64
import fnmatch
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from preflight.models import SourceType

DEFAULT_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "venv",
    ".venv",
    "env",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".next",
    ".nuxt",
    "dist",
    "build",
    "out",
    "target",
    "coverage",
    ".turbo",
    ".idea",
    ".vscode",
    "preflight-report",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".bmp",
    ".pdf", ".zip", ".tar", ".gz", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".pyc", ".pyo", ".whl",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp3", ".mp4", ".wav", ".avi", ".mov", ".webm",
    ".sqlite", ".db", ".sqlite3",
}

LOCKFILE_NAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "Cargo.lock",
    "Gemfile.lock",
    "composer.lock",
}

MAX_ZIP_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MB
MAX_ZIP_ENTRIES = 5000
MAX_ZIP_RATIO = 100


class IngestError(RuntimeError):
    """Raised when an input target cannot be safely ingested."""


@dataclass
class IngestedWorkspace:
    root: Path
    source_type: SourceType
    files: list[Path] = field(default_factory=list)
    all_relative_paths: list[str] = field(default_factory=list)
    skipped_files: int = 0


def detect_source_type(target: str) -> SourceType:
    if target.startswith(("https://github.com/", "http://github.com/", "git@github.com:")):
        return SourceType.GITHUB
    path = Path(target)
    if path.is_file() and path.suffix.lower() == ".zip":
        return SourceType.ZIP
    if path.is_dir():
        return SourceType.LOCAL
    raise IngestError(f"Unsupported or missing target: {target}")


def _load_gitignore_patterns(root: Path) -> list[str]:
    gitignore = root / ".gitignore"
    if not gitignore.is_file():
        return []
    patterns: list[str] = []
    try:
        for line in gitignore.read_text(encoding="utf-8", errors="ignore").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("!"):
                continue
            patterns.append(stripped.rstrip("/"))
    except OSError:
        pass
    return patterns


def _matches_gitignore(rel_posix: str, patterns: list[str]) -> bool:
    parts = rel_posix.split("/")
    for pat in patterns:
        clean = pat.lstrip("/")
        if "/" in clean:
            if fnmatch.fnmatch(rel_posix, clean) or rel_posix.startswith(clean + "/"):
                return True
        else:
            if any(fnmatch.fnmatch(part, clean) for part in parts):
                return True
    return False


def _is_binary_file(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    try:
        with path.open("rb") as fh:
            chunk = fh.read(2048)
        return b"\x00" in chunk
    except OSError:
        return True


def _safe_extract_zip(zip_path: Path, dest_dir: Path) -> None:
    if not zipfile.is_zipfile(zip_path):
        raise IngestError(f"Not a valid zip archive: {zip_path}")

    dest_resolved = dest_dir.resolve()
    total_uncompressed = 0
    chunk_size = 65_536

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            raise IngestError(f"Zip archive exceeds max entry count ({MAX_ZIP_ENTRIES}).")

        for info in infos:
            if "\x00" in info.filename or info.filename.startswith(("/", "\\")) or ":" in info.filename.split("/")[0]:
                raise IngestError(f"Unsafe path inside zip archive: {info.filename}")

            # Guard against symlinks in zip external_attr (POSIX S_IFLNK = 0o120000)
            is_symlink = ((info.external_attr >> 16) & 0o170000) == 0o120000
            if is_symlink:
                raise IngestError(f"Unsafe symlink inside zip archive: {info.filename}")

            if info.file_size > MAX_ZIP_UNCOMPRESSED_BYTES:
                raise IngestError("Zip archive exceeds maximum uncompressed size (100 MB).")

            if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_ZIP_RATIO:
                if info.file_size > 1_000_000:
                    raise IngestError(f"Suspicious compression ratio (zip bomb check): {info.filename}")

            target_path = (dest_resolved / info.filename).resolve()
            if target_path != dest_resolved and dest_resolved not in target_path.parents:
                raise IngestError(f"Unsafe path traversal inside zip archive: {info.filename}")

            if info.is_dir():
                target_path.mkdir(parents=True, exist_ok=True)
                continue

            target_path.parent.mkdir(parents=True, exist_ok=True)
            written_entry_bytes = 0
            with zf.open(info, "r") as src, target_path.open("wb") as dst:
                while True:
                    chunk = src.read(chunk_size)
                    if not chunk:
                        break
                    written_entry_bytes += len(chunk)
                    total_uncompressed += len(chunk)
                    if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
                        raise IngestError("Zip archive exceeds maximum uncompressed size (100 MB).")
                    if info.compress_size > 0 and written_entry_bytes > 1_000_000 and (written_entry_bytes / info.compress_size) > MAX_ZIP_RATIO:
                        raise IngestError(f"Suspicious compression ratio (zip bomb check): {info.filename}")
                    dst.write(chunk)

    # Unwrap single top-level directory if zip was created by GitHub/Finder
    children = [p for p in dest_resolved.iterdir() if p.name != "__MACOSX"]
    if len(children) == 1 and children[0].is_dir():
        inner = children[0]
        for item in inner.iterdir():
            shutil.move(str(item), str(dest_resolved / item.name))
        inner.rmdir()


def _safe_clone_github(url: str, dest_dir: Path, github_token: str = "") -> None:
    # Validate strict GitHub URL shape
    if not re.match(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(\.git)?/?$", url):
        raise IngestError(f"Only standard https://github.com/<owner>/<repo> URLs are supported: {url}")

    clone_url = url.rstrip("/")
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GCM_INTERACTIVE"] = "never"

    token = (github_token or os.environ.get("GITHUB_TOKEN", "")).strip()
    if token:
        # GitHub Smart HTTP requires HTTP Basic `x-access-token:<token>`, not `Bearer`.
        # Pass via GIT_CONFIG_COUNT / env so the token never appears in process args or logs.
        b64 = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
        env["GIT_CONFIG_COUNT"] = "2"
        env["GIT_CONFIG_KEY_0"] = "credential.helper"
        env["GIT_CONFIG_VALUE_0"] = ""
        env["GIT_CONFIG_KEY_1"] = "http.https://github.com/.extraheader"
        env["GIT_CONFIG_VALUE_1"] = f"AUTHORIZATION: basic {b64}"
    else:
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "credential.helper"
        env["GIT_CONFIG_VALUE_0"] = ""

    try:
        subprocess.run(
            ["git", "-c", "credential.helper=", "clone", "--depth", "1", "--single-branch", clone_url, str(dest_dir)],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=True,
        )
    except subprocess.TimeoutExpired as exc:
        raise IngestError(f"Timed out cloning repository: {url}") from exc
    except subprocess.CalledProcessError as exc:
        stderr = (exc.stderr or "").strip()
        raise IngestError(f"Failed to clone {url}: {stderr}") from exc


def collect_files(
    root: Path,
    max_files: int = 500,
    max_file_bytes: int = 512_000,
) -> tuple[list[Path], list[str], int]:
    root_resolved = root.resolve()
    gitignore_patterns = _load_gitignore_patterns(root_resolved)
    kept: list[Path] = []
    all_rel_paths: list[str] = []
    skipped = 0

    for current_dir, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        current_path = Path(current_dir)
        # Prune skipped directories in-place
        pruned_dirs: list[str] = []
        for d in sorted(dirnames):
            full_d = current_path / d
            if full_d.is_symlink() or d in DEFAULT_SKIP_DIRS:
                continue
            rel_d = full_d.relative_to(root_resolved).as_posix()
            if _matches_gitignore(rel_d, gitignore_patterns):
                continue
            pruned_dirs.append(d)
        dirnames[:] = pruned_dirs

        for fname in sorted(filenames):
            fpath = current_path / fname
            if fpath.is_symlink():
                skipped += 1
                continue
            rel = fpath.relative_to(root_resolved).as_posix()
            all_rel_paths.append(rel)

            # Never skip .env files from all_rel_paths, and inspect small .env files if not gitignored?
            # Actually we want to detect committed .env files in production_signals even if ignored/skipped,
            # and keep code files up to max_files.
            if fname in LOCKFILE_NAMES:
                skipped += 1
                continue
            if fname != ".env" and not fname.startswith(".env.") and _matches_gitignore(rel, gitignore_patterns):
                skipped += 1
                continue
            if _is_binary_file(fpath):
                skipped += 1
                continue
            try:
                if fpath.stat().st_size > max_file_bytes:
                    skipped += 1
                    continue
            except OSError:
                skipped += 1
                continue

            if len(kept) >= max_files:
                skipped += 1
                continue
            kept.append(fpath)

    return kept, all_rel_paths, skipped


@contextmanager
def ingest_target(
    target: str,
    max_files: int = 500,
    max_file_bytes: int = 512_000,
    github_token: str = "",
) -> Iterator[IngestedWorkspace]:
    """Ingest a local directory, zip archive, or GitHub URL safely without executing code."""
    source_type = detect_source_type(target)
    temp_dir: Path | None = None

    try:
        if source_type == SourceType.LOCAL:
            root = Path(target).resolve()
        else:
            temp_dir = Path(tempfile.mkdtemp(prefix="preflight_"))
            root = temp_dir
            if source_type == SourceType.ZIP:
                _safe_extract_zip(Path(target).resolve(), root)
            elif source_type == SourceType.GITHUB:
                _safe_clone_github(target, root, github_token=github_token)

        files, all_rel_paths, skipped = collect_files(
            root, max_files=max_files, max_file_bytes=max_file_bytes
        )
        yield IngestedWorkspace(
            root=root,
            source_type=source_type,
            files=files,
            all_relative_paths=all_rel_paths,
            skipped_files=skipped,
        )
    finally:
        if temp_dir and temp_dir.exists():
            shutil.rmtree(temp_dir, ignore_errors=True)
