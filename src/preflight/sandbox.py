"""Worker isolation: locked-down subprocess / short-lived container scan execution with timeouts and child-process cleanup."""

from __future__ import annotations

import builtins
import io
import ipaddress
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlparse

from pydantic import BaseModel

from preflight.models import ScanConfig
from preflight.observability import get_logger

logger = get_logger("preflight.sandbox")

DEFAULT_SCAN_TIMEOUT_SECONDS = 300.0
DEFAULT_SCAN_CPU_SECONDS = 180
DEFAULT_SCAN_MEMORY_MB = 1024
DEFAULT_SCAN_FSIZE_MB = 128

DEFAULT_LLM_HOSTS = {
    "generativelanguage.googleapis.com",
    "api.openai.com",
    "openrouter.ai",
    "api.anthropic.com",
}

_SAFE_BASE_ENV_KEYS = (
    "PATH",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "PYTHONPATH",
)


class ScanTimeoutError(TimeoutError):
    """Raised when a scan exceeds the global timeout budget."""


class SandboxNetworkError(PermissionError):
    """Raised when sandboxed code attempts an outbound connection to a disallowed host."""


class SandboxScanRequest(BaseModel):
    job_id: str
    target: str
    context_text: str = ""
    live_url: str = ""
    verify_token: str = ""
    allow_localhost: bool = False
    llm_provider: str = "auto"
    llm_model: str = ""
    llm_api_key: str = ""
    github_token: str = ""
    run_external_tools: bool = True
    deep_review: bool = True
    max_files: int = 500
    max_file_bytes: int = 512_000
    report_dir: str
    live_only: bool = False
    timeout_seconds: float | None = None

    def to_scan_config(self) -> ScanConfig:
        return ScanConfig(
            target=self.target,
            context_text=self.context_text,
            live_url=self.live_url,
            verify_token=self.verify_token,
            allow_localhost=self.allow_localhost,
            llm_provider=self.llm_provider,  # type: ignore[arg-type]
            llm_model=self.llm_model,
            llm_api_key=self.llm_api_key,
            github_token=self.github_token,
            run_external_tools=self.run_external_tools,
            deep_review=self.deep_review,
            max_files=self.max_files,
            max_file_bytes=self.max_file_bytes,
            timeout_seconds=self.timeout_seconds,
        )


class SandboxScanResult(BaseModel):
    overall_score: int
    verdict: str
    report_dir: str
    duration_seconds: float = 0.0
    tokens_used: int = 0
    llm_used: str = "none"


def configured_scan_timeout() -> float:
    raw = os.environ.get("PREFLIGHT_SCAN_TIMEOUT_SECONDS", "").strip()
    if raw:
        try:
            return max(1.0, float(raw))
        except ValueError:
            pass
    return DEFAULT_SCAN_TIMEOUT_SECONDS


def configured_isolation_mode() -> str:
    raw = os.environ.get("PREFLIGHT_WORKER_ISOLATION", "auto").strip().lower()
    if raw in {"container", "subprocess", "inprocess"}:
        return raw
    if os.environ.get("PREFLIGHT_SANDBOX_IMAGE", "").strip() and shutil.which("docker"):
        return "container"
    return "subprocess"


def configured_egress_mode() -> str:
    raw = os.environ.get("PREFLIGHT_SANDBOX_EGRESS_MODE", "llm-only").strip().lower()
    return raw if raw in {"llm-only", "unrestricted"} else "llm-only"


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(1, int(raw))
    except ValueError:
        return default


def allowed_llm_hosts() -> set[str]:
    hosts = set(DEFAULT_LLM_HOSTS)
    for env_name in ("OPENROUTER_BASE_URL", "OPENAI_BASE_URL", "OLLAMA_HOST"):
        val = os.environ.get(env_name, "").strip()
        if val:
            host = (urlparse(val).hostname or "").lower()
            if host:
                hosts.add(host)
    extra = os.environ.get("PREFLIGHT_ALLOWED_EGRESS_HOSTS", "").strip()
    for item in extra.split(","):
        cleaned = item.strip().lower()
        if cleaned:
            hosts.add(cleaned)
    return hosts


def kill_process_tree(pid: int) -> None:
    """Terminate a child process and its entire descendant process group/tree."""
    if pid <= 0:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                capture_output=True,
                timeout=5,
                check=False,
            )
        except Exception as exc:
            logger.debug("taskkill failed for PID %s: %s", pid, exc)
        return
    try:
        pgid = os.getpgid(pid)
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def run_subprocess_with_group_kill(
    cmd: list[str],
    *,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 90.0,
) -> subprocess.CompletedProcess[str]:
    """Run an external tool in a new process group and kill the whole tree on timeout."""
    popen_kwargs: dict[str, Any] = {
        "cwd": cwd,
        "env": env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "ignore",
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **popen_kwargs)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        return subprocess.CompletedProcess(cmd, proc.returncode, stdout=stdout, stderr=stderr)
    except subprocess.TimeoutExpired:
        kill_process_tree(proc.pid)
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.communicate(timeout=2)
        except Exception as exc:
            logger.debug("Timeout draining killed subprocess %s: %s", proc.pid, exc)
        raise


def build_sandbox_env(
    scan_tmp_dir: Path,
    llm_provider: str = "auto",
    has_explicit_llm_key: bool = False,
) -> dict[str, str]:
    """Build a minimal environment for isolated scan workers (strips app/DB/auth/billing secrets)."""
    env: dict[str, str] = {}
    for key in _SAFE_BASE_ENV_KEYS:
        val = os.environ.get(key)
        if val:
            env[key] = val

    tmp_str = str(scan_tmp_dir.resolve())
    env["TMPDIR"] = tmp_str
    env["TEMP"] = tmp_str
    env["TMP"] = tmp_str
    env["HOME"] = tmp_str
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PREFLIGHT_SANDBOX_ACTIVE"] = "1"
    env["PREFLIGHT_SANDBOX_TMPDIR"] = tmp_str
    env["PREFLIGHT_SANDBOX_EGRESS_MODE"] = configured_egress_mode()
    env["PREFLIGHT_LOG_FORMAT"] = os.environ.get("PREFLIGHT_LOG_FORMAT", "json")
    env["PREFLIGHT_LOG_LEVEL"] = os.environ.get("PREFLIGHT_LOG_LEVEL", "INFO")

    for lim_key in ("PREFLIGHT_SCAN_CPU_SECONDS", "PREFLIGHT_SCAN_MEMORY_MB", "PREFLIGHT_SCAN_FSIZE_MB", "PREFLIGHT_ALLOWED_EGRESS_HOSTS"):
        if os.environ.get(lim_key):
            env[lim_key] = os.environ[lim_key]

    # Pass ONLY the LLM provider credentials needed (never DB, JWT, Fernet, Stripe, Razorpay, Sentry, Admin keys)
    prov = llm_provider.lower().strip()
    if prov != "none" and not has_explicit_llm_key:
        provider_env_map = {
            "gemini": ("GEMINI_API_KEY",),
            "openrouter": ("OPENROUTER_API_KEY", "OPENROUTER_BASE_URL"),
            "openai": ("OPENAI_API_KEY", "OPENAI_BASE_URL"),
            "ollama": ("OLLAMA_HOST",),
            "auto": (
                "GEMINI_API_KEY",
                "OPENROUTER_API_KEY",
                "OPENROUTER_BASE_URL",
                "OPENAI_API_KEY",
                "OPENAI_BASE_URL",
                "OLLAMA_HOST",
            ),
        }
        for key in provider_env_map.get(prov, ()):
            val = os.environ.get(key, "").strip()
            if val:
                env[key] = val
    elif prov != "none":
        for key in ("OPENROUTER_BASE_URL", "OPENAI_BASE_URL", "OLLAMA_HOST"):
            val = os.environ.get(key, "").strip()
            if val:
                env[key] = val

    return env


class SandboxNetworkPolicy:
    """Thread-safe socket-level outbound allowlist restricting egress to LLM provider hosts."""

    def __init__(self, initial_hosts: set[str] | None = None) -> None:
        self._lock = threading.Lock()
        self._allowed_hosts: set[str] = {h.lower() for h in (initial_hosts or set()) if h}
        self._allowed_ips: set[str] = set()
        self._installed = False
        self._orig_create_connection: Any = None
        self._orig_socket_connect: Any = None

    def allow_hosts(self, hosts: set[str]) -> None:
        with self._lock:
            for h in hosts:
                if h:
                    self._allowed_hosts.add(h.lower())

    def set_hosts(self, hosts: set[str]) -> None:
        with self._lock:
            self._allowed_hosts = {h.lower() for h in hosts if h}
            self._allowed_ips.clear()

    def _is_host_allowed(self, host: str, port: int) -> bool:
        clean = host.strip().lower().strip("[]")
        if not clean:
            return False
        if port == 53:
            return True
        with self._lock:
            allowed_hosts = set(self._allowed_hosts)
            allowed_ips = set(self._allowed_ips)

        if clean in allowed_hosts or clean in allowed_ips:
            return True

        # Check if `clean` is an IP resolved from an allowed hostname
        try:
            ipaddress.ip_address(clean)
            is_ip = True
        except ValueError:
            is_ip = False

        if is_ip:
            for ah in allowed_hosts:
                try:
                    infos = socket.getaddrinfo(ah, None)
                    resolved = {info[4][0].lower() for info in infos if info[4]}
                    if clean in resolved:
                        with self._lock:
                            self._allowed_ips.update(resolved)
                        return True
                except OSError:
                    continue
        return False

    def install(self) -> None:
        if self._installed:
            return
        self._orig_create_connection = socket.create_connection
        self._orig_socket_connect = socket.socket.connect
        policy = self
        orig_create = self._orig_create_connection
        orig_connect = self._orig_socket_connect

        def guarded_create_connection(address: tuple[str, int], *args: Any, **kwargs: Any) -> socket.socket:
            host, port = address[0], int(address[1])
            if not policy._is_host_allowed(str(host), port):
                raise SandboxNetworkError(f"Outbound network blocked by sandbox policy: {host}:{port}")
            return orig_create(address, *args, **kwargs)

        def guarded_connect(sock_self: socket.socket, address: Any) -> Any:
            if sock_self.family in (socket.AF_INET, socket.AF_INET6) and isinstance(address, tuple) and len(address) >= 2:
                host, port = str(address[0]), int(address[1])
                if not policy._is_host_allowed(host, port):
                    raise SandboxNetworkError(f"Outbound network blocked by sandbox policy: {host}:{port}")
            return orig_connect(sock_self, address)

        socket.create_connection = guarded_create_connection  # type: ignore[assignment]
        socket.socket.connect = guarded_connect  # type: ignore[method-assign]
        self._installed = True

    def uninstall(self) -> None:
        if not self._installed:
            return
        socket.create_connection = self._orig_create_connection
        socket.socket.connect = self._orig_socket_connect  # type: ignore[method-assign]
        self._installed = False


@contextmanager
def enforce_fs_write_boundary(allowed_write_dirs: list[Path]) -> Iterator[None]:
    """Defense-in-depth write guard blocking file mutations outside temp & report directories."""
    resolved_dirs = [d.resolve() for d in allowed_write_dirs]
    orig_open = builtins.open
    orig_io_open = io.open
    orig_os_open = os.open

    def _is_write_allowed(target: Any) -> bool:
        try:
            p = Path(os.fspath(target)).resolve()
        except Exception:
            return True
        return any(p == d or d in p.parents for d in resolved_dirs)

    def guarded_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if any(ch in mode for ch in ("w", "a", "x", "+")) and not isinstance(file, int):
            if not _is_write_allowed(file):
                raise PermissionError(f"Read-only sandbox filesystem blocked write to: {file}")
        return orig_io_open(file, mode, *args, **kwargs)

    def guarded_os_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
        if flags & write_flags:
            if not _is_write_allowed(path):
                raise PermissionError(f"Read-only sandbox filesystem blocked write to: {path}")
        return orig_os_open(path, flags, *args, **kwargs)

    builtins.open = guarded_open  # type: ignore[assignment]
    io.open = guarded_open  # type: ignore[assignment]
    os.open = guarded_os_open  # type: ignore[assignment]
    try:
        yield
    finally:
        builtins.open = orig_open
        io.open = orig_io_open
        os.open = orig_os_open


def _apply_posix_rlimits() -> None:
    if os.name == "nt":
        return
    try:
        import resource
    except ImportError:
        return

    cpu_s = _int_env("PREFLIGHT_SCAN_CPU_SECONDS", DEFAULT_SCAN_CPU_SECONDS)
    mem_bytes = _int_env("PREFLIGHT_SCAN_MEMORY_MB", DEFAULT_SCAN_MEMORY_MB) * 1024 * 1024
    fsize_bytes = _int_env("PREFLIGHT_SCAN_FSIZE_MB", DEFAULT_SCAN_FSIZE_MB) * 1024 * 1024

    for lim_name, target in (
        ("RLIMIT_CPU", cpu_s),
        ("RLIMIT_AS", mem_bytes),
        ("RLIMIT_FSIZE", fsize_bytes),
    ):
        lim = getattr(resource, lim_name, None)
        if lim is None:
            continue
        try:
            soft, hard = resource.getrlimit(lim)
            if hard != resource.RLIM_INFINITY:
                target = min(target, hard)
            resource.setrlimit(lim, (target, hard if hard != resource.RLIM_INFINITY else target))
        except (ValueError, OSError):
            pass


def _drop_privileges_if_root() -> None:
    if os.name == "nt":
        return
    if os.geteuid() != 0:
        return
    uid_raw = os.environ.get("PREFLIGHT_SANDBOX_UID", "").strip()
    gid_raw = os.environ.get("PREFLIGHT_SANDBOX_GID", "").strip()
    try:
        import pwd

        if uid_raw and gid_raw:
            uid, gid = int(uid_raw), int(gid_raw)
        else:
            pw = pwd.getpwnam("nobody")
            uid, gid = pw.pw_uid, pw.pw_gid
        os.setgid(gid)
        os.setuid(uid)
    except Exception as exc:
        logger.debug("Skipping privilege drop in sandbox child: %s", exc)


def _execute_request_direct(req: SandboxScanRequest) -> SandboxScanResult:
    from preflight.pipeline import run_live_only, run_scan
    from preflight.report import write_report_bundle

    report_dir = Path(req.report_dir)
    config = req.to_scan_config()
    if req.live_only:
        report = run_live_only(
            config.live_url,
            verify_token=config.verify_token,
            allow_localhost=config.allow_localhost,
        )
    else:
        report = run_scan(config)
    write_report_bundle(report, report_dir)
    return SandboxScanResult(
        overall_score=report.overall_score,
        verdict=report.verdict.value,
        report_dir=str(report_dir),
        duration_seconds=report.duration_seconds,
        tokens_used=report.tokens_used,
        llm_used=report.llm_used,
    )


def _run_in_subprocess(req: SandboxScanRequest, timeout_seconds: float) -> SandboxScanResult:
    scan_tmp_dir = Path(tempfile.mkdtemp(prefix="preflight_sandbox_"))
    env = build_sandbox_env(
        scan_tmp_dir,
        llm_provider=req.llm_provider,
        has_explicit_llm_key=bool(req.llm_api_key.strip()),
    )
    cmd = [sys.executable, "-m", "preflight.sandbox", "--run"]
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "ignore",
        "cwd": str(scan_tmp_dir),
        "env": env,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **popen_kwargs)
    try:
        stdout, stderr = proc.communicate(input=req.model_dump_json(), timeout=timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        kill_process_tree(proc.pid)
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.communicate(timeout=2)
        except Exception as comm_exc:
            logger.debug("Timeout draining timed-out sandbox child %s: %s", proc.pid, comm_exc)
        raise ScanTimeoutError(f"Scan timed out after {timeout_seconds:.0f}s") from exc
    finally:
        shutil.rmtree(scan_tmp_dir, ignore_errors=True)

    if proc.returncode != 0:
        err_msg = (stderr or stdout or "").strip().splitlines()[-1:] or ["Isolated scan worker failed"]
        raise RuntimeError(err_msg[0][:500])

    last_line = stdout.strip().splitlines()[-1]
    return SandboxScanResult.model_validate_json(last_line)


def _run_in_container(req: SandboxScanRequest, timeout_seconds: float) -> SandboxScanResult:
    image = os.environ.get("PREFLIGHT_SANDBOX_IMAGE", "").strip()
    if not image:
        return _run_in_subprocess(req, timeout_seconds)

    report_dir = Path(req.report_dir).resolve()
    report_dir.mkdir(parents=True, exist_ok=True)
    container_name = f"preflight-scan-{req.job_id}"
    network = os.environ.get(
        "PREFLIGHT_SANDBOX_NETWORK",
        "none" if req.llm_provider.lower() == "none" and not req.live_url and not req.target.startswith("https://github.com/") else "bridge",
    )
    cpus = os.environ.get("PREFLIGHT_SANDBOX_CPUS", "1.0")
    memory = os.environ.get("PREFLIGHT_SANDBOX_MEMORY", "1024m")
    pids_limit = os.environ.get("PREFLIGHT_SANDBOX_PIDS", "64")

    container_req = req.model_copy(update={"report_dir": "/report"})
    if Path(req.target).exists():
        # Mount local/uploaded target read-only into /target
        target_host = Path(req.target).resolve()
        mounts = ["-v", f"{target_host}:/target:ro", "-v", f"{report_dir}:/report:rw"]
        container_req = container_req.model_copy(update={"target": "/target"})
    else:
        mounts = ["-v", f"{report_dir}:/report:rw"]

    cmd = [
        "docker", "run", "--rm", "-i",
        "--name", container_name,
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m",
        "--user", "10001:10001",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--cpus", cpus,
        "--memory", memory,
        "--pids-limit", pids_limit,
        "--network", network,
        "-e", "TMPDIR=/tmp",
        "-e", "PREFLIGHT_SANDBOX_ACTIVE=1",
        *mounts,
        image,
        "python", "-m", "preflight.sandbox", "--run",
    ]
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="ignore",
        start_new_session=(os.name != "nt"),
    )
    try:
        stdout, stderr = proc.communicate(input=container_req.model_dump_json(), timeout=timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        try:
            subprocess.run(["docker", "kill", container_name], capture_output=True, timeout=5, check=False)
        except Exception as kill_exc:
            logger.debug("docker kill skipped for %s: %s", container_name, kill_exc)
        kill_process_tree(proc.pid)
        raise ScanTimeoutError(f"Container scan timed out after {timeout_seconds:.0f}s") from exc

    if proc.returncode != 0:
        err_msg = (stderr or stdout or "").strip().splitlines()[-1:] or ["Container scan worker failed"]
        raise RuntimeError(err_msg[0][:500])

    res = SandboxScanResult.model_validate_json(stdout.strip().splitlines()[-1])
    return res.model_copy(update={"report_dir": str(report_dir)})


def run_scan_isolated(
    req: SandboxScanRequest,
    *,
    timeout_seconds: float | None = None,
    mode: str | None = None,
) -> SandboxScanResult:
    """Execute one scan with isolation, resource caps, and hard timeout + child kill."""
    timeout = timeout_seconds if timeout_seconds is not None else (req.timeout_seconds or configured_scan_timeout())
    chosen_mode = mode or configured_isolation_mode()
    req_with_timeout = req.model_copy(update={"timeout_seconds": timeout})

    if chosen_mode == "inprocess":
        return _execute_request_direct(req_with_timeout)
    if chosen_mode == "container":
        return _run_in_container(req_with_timeout, timeout)
    return _run_in_subprocess(req_with_timeout, timeout)


def _sandbox_child_main() -> int:
    """Entrypoint inside the isolated child process / short-lived container."""
    raw = sys.stdin.read()
    req = SandboxScanRequest.model_validate_json(raw)

    _drop_privileges_if_root()
    _apply_posix_rlimits()

    tmp_root = Path(os.environ.get("PREFLIGHT_SANDBOX_TMPDIR") or tempfile.gettempdir()).resolve()
    report_dir = Path(req.report_dir).resolve()
    report_dir.mkdir(parents=True, exist_ok=True)

    # Configure outbound network guard: allow only LLM hosts (plus GitHub during clone or live_url during live probe)
    net_policy: SandboxNetworkPolicy | None = None
    if configured_egress_mode() == "llm-only":
        hosts = allowed_llm_hosts()
        if req.target.startswith(("https://github.com/", "http://github.com/")):
            hosts.update({"github.com", "api.github.com", "codeload.github.com"})
        if req.live_url:
            lh = (urlparse(req.live_url).hostname or "").lower()
            if lh:
                hosts.add(lh)
        if req.live_only and req.target:
            th = (urlparse(req.target).hostname or "").lower()
            if th:
                hosts.add(th)
        net_policy = SandboxNetworkPolicy(hosts)
        net_policy.install()

    try:
        with enforce_fs_write_boundary([tmp_root, report_dir]):
            res = _execute_request_direct(req)
        sys.stdout.write(res.model_dump_json() + "\n")
        sys.stdout.flush()
        return 0
    finally:
        if net_policy is not None:
            net_policy.uninstall()


if __name__ == "__main__":
    if "--run" in sys.argv:
        raise SystemExit(_sandbox_child_main())
