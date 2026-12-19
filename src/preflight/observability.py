"""Structured logging, Sentry error hooks, and basic scan/token metrics."""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable

_SENSITIVE_KEY_WORDS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "private_key",
    "dsn",
)
_SECRET_VALUE_RE = re.compile(
    r"(?:sk-(?:or-v1-|proj-)?[A-Za-z0-9_-]{12,}|gh[opusr]_[A-Za-z0-9_]{12,}|AIza[0-9A-Za-z_-]{16,}|Bearer\s+[A-Za-z0-9._-]{12,})"
)
_URL_CREDENTIAL_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s]+:)[^@\s]+(@)")

_LOG_FIELDS = (
    "job_id",
    "scan_id",
    "request_id",
    "method",
    "path",
    "status_code",
    "duration_ms",
    "duration_seconds",
    "tokens_used",
    "source_type",
    "isolation_mode",
    "status",
    "error_type",
    "client_ip",
)

_SENTRY_HOOKS: list[Callable[[BaseException, dict[str, Any]], None]] = []
_SENTRY_LOCK = threading.Lock()
_SENTRY_INITIALIZED = False
_PROCESS_START_TIME = time.monotonic()


def redact_sensitive_text(value: str) -> str:
    """Mask inline credential patterns and URL passwords before writing to logs or telemetry."""
    if not value:
        return value
    masked = _URL_CREDENTIAL_RE.sub(r"\1***REDACTED***\2", value)
    return _SECRET_VALUE_RE.sub("***REDACTED***", masked)


def redact_mapping(data: dict[str, Any]) -> dict[str, Any]:
    """Return a shallow-redacted copy of a context/log dictionary."""
    clean: dict[str, Any] = {}
    for k, v in data.items():
        low = str(k).lower()
        if any(word in low for word in _SENSITIVE_KEY_WORDS):
            clean[k] = "***REDACTED***"
        elif isinstance(v, dict):
            clean[k] = redact_mapping(v)
        elif isinstance(v, str):
            clean[k] = redact_sensitive_text(v)
        else:
            clean[k] = v
    return clean


class JsonLogFormatter(logging.Formatter):
    """Formats Python log records as single-line structured JSON with secret redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_sensitive_text(record.getMessage()),
        }
        for field in _LOG_FIELDS:
            val = getattr(record, field, None)
            if val is not None:
                payload[field] = redact_sensitive_text(val) if isinstance(val, str) else val
        if record.exc_info:
            payload["exception"] = redact_sensitive_text(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


class _SafeStreamHandler(logging.StreamHandler):
    def emit(self, record: logging.LogRecord) -> None:
        try:
            super().emit(record)
        except ValueError:
            pass


def configure_logging(level: str | None = None, fmt: str | None = None) -> None:
    """Configure root/preflight logger with structured JSON formatting by default."""
    resolved_level = (level or os.environ.get("PREFLIGHT_LOG_LEVEL", "INFO")).strip().upper()
    resolved_fmt = (fmt or os.environ.get("PREFLIGHT_LOG_FORMAT", "json")).strip().lower()

    logger = logging.getLogger("preflight")
    logger.setLevel(getattr(logging, resolved_level, logging.INFO))
    logger.propagate = False

    handler = _SafeStreamHandler()
    if resolved_fmt == "text":
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s"))
    else:
        handler.setFormatter(JsonLogFormatter())

    logger.handlers.clear()
    logger.addHandler(handler)


def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    if not logging.getLogger("preflight").handlers:
        configure_logging()
    return logger


def _sentry_before_send(event: dict[str, Any], hint: dict[str, Any]) -> dict[str, Any]:
    req = event.get("request")
    if isinstance(req, dict):
        if isinstance(req.get("headers"), dict):
            req["headers"] = redact_mapping(req["headers"])
        if isinstance(req.get("cookies"), dict):
            req["cookies"] = {k: "***REDACTED***" for k in req["cookies"]}
    extra = event.get("extra")
    if isinstance(extra, dict):
        event["extra"] = redact_mapping(extra)
    return event


def init_sentry(dsn: str | None = None, environment: str | None = None) -> bool:
    """Initialize Sentry SDK if SENTRY_DSN is configured and sentry-sdk is installed."""
    global _SENTRY_INITIALIZED
    resolved_dsn = (dsn if dsn is not None else os.environ.get("SENTRY_DSN", "")).strip()
    if not resolved_dsn:
        return False

    try:
        import sentry_sdk
    except ImportError:
        get_logger("preflight.observability").warning("SENTRY_DSN is set but sentry-sdk is not installed.")
        return False

    env_name = (environment or os.environ.get("SENTRY_ENVIRONMENT", os.environ.get("PREFLIGHT_ENV", "production"))).strip()
    try:
        traces_rate = float(os.environ.get("SENTRY_TRACES_SAMPLE_RATE", "0.1"))
    except ValueError:
        traces_rate = 0.1

    integrations: list[Any] = []
    obs_logger = logging.getLogger("preflight.observability")
    try:
        from sentry_sdk.integrations.fastapi import FastApiIntegration

        integrations.append(FastApiIntegration())
    except Exception as exc:
        obs_logger.debug("Sentry FastAPI integration unavailable: %s", exc)

    sentry_sdk.init(
        dsn=resolved_dsn,
        environment=env_name,
        traces_sample_rate=max(0.0, min(traces_rate, 1.0)),
        send_default_pii=False,
        before_send=_sentry_before_send,
        integrations=integrations,
    )
    _SENTRY_INITIALIZED = True
    return True


def register_sentry_hook(hook: Callable[[BaseException, dict[str, Any]], None]) -> None:
    """Register an in-process error hook invoked alongside Sentry capture_exception."""
    with _SENTRY_LOCK:
        _SENTRY_HOOKS.append(hook)


def clear_sentry_hooks() -> None:
    with _SENTRY_LOCK:
        _SENTRY_HOOKS.clear()


def capture_exception(exc: BaseException, context: dict[str, Any] | None = None) -> None:
    """Report an exception to registered Sentry hooks and Sentry SDK (if active)."""
    safe_ctx = redact_mapping(context or {})
    with _SENTRY_LOCK:
        hooks = list(_SENTRY_HOOKS)
    obs_logger = logging.getLogger("preflight.observability")
    for hook in hooks:
        try:
            hook(exc, safe_ctx)
        except Exception as hook_exc:
            obs_logger.debug("Sentry hook failed: %s", hook_exc)

    if _SENTRY_INITIALIZED:
        try:
            import sentry_sdk

            with sentry_sdk.push_scope() as scope:
                for k, v in safe_ctx.items():
                    scope.set_extra(str(k), v)
                sentry_sdk.capture_exception(exc)
        except Exception as sentry_exc:
            obs_logger.debug("Sentry capture_exception failed: %s", sentry_exc)


def capture_message(message: str, level: str = "warning", context: dict[str, Any] | None = None) -> None:
    safe_msg = redact_sensitive_text(message)
    safe_ctx = redact_mapping(context or {})
    if _SENTRY_INITIALIZED:
        obs_logger = logging.getLogger("preflight.observability")
        try:
            import sentry_sdk

            with sentry_sdk.push_scope() as scope:
                for k, v in safe_ctx.items():
                    scope.set_extra(str(k), v)
                sentry_sdk.capture_message(safe_msg, level=level)
        except Exception as sentry_exc:
            obs_logger.debug("Sentry capture_message failed: %s", sentry_exc)


class MetricsRegistry:
    """Thread-safe basic counters and timing metrics for scans, failures, and LLM tokens."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.scans_started_total = 0
        self.scans_completed_total = 0
        self.scans_failed_total = 0
        self.scans_timed_out_total = 0
        self.scan_duration_seconds_sum = 0.0
        self.scan_duration_seconds_count = 0
        self.scan_duration_seconds_max = 0.0
        self.tokens_prompt_total = 0
        self.tokens_completion_total = 0
        self.tokens_used_total = 0
        self.http_requests_total = 0
        self.http_errors_total = 0

    def record_scan_started(self) -> None:
        with self._lock:
            self.scans_started_total += 1

    def record_scan_completed(self, duration_seconds: float, tokens_used: int = 0) -> None:
        dur = max(0.0, float(duration_seconds))
        tok = max(0, int(tokens_used))
        with self._lock:
            self.scans_completed_total += 1
            self.scan_duration_seconds_sum += dur
            self.scan_duration_seconds_count += 1
            if dur > self.scan_duration_seconds_max:
                self.scan_duration_seconds_max = dur
            self.tokens_used_total += tok

    def record_scan_failed(
        self,
        duration_seconds: float = 0.0,
        timed_out: bool = False,
        tokens_used: int = 0,
    ) -> None:
        dur = max(0.0, float(duration_seconds))
        tok = max(0, int(tokens_used))
        with self._lock:
            self.scans_failed_total += 1
            if timed_out:
                self.scans_timed_out_total += 1
            if dur > 0:
                self.scan_duration_seconds_sum += dur
                self.scan_duration_seconds_count += 1
                if dur > self.scan_duration_seconds_max:
                    self.scan_duration_seconds_max = dur
            self.tokens_used_total += tok

    def record_tokens(self, prompt_tokens: int = 0, completion_tokens: int = 0, total_tokens: int = 0) -> None:
        pt = max(0, int(prompt_tokens))
        ct = max(0, int(completion_tokens))
        tt = max(0, int(total_tokens)) or (pt + ct)
        with self._lock:
            self.tokens_prompt_total += pt
            self.tokens_completion_total += ct
            self.tokens_used_total += tt

    def record_http_request(self, status_code: int) -> None:
        with self._lock:
            self.http_requests_total += 1
            if status_code >= 500:
                self.http_errors_total += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            avg_dur = (
                round(self.scan_duration_seconds_sum / self.scan_duration_seconds_count, 3)
                if self.scan_duration_seconds_count
                else 0.0
            )
            return {
                "uptime_seconds": round(time.monotonic() - _PROCESS_START_TIME, 2),
                "scans_started_total": self.scans_started_total,
                "scans_completed_total": self.scans_completed_total,
                "scans_failed_total": self.scans_failed_total,
                "scans_timed_out_total": self.scans_timed_out_total,
                "scan_duration_seconds_sum": round(self.scan_duration_seconds_sum, 3),
                "scan_duration_seconds_count": self.scan_duration_seconds_count,
                "scan_duration_seconds_avg": avg_dur,
                "scan_duration_seconds_max": round(self.scan_duration_seconds_max, 3),
                "tokens_prompt_total": self.tokens_prompt_total,
                "tokens_completion_total": self.tokens_completion_total,
                "tokens_used_total": self.tokens_used_total,
                "http_requests_total": self.http_requests_total,
                "http_errors_total": self.http_errors_total,
            }

    def reset(self) -> None:
        with self._lock:
            self.scans_started_total = 0
            self.scans_completed_total = 0
            self.scans_failed_total = 0
            self.scans_timed_out_total = 0
            self.scan_duration_seconds_sum = 0.0
            self.scan_duration_seconds_count = 0
            self.scan_duration_seconds_max = 0.0
            self.tokens_prompt_total = 0
            self.tokens_completion_total = 0
            self.tokens_used_total = 0
            self.http_requests_total = 0
            self.http_errors_total = 0


METRICS = MetricsRegistry()


def format_prometheus_metrics(snap: dict[str, Any]) -> str:
    """Format a metrics snapshot dictionary as Prometheus exposition text."""
    lines = [
        "# HELP preflight_uptime_seconds Process uptime in seconds",
        "# TYPE preflight_uptime_seconds gauge",
        f"preflight_uptime_seconds {snap.get('uptime_seconds', 0)}",
        "# HELP preflight_scans_completed_total Total completed scans",
        "# TYPE preflight_scans_completed_total counter",
        f"preflight_scans_completed_total {snap.get('scans_completed_total', 0)}",
        "# HELP preflight_scans_failed_total Total failed scans",
        "# TYPE preflight_scans_failed_total counter",
        f"preflight_scans_failed_total {snap.get('scans_failed_total', 0)}",
        "# HELP preflight_scans_timed_out_total Total timed out scans",
        "# TYPE preflight_scans_timed_out_total counter",
        f"preflight_scans_timed_out_total {snap.get('scans_timed_out_total', 0)}",
        "# HELP preflight_scan_duration_seconds_sum Total scan execution duration in seconds",
        "# TYPE preflight_scan_duration_seconds_sum counter",
        f"preflight_scan_duration_seconds_sum {snap.get('scan_duration_seconds_sum', 0)}",
        "# HELP preflight_scan_duration_seconds_count Number of measured scans",
        "# TYPE preflight_scan_duration_seconds_count counter",
        f"preflight_scan_duration_seconds_count {snap.get('scan_duration_seconds_count', 0)}",
        "# HELP preflight_scan_duration_seconds_avg Average scan duration in seconds",
        "# TYPE preflight_scan_duration_seconds_avg gauge",
        f"preflight_scan_duration_seconds_avg {snap.get('scan_duration_seconds_avg', 0)}",
        "# HELP preflight_tokens_used_total Total LLM tokens consumed across scans and Q&A",
        "# TYPE preflight_tokens_used_total counter",
        f"preflight_tokens_used_total {snap.get('tokens_used_total', 0)}",
        "# HELP preflight_http_requests_total Total HTTP API requests",
        "# TYPE preflight_http_requests_total counter",
        f"preflight_http_requests_total {snap.get('http_requests_total', 0)}",
        "# HELP preflight_http_errors_total Total HTTP 5xx responses",
        "# TYPE preflight_http_errors_total counter",
        f"preflight_http_errors_total {snap.get('http_errors_total', 0)}",
    ]
    return "\n".join(lines) + "\n"


class TokenUsageTracker:
    """Lightweight LangChain-compatible callback/extractor for LLM token usage."""

    def __init__(self) -> None:
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.total_tokens = 0

    def add(self, prompt_tokens: int = 0, completion_tokens: int = 0, total_tokens: int = 0) -> None:
        pt = max(0, int(prompt_tokens or 0))
        ct = max(0, int(completion_tokens or 0))
        tt = max(0, int(total_tokens or 0)) or (pt + ct)
        self.prompt_tokens += pt
        self.completion_tokens += ct
        self.total_tokens += tt

    def record_from_message(self, msg: Any) -> None:
        if msg is None:
            return
        usage = getattr(msg, "usage_metadata", None)
        if isinstance(usage, dict):
            self.add(
                usage.get("input_tokens") or usage.get("prompt_tokens") or 0,
                usage.get("output_tokens") or usage.get("completion_tokens") or 0,
                usage.get("total_tokens") or 0,
            )
            return
        resp_meta = getattr(msg, "response_metadata", None)
        if isinstance(resp_meta, dict):
            tok = resp_meta.get("token_usage") or resp_meta.get("usage") or {}
            if isinstance(tok, dict):
                self.add(
                    tok.get("prompt_tokens") or tok.get("input_tokens") or 0,
                    tok.get("completion_tokens") or tok.get("output_tokens") or 0,
                    tok.get("total_tokens") or 0,
                )

    def as_langchain_callback(self) -> Any:
        """Return a LangChain BaseCallbackHandler bound to this tracker."""
        from langchain_core.callbacks import BaseCallbackHandler

        parent = self

        class _TrackerCallback(BaseCallbackHandler):
            def on_llm_end(self, response: Any, **kwargs: Any) -> None:
                llm_out = getattr(response, "llm_output", None)
                if isinstance(llm_out, dict):
                    tok = llm_out.get("token_usage") or llm_out.get("usage") or {}
                    if isinstance(tok, dict) and tok:
                        parent.add(
                            tok.get("prompt_tokens") or tok.get("input_tokens") or 0,
                            tok.get("completion_tokens") or tok.get("output_tokens") or 0,
                            tok.get("total_tokens") or 0,
                        )
                        return
                generations = getattr(response, "generations", None) or []
                for gen_list in generations:
                    for gen in gen_list:
                        msg = getattr(gen, "message", None)
                        if msg is not None:
                            parent.record_from_message(msg)

        return _TrackerCallback()
