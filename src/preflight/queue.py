"""Scan job execution & queue abstraction (local ThreadPool or optional Redis worker queue)."""

from __future__ import annotations

import base64
import os
import shutil
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel

from preflight.job_store import JobStore
from preflight.models import ScanConfig
from preflight.observability import (
    METRICS,
    capture_exception,
    configure_logging,
    get_logger,
    init_sentry,
    redact_sensitive_text,
)
from preflight.sandbox import (
    SandboxScanRequest,
    ScanTimeoutError,
    configured_isolation_mode,
    configured_scan_timeout,
    run_scan_isolated,
)

REDIS_QUEUE_KEY = "preflight:scan_queue"
logger = get_logger("preflight.queue")


class QueuedJobPayload(BaseModel):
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
    report_dir: str
    cleanup_upload: str = ""
    upload_key: str = ""
    demo_preset: str = ""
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
            timeout_seconds=self.timeout_seconds,
        )

    def to_sandbox_request(self) -> SandboxScanRequest:
        return SandboxScanRequest(
            job_id=self.job_id,
            target=self.target,
            context_text=self.context_text,
            live_url=self.live_url,
            verify_token=self.verify_token,
            allow_localhost=self.allow_localhost,
            llm_provider=self.llm_provider,
            llm_model=self.llm_model,
            llm_api_key=self.llm_api_key,
            github_token=self.github_token,
            run_external_tools=self.run_external_tools,
            deep_review=self.deep_review,
            max_files=self.max_files,
            report_dir=self.report_dir,
            live_only=self.live_only,
            timeout_seconds=self.timeout_seconds,
        )


def _pop_redis_upload(redis_client: object | None, upload_key: str, filename: str) -> tuple[Path, Path] | None:
    if redis_client is None or not upload_key:
        return None
    raw_b64 = redis_client.get(upload_key)  # type: ignore[attr-defined]
    redis_client.delete(upload_key)  # type: ignore[attr-defined]
    if not raw_b64:
        return None
    tmp_dir = Path(tempfile.mkdtemp(prefix="preflight_redis_upload_"))
    dest = tmp_dir / (Path(filename).name or "project.zip")
    dest.write_bytes(base64.b64decode(raw_b64))
    return tmp_dir, dest


def execute_scan_payload(
    store: JobStore,
    payload: QueuedJobPayload,
    redis_client: object | None = None,
) -> None:
    """Execute one scan job inside an isolated worker, update JobStore, and delete uploaded source code."""
    started = time.perf_counter()
    isolation_mode = configured_isolation_mode()
    timeout_s = payload.timeout_seconds if payload.timeout_seconds is not None else configured_scan_timeout()

    store.mark_running(payload.job_id)
    METRICS.record_scan_started()
    logger.info(
        "Worker starting scan job",
        extra={"job_id": payload.job_id, "isolation_mode": isolation_mode, "status": "running"},
    )

    cleanup_dir = Path(payload.cleanup_upload) if payload.cleanup_upload else None
    staged_tmp_dir: Path | None = None
    effective_payload = payload
    try:
        if payload.upload_key and not Path(payload.target).exists():
            popped = _pop_redis_upload(redis_client, payload.upload_key, payload.target)
            if popped is not None:
                staged_tmp_dir, staged_zip = popped
                effective_payload = payload.model_copy(update={"target": str(staged_zip)})
        elif payload.demo_preset and not Path(payload.target).exists():
            from preflight.samples import materialize_demo_repo

            staged_tmp_dir = Path(tempfile.mkdtemp(prefix="preflight_demo_"))
            demo_dir = materialize_demo_repo(payload.demo_preset, staged_tmp_dir)  # type: ignore[arg-type]
            effective_payload = payload.model_copy(update={"target": str(demo_dir)})

        res = run_scan_isolated(
            effective_payload.to_sandbox_request(),
            timeout_seconds=timeout_s,
            mode=isolation_mode,
        )
        store.save_artifacts_from_dir(payload.job_id, Path(res.report_dir))
        dur = res.duration_seconds or round(time.perf_counter() - started, 3)
        store.mark_done(
            payload.job_id,
            overall_score=res.overall_score,
            verdict=res.verdict,
            report_dir=res.report_dir,
            duration_seconds=dur,
            tokens_used=res.tokens_used,
        )
        METRICS.record_scan_completed(dur, tokens_used=res.tokens_used)
        logger.info(
            "Worker completed scan job",
            extra={
                "job_id": payload.job_id,
                "isolation_mode": isolation_mode,
                "duration_seconds": dur,
                "tokens_used": res.tokens_used,
                "status": "done",
            },
        )
    except ScanTimeoutError as exc:
        dur = round(time.perf_counter() - started, 3)
        METRICS.record_scan_failed(dur, timed_out=True)
        store.mark_failed(payload.job_id, str(exc), duration_seconds=dur)
        capture_exception(exc, {"job_id": payload.job_id, "error_type": "timeout", "duration_seconds": dur})
        logger.error(
            "Scan job timed out",
            extra={
                "job_id": payload.job_id,
                "isolation_mode": isolation_mode,
                "duration_seconds": dur,
                "status": "failed",
                "error_type": "ScanTimeoutError",
            },
        )
    except Exception as exc:  # pragma: no cover - defensive worker guard
        dur = round(time.perf_counter() - started, 3)
        METRICS.record_scan_failed(dur, timed_out=False)
        store.mark_failed(payload.job_id, str(exc), duration_seconds=dur)
        capture_exception(exc, {"job_id": payload.job_id, "error_type": type(exc).__name__, "duration_seconds": dur})
        logger.error(
            "Scan job failed",
            extra={
                "job_id": payload.job_id,
                "isolation_mode": isolation_mode,
                "duration_seconds": dur,
                "status": "failed",
                "error_type": type(exc).__name__,
            },
        )
    finally:
        if cleanup_dir and cleanup_dir.exists():
            shutil.rmtree(cleanup_dir, ignore_errors=True)
        if staged_tmp_dir and staged_tmp_dir.exists():
            shutil.rmtree(staged_tmp_dir, ignore_errors=True)


class ScanDispatcher(Protocol):
    mode: str

    def enqueue(self, payload: QueuedJobPayload) -> None: ...


class LocalThreadDispatcher:
    mode = "local-threadpool"

    def __init__(self, store: JobStore, max_workers: int = 2) -> None:
        self._store = store
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="preflight-worker")

    def enqueue(self, payload: QueuedJobPayload) -> None:
        self._executor.submit(execute_scan_payload, self._store, payload)

    def shutdown(self, wait: bool = True) -> None:
        self._executor.shutdown(wait=wait)


class RedisQueueDispatcher:
    mode = "redis"

    def __init__(self, redis_client: object, queue_key: str = REDIS_QUEUE_KEY) -> None:
        self._redis = redis_client
        self._queue_key = queue_key

    def enqueue(self, payload: QueuedJobPayload) -> None:
        self._redis.rpush(self._queue_key, payload.model_dump_json())  # type: ignore[attr-defined]

    def store_upload(self, upload_key: str, raw_bytes: bytes, ttl_seconds: int = 3600) -> None:
        encoded = base64.b64encode(raw_bytes).decode("ascii")
        if hasattr(self._redis, "setex"):
            self._redis.setex(upload_key, ttl_seconds, encoded)  # type: ignore[attr-defined]
        else:
            self._redis.set(upload_key, encoded)  # type: ignore[attr-defined]


def _build_redis_client(redis_url: str, *, socket_timeout_s: float = 20.0) -> object:
    """Create a Redis client configured with keepalive and BLPOP-safe timeouts."""
    import redis

    return redis.Redis.from_url(
        redis_url,
        decode_responses=True,
        socket_connect_timeout=5,
        socket_timeout=socket_timeout_s,
        socket_keepalive=True,
        health_check_interval=30,
        retry_on_timeout=True,
    )


def build_dispatcher(store: JobStore, redis_url: str | None = None) -> ScanDispatcher:
    url = (redis_url if redis_url is not None else os.environ.get("PREFLIGHT_REDIS_URL", "")).strip()
    if url:
        return RedisQueueDispatcher(_build_redis_client(url, socket_timeout_s=10.0))
    return LocalThreadDispatcher(store)


def run_worker_once(store: JobStore, redis_client: object, timeout_s: int = 1, queue_key: str = REDIS_QUEUE_KEY) -> bool:
    """Pop and process at most one job from Redis. Returns True if a job was processed."""
    item = redis_client.blpop(queue_key, timeout=timeout_s)  # type: ignore[attr-defined]
    if not item:
        return False
    _, raw_json = item
    payload = QueuedJobPayload.model_validate_json(raw_json)
    execute_scan_payload(store, payload, redis_client=redis_client)
    return True


def run_worker_loop(
    data_dir: Path,
    redis_url: str,
    *,
    poll_timeout_s: int = 5,
    retry_delay_s: float = 2.0,
    max_iterations: int | None = None,
    redis_client: object | None = None,
) -> None:
    """Run the Redis worker loop, recovering from transient Redis socket/timeout errors."""
    from preflight.retention import purge_expired_reports

    configure_logging()
    init_sentry()
    store = JobStore(data_dir / "jobs.db")
    client = redis_client or _build_redis_client(redis_url, socket_timeout_s=max(20.0, float(poll_timeout_s) + 15.0))

    try:
        retention_interval = max(60, int(os.environ.get("PREFLIGHT_RETENTION_INTERVAL_SECONDS", "3600")))
    except ValueError:
        retention_interval = 3600

    last_retention = 0.0
    iterations = 0
    while max_iterations is None or iterations < max_iterations:
        iterations += 1
        now = time.monotonic()
        if now - last_retention >= retention_interval:
            try:
                purge_expired_reports(data_dir)
            except Exception as exc:
                capture_exception(exc, {"component": "retention"})
                logger.warning("Retention sweep failed: %s", exc)
            last_retention = now
        try:
            run_worker_once(store, client, timeout_s=poll_timeout_s)
        except Exception as exc:
            capture_exception(exc, {"component": "worker", "redis": redact_sensitive_text(redis_url)})
            logger.warning("Worker poll failed (%s: %s); retrying", type(exc).__name__, redact_sensitive_text(str(exc)))
            pool = getattr(client, "connection_pool", None)
            if pool is not None and hasattr(pool, "disconnect"):
                try:
                    pool.disconnect()
                except Exception as pool_exc:
                    logger.debug("Redis pool disconnect skipped: %s", pool_exc)
            if retry_delay_s > 0:
                time.sleep(retry_delay_s)
