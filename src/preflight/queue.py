"""Scan job execution & queue abstraction (local ThreadPool or optional Redis worker queue)."""

from __future__ import annotations

import os
import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel

from preflight.job_store import JobStore
from preflight.models import ScanConfig
from preflight.pipeline import run_live_only, run_scan
from preflight.report import write_report_bundle

REDIS_QUEUE_KEY = "preflight:scan_queue"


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
    max_files: int = 500
    report_dir: str
    cleanup_upload: str = ""
    live_only: bool = False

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
            max_files=self.max_files,
        )


def execute_scan_payload(store: JobStore, payload: QueuedJobPayload) -> None:
    """Execute one scan job and update JobStore + clean up temporary uploads."""
    store.mark_running(payload.job_id)
    report_dir = Path(payload.report_dir)
    cleanup_dir = Path(payload.cleanup_upload) if payload.cleanup_upload else None
    try:
        config = payload.to_scan_config()
        if payload.live_only:
            report = run_live_only(
                config.live_url,
                verify_token=config.verify_token,
                allow_localhost=config.allow_localhost,
            )
        else:
            report = run_scan(config)
        write_report_bundle(report, report_dir)
        store.mark_done(
            payload.job_id,
            overall_score=report.overall_score,
            verdict=report.verdict.value,
            report_dir=str(report_dir),
        )
    except Exception as exc:  # pragma: no cover - defensive worker guard
        store.mark_failed(payload.job_id, str(exc))
    finally:
        if cleanup_dir and cleanup_dir.exists():
            shutil.rmtree(cleanup_dir, ignore_errors=True)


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


class RedisQueueDispatcher:
    mode = "redis"

    def __init__(self, redis_client: object, queue_key: str = REDIS_QUEUE_KEY) -> None:
        self._redis = redis_client
        self._queue_key = queue_key

    def enqueue(self, payload: QueuedJobPayload) -> None:
        self._redis.rpush(self._queue_key, payload.model_dump_json())  # type: ignore[attr-defined]


def build_dispatcher(store: JobStore, redis_url: str | None = None) -> ScanDispatcher:
    url = (redis_url if redis_url is not None else os.environ.get("PREFLIGHT_REDIS_URL", "")).strip()
    if url:
        import redis

        client = redis.Redis.from_url(url, decode_responses=True, socket_connect_timeout=3)
        return RedisQueueDispatcher(client)
    return LocalThreadDispatcher(store)


def run_worker_once(store: JobStore, redis_client: object, timeout_s: int = 1, queue_key: str = REDIS_QUEUE_KEY) -> bool:
    """Pop and process at most one job from Redis. Returns True if a job was processed."""
    item = redis_client.blpop(queue_key, timeout=timeout_s)  # type: ignore[attr-defined]
    if not item:
        return False
    _, raw_json = item
    payload = QueuedJobPayload.model_validate_json(raw_json)
    execute_scan_payload(store, payload)
    return True


def run_worker_loop(data_dir: Path, redis_url: str) -> None:  # pragma: no cover - blocking CLI loop
    import redis

    store = JobStore(data_dir / "jobs.db")
    client = redis.Redis.from_url(redis_url, decode_responses=True)
    while True:
        run_worker_once(store, client, timeout_s=5)
