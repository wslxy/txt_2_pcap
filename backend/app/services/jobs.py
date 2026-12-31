"""Bounded asynchronous facade for the existing offline capture services."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

from packet_engine import SessionSpec, build_packets
from ..schemas import Scenario
from ..store import APIError, Store, public_task
from .capture_io import generation_snapshot
from .captures import _process, create_capture_task, read_upload, resolve_scenario


class _Job:
    def __init__(self):
        self.cancelled = False
        self.publishing = False


class CaptureJobs:
    def __init__(self, store: Store):
        self.store = store
        self.pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="capture")
        self.active: dict[str, _Job] = {}
        self.lock = threading.Lock()
        self.closed = False

    def stats(self) -> dict:
        with self.lock:
            return {"open": not self.closed, "active": len(self.active)}

    def shutdown(self):
        with self.lock:
            self.closed = True
            for job in self.active.values():
                if not job.publishing:
                    job.cancelled = True
        self.pool.shutdown(wait=True)

    def generate(self, request: Scenario) -> dict:
        spec = resolve_scenario(self.store, request)
        return self._submit(request.project_id, request.name, request.tshark, spec, None, request.template_id)

    def validate(self, project: str, filename: str, data: bytes, tshark: bool) -> dict:
        return self._submit(project, filename, tshark, None, data, None)

    def _submit(
        self,
        project: str,
        name: str,
        tshark: bool,
        spec: SessionSpec | None,
        data: bytes | None,
        template: str | None,
    ) -> dict:
        with self.lock:
            if self.closed or len(self.active) >= 6:
                raise APIError(429, "QUEUE_FULL", "本地生成和验证队列已满，请稍后重试")
            task = create_capture_task(self.store, project, name, tshark, spec, data, template, queued=True)
            key = task["id"]
            job = self.active[key] = _Job()
            try:
                self.pool.submit(self._run, task, job, spec)
            except (RuntimeError, OSError) as exc:
                del self.active[key]
                self.store.update_task(key, status="failed", error_code="SUBMIT_FAILED", error_message="任务提交失败")
                raise APIError(503, "SUBMIT_FAILED", "任务提交失败", {"task_id": key}) from exc
        return public_task(task)

    def retry(self, key: str) -> dict:
        """Create a new single-capture task from the frozen source or scenario."""
        task = self.store.get_task(key, include_report=False)
        if task["kind"] not in {"generate", "validate"}:
            raise APIError(409, "NOT_SINGLE_JOB", "批量任务请使用批量重试接口")
        if task["status"] in {"queued", "running", "cancelling"}:
            raise APIError(409, "JOB_RUNNING", "任务仍在处理，结束后才能重试")
        if task["status"] == "success":
            raise APIError(409, "JOB_ALREADY_SUCCESS", "成功任务无需重试")
        if task["kind"] == "generate":
            try:
                spec = generation_snapshot(task)
            except (TypeError, ValueError) as exc:
                raise APIError(422, "INVALID_SNAPSHOT", "生成任务配置快照损坏，无法重试") from exc
            return self._submit(task["project_id"], task["name"], bool(task.get("tshark")), spec, None,
                                task.get("template_id"))
        with self.store.hold_files(key):
            data = read_upload(self.store, task)
        snapshot = task["input_snapshot"]
        return self._submit(task["project_id"], task["name"], bool(snapshot.get("tshark")), None, data, None)

    def cancel(self, key: str) -> dict:
        with self.lock:
            job = self.active.get(key)
            if not job or job.publishing:
                raise APIError(409, "JOB_FINISHED", "任务已结束或进入结果保存阶段")
            if job.cancelled:
                return public_task(self.store.get_task(key, include_report=False))
            task = self.store.update_task(key, status="cancelling")
            job.cancelled = True
            self.store.log(key, "收到取消请求")
            return public_task(task)

    def _run(self, task: dict, job: _Job, spec: SessionSpec | None):
        key = task["id"]

        @contextmanager
        def publication():
            with self.lock:
                job.publishing = True
            yield not job.cancelled

        try:
            with self.lock:
                if job.cancelled:
                    job.publishing = True
                    self.store.update_task(key, status="cancelled")
                    return
                self.store.update_task(key, status="running", stage="construct" if spec else "verify")
            source = build_packets(spec) if spec else read_upload(self.store, task)
            with self.lock:
                if job.cancelled:
                    job.publishing = True
                    self.store.update_task(key, status="cancelled")
                    return
                self.store.update_task(key, stage="verify")
            _process(self.store, task, source, spec, task["tshark"], publication=publication)
        except Exception as exc:
            with self.lock:
                job.publishing = True
            if self.store.get_task(key, include_report=False)["status"] in {
                "running",
                "queued",
                "cancelling",
            }:
                if isinstance(exc, APIError):
                    code, message = exc.code, exc.message
                else:
                    code = "JOB_FAILED"
                    message = str(exc)[:300] if isinstance(exc, ValueError) else "任务处理失败，请检查本地数据目录"
                self.store.update_task(key, status="failed", error_code=code, error_message=message)
                self.store.log(key, message)
        finally:
            with self.lock:
                self.active.pop(key, None)
