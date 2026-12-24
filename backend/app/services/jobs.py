"""Bounded asynchronous facade for the existing offline capture services."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

from packet_engine import SessionSpec, build_packets
from ..schemas import Scenario
from ..store import APIError, Store, public_task
from .captures import _process, resolve_scenario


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
        name = filename.replace("\\", "/").split("/")[-1][:120].strip() or "上传文件"
        return self._submit(project, name, tshark, None, data, None)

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
            snapshot = (
                spec.model_dump(mode="json")
                if spec
                else {"filename": name, "size": len(data), "tshark": tshark}
            )
            task = self.store.new_task(
                "generate" if spec else "validate",
                project,
                name,
                snapshot,
                spec.seed if spec else None,
                template,
                tshark=tshark,
                status="queued",
                protocol=spec.protocol if spec else "pcap",
                stage="queued",
            )
            key = task["id"]
            job = self.active[key] = _Job()
            try:
                self.pool.submit(self._run, task, job, spec, data)
            except RuntimeError as exc:
                del self.active[key]
                self.store.update_task(
                    key, status="failed", error_code="SUBMIT_FAILED", error_message="任务提交失败"
                )
                raise APIError(503, "SUBMIT_FAILED", "任务提交失败", {"task_id": key}) from exc
        return public_task(task)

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

    def _run(self, task: dict, job: _Job, spec: SessionSpec | None, data: bytes | None):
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
            source = build_packets(spec) if spec else data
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
                message = (
                    str(exc)[:300] if isinstance(exc, ValueError) else "任务处理失败，请检查本地数据目录"
                )
                self.store.update_task(key, status="failed", error_code="JOB_FAILED", error_message=message)
                self.store.log(key, message)
        finally:
            with self.lock:
                self.active.pop(key, None)
