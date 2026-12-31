"""Short-lived preflights: no task, archive or capture is published."""
from __future__ import annotations

import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from pydantic import Field, StrictInt

from packet_engine import build_packets, write_pcap
from pcap_validation import validate_pcap
from ..store import APIError, Store, new_id
from .batch_input import MAX_ROWS, BatchJob, fingerprint, prepare


class PreflightRequest(BatchJob):
    indices: list[StrictInt] | None = Field(default=None, min_length=1, max_length=MAX_ROWS)


def report_summary(report: dict) -> dict:
    """Expose the first actionable finding without sending raw packets or payloads."""
    result = {k: report[k] for k in ("wire_status", "semantic_status")}
    result["checks"] = report["counts"]
    for status in ("failed", "skipped", "warning"):
        issue = next((c for c in report["checks"] if c["status"] == status and c["field"] != "tshark"), None)
        if issue:
            result["issue"] = {k: issue[k] for k in ("status", "packet", "field", "message", "suggestion")}
            break
    return result


def coverage(items: list[dict]) -> dict:
    """Any failed assertion dominates. Untested rows can never imply full coverage."""
    wire = {i.get("wire_status") for i in items}
    semantics = {i.get("semantic_status") for i in items}
    return {
        "wire_status": "failed" if "failed" in wire else ("passed" if wire == {"passed"} else None),
        "semantic_status": "failed" if "failed" in semantics else (
            "passed" if semantics == {"passed"} else ("partial" if semantics - {None} else None)
        ),
    }


class Preflights:
    """At most two working sets. Completed summaries expire on subsequent requests."""
    def __init__(self, store: Store):
        self.store = store
        self.workers = ThreadPoolExecutor(2, thread_name_prefix="preflight")
        self.lock = threading.Lock()
        self.active: dict[str, threading.Event] = {}
        self.results: dict[str, dict] = {}
        self.finished: dict[str, float] = {}
        self.closed = False

    def _expire(self):
        now = time.monotonic()
        for key, end in list(self.finished.items()):
            if now - end < 600 and len(self.finished) <= 16:
                break
            del self.results[key], self.finished[key]

    def start(self, request: PreflightRequest, expected: str | None) -> dict:
        with self.lock:
            self._expire()
            if self.closed or len(self.active) >= 2:
                raise APIError(429, "PREFLIGHT_BUSY", "已有预检正在执行，请稍后重试")
            key = new_id()
            stop = self.active[key] = threading.Event()
            result = self.results[key] = dict(id=key, status="running", items=[], total=0, completed=0)
            try:
                self.workers.submit(self._run, request, expected, result, stop)
            except RuntimeError as exc:
                del self.active[key], self.results[key]
                raise APIError(503, "PREFLIGHT_UNAVAILABLE", "预检服务正在关闭") from exc
            return {**result, "items": []}

    def get(self, key: str, cancel: bool = False) -> dict:
        with self.lock:
            self._expire()
            if key not in self.results:
                raise APIError(404, "PREFLIGHT_MISSING", "预检结果已过期，请重新检查")
            result = self.results[key]
            if cancel and key in self.active:
                self.active[key].set()
                result["status"] = "cancelling"
            return {**result, "items": list(result["items"])}

    def shutdown(self):
        with self.lock:
            self.closed = True
            for stop in self.active.values():
                stop.set()
        self.workers.shutdown(wait=True)

    def _run(self, request: PreflightRequest, expected: str | None, result: dict, stop: threading.Event):
        final = {"status": "completed"}
        try:
            job = BatchJob.model_validate(request.model_dump(exclude={"indices"}))
            rows = prepare(job, self.store, stop)
            if stop.is_set():
                return
            token = fingerprint(job, rows, expected)
            selected = set(request.indices) if request.indices else set(range(1, len(rows) + 1))
            if min(selected) < 1 or max(selected) > len(rows) or (request.indices and len(selected) != len(request.indices)):
                raise APIError(422, "PREFLIGHT_INDEX", "请选择当前预览中不重复的记录序号")
            with self.lock:
                result.update(fingerprint=token, seed=job.seed, start_time=job.start_time, total=len(selected))
            with tempfile.TemporaryDirectory(dir=self.store.root, prefix="preflight-") as folder:
                path = Path(folder) / "row.pcap"
                for index, row in enumerate(rows, 1):
                    if stop.is_set():
                        return
                    if index not in selected:
                        continue
                    item = dict(**row.summary(), index=index, status="failed")
                    if row.scenario is not None:
                        write_pcap(path, build_packets(row.scenario))
                        report = validate_pcap(path, expected=row.scenario, include_dump=False)
                        item.update(report_summary(report))
                        if report["passed"] and not report["counts"]["failed"] and report["packet_count"] == row.packet_count:
                            item["status"] = "success"
                        else:
                            item["error"] = item.get("issue", {}).get("message", "PCAP 回读失败")
                        del report
                    with self.lock:
                        result["items"].append(item)
                        result["completed"] += 1
            final.update(coverage(result["items"]), valid=sum(i["status"] == "success" for i in result["items"]))
        except APIError as exc:
            final = dict(status="failed", code=exc.code, message=exc.message)
        except Exception:
            final = dict(status="failed", code="PREFLIGHT_ERROR", message="无法完成预检，请核对输入和本地存储")
        finally:
            with self.lock:
                key = result["id"]
                result.update({"status": "cancelled"} if stop.is_set() else final)
                self.finished[key] = time.monotonic()
                del self.active[key]
