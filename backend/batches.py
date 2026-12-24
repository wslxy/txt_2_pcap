"""Local batch queue. Only reread, validated captures enter the success archive."""
from __future__ import annotations

import json
import tempfile
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path
from typing import Literal
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile

from fastapi import FastAPI
from fastapi.responses import Response

from packet_engine import SessionSpec, build_packets, write_pcap
from pcap_validation import MAX_CAPTURE_SIZE, validate_pcap
from .app.services.batch_input import (
    MAX_BATCH_PACKETS, MAX_ROWS, MAX_SNAPSHOT, BatchItem, BatchJob, prepare,
)
from .app.store import ACTIVE, APIError, Store, atomic_bytes, encode, public_task


def _run_item(folder: Path, job: BatchJob, index: int, row: BatchItem) -> dict:
    result = {**row.summary(), "index": index, "status": "failed", "packet_count": 0}
    stem = f"{index:05d}"
    spec = row.scenario
    if spec is not None and not row.error:
        name = job.filename.replace("{index}", stem).replace("{protocol}", spec.protocol)
        name = name.replace("{seed}", str(spec.seed))
        if "{index}" not in job.filename:
            name += "-" + stem
        # Every name contains an index, including when a prefix is a Windows device name.
        path = folder / "success" / f"{name}.pcap"
        try:
            packets = build_packets(spec)
            write_pcap(path, packets)
            report = validate_pcap(path, expected=spec)
            report.pop("packets", None)
            result["report"] = f"reports/{stem}.json"
            atomic_bytes(folder / result["report"], encode(report).encode())
            result["checks"] = report["counts"]
            if report["passed"] and not report["counts"]["failed"] and report["packet_count"] == len(packets):
                result.update(status="success", packet_count=len(packets), file="success/" + path.name)
            else:
                result["error"] = next(
                    (c["message"] for c in report["checks"] if c["status"] == "failed"), "PCAP 回读失败"
                )
        except (OSError, ValueError) as exc:
            result["error"] = "文件操作失败" if isinstance(exc, OSError) else str(exc)[:512]
        finally:
            if result["status"] != "success":
                path.unlink(missing_ok=True)
    if result["status"] == "failed":
        atomic_bytes(folder / "failed" / f"{stem}.json", encode(result).encode())
    return result


def _progress(items: list[dict]) -> dict:
    return dict(
        completed=sum(item["status"] in ("success", "failed") for item in items),
        succeeded=sum(item["status"] == "success" for item in items),
        failed_count=sum(item["status"] == "failed" for item in items),
        packet_count=sum(item["packet_count"] for item in items),
    )


def _publish(store: Store, task_id: str, items: list[dict], status: str) -> None:
    folder = store.task_dir(task_id)
    task = store.get_task(task_id)
    manifest = {key: task[key] for key in ("task_id", "project_id", "engine_version", "scapy_version", "random_seed")}
    manifest.update(status=status, total=len(items), items=items, **_progress(items))
    store.save_json(task_id, "manifest.json", manifest)
    counts = {key: sum(item.get("checks", {}).get(key, 0) for item in items)
              for key in ("passed", "warning", "failed", "skipped")}
    report = {"status": status, "counts": counts, "items": items, **_progress(items)}
    store.save_json(task_id, "report.json", report)
    lines = ["# 批量制作结果", "", f"任务 {task_id} · {status}", "",
             "| 编号 | 输入行 | 协议 | 种子 | 包数 | 状态 | 说明 |", "|---|---|---|---|---|---|---|"]
    for item in items:
        message = item["error"].replace("|", " / ").replace("\n", " ").replace("<", "&lt;")
        lines.append(f"| {item['index']} | {item['line']} | {item['protocol'] or '—'} | "
                     f"{item['seed']} | {item['packet_count']} | {item['status']} | {message} |")
    atomic_bytes(folder / "report.md", ("\n".join(lines) + "\n").encode())
    temporary = folder / "batch.zip.tmp"
    try:
        with ZipFile(temporary, "w", compression=ZIP_DEFLATED) as archive:
            for filename in ("manifest.json", "config.json", "report.json", "report.md"):
                archive.write(folder / filename, filename)
            for directory in ("success", "reports", "failed"):
                archive.writestr(directory + "/", b"")
                for path in sorted((folder / directory).iterdir()):
                    archive.write(path, f"{directory}/{path.name}")
        temporary.replace(folder / "batch.zip")
    finally:
        temporary.unlink(missing_ok=True)
    files = {"manifest": "manifest.json", "report": "report.json", "markdown": "report.md", "zip": "batch.zip"}
    store.log(task_id, f"批量任务结束，成功 {manifest['succeeded']} 条，失败 {manifest['failed_count']} 条")
    error = {}
    if manifest["failed_count"]:
        error = dict(error_code="BATCH_ITEM_FAILED", error_message="部分输入或生成结果未通过检查，详见清单")
    store.update_task(task_id, publish=files, status=status, items=items, filename="batch.zip", **_progress(items), **error)


class _Control:
    def __init__(self):
        self.started = False
        self.paused = False
        self.cancelled = False
        self.finishing = False


class BatchQueue:
    """At most two active jobs share four workers. Pause/cancel take effect between records."""

    def __init__(self, store: Store):
        self.store = store
        # A queued cancellation must complete even when all execution slots are paused.
        self.jobs = ThreadPoolExecutor(8, thread_name_prefix="job")
        self.running = 0
        self.workers = ThreadPoolExecutor(4, thread_name_prefix="pcap")
        self.condition = threading.Condition()
        self.controls: dict[str, _Control] = {}
        self.closed = False

    def shutdown(self):
        with self.condition:
            self.closed = True
            for control in self.controls.values():
                control.cancelled = True
            self.condition.notify_all()
        self.jobs.shutdown(wait=True)
        self.workers.shutdown(wait=True)

    def start(self, job: BatchJob, rows: list[BatchItem]) -> dict:
        snapshot = {"request": job.model_dump(), "rows": [row.model_dump() for row in rows]}
        with self.condition:
            if self.closed or len(self.controls) >= 8:
                raise APIError(429, "QUEUE_FULL", "本地批量队列已满，请稍后重试")
            task = self.store.new_task(
                "batch", job.project_id, job.name, snapshot, job.seed, job.template_id,
                status="queued", total=len(rows), items=[], **_progress([]),
            )
            key = task["id"]
            control = self.controls[key] = _Control()
            self.jobs.submit(self._run, key, job, rows, control)
        return public_task(task)

    def _run(self, key: str, job: BatchJob, rows: list[BatchItem], control: _Control) -> None:
        try:
            folder = self.store.task_dir(key)
            for directory in ("success", "reports", "failed"):
                (folder / directory).mkdir()
            self.store.save_json(key, "config.json", self.store.get_task(key)["input_snapshot"])
            self.store.add_file(key, "config", "config.json")
            self.store.log(key, f"开始批量制作，共 {len(rows)} 行")
            with self.condition:
                self.condition.wait_for(lambda: control.cancelled or (not control.paused and self.running < 2))
                if not control.cancelled:
                    control.started = True
                    self.running += 1
                    self.store.update_task(key, status="running")
            items = self._execute(key, folder, job, rows, control)
            with self.condition:
                control.finishing = True
                cancelled = control.cancelled
            counts = _progress(items)
            status = "success"
            if cancelled:
                status = "cancelled"
            elif counts["failed_count"]:
                status = "partial" if counts["succeeded"] else "failed"
            _publish(self.store, key, items, status)
        except Exception as exc:
            self.store.log(key, f"任务处理异常（{type(exc).__name__}）")
            self.store.update_task(key, status="failed", error_code="BATCH_ERROR", error_message="处理失败，请检查磁盘并重试")
        finally:
            with self.condition:
                self.controls.pop(key, None)
                if control.started:
                    self.running -= 1
                self.condition.notify_all()

    def _execute(self, key: str, folder: Path, job: BatchJob, rows: list[BatchItem], control: _Control) -> list[dict]:
        limit = 1 if job.fail_fast else job.concurrency
        position = 0
        pending = set()
        items = []
        stopped = False
        checkpoint = 0.0
        while position < len(rows) or pending:
            with self.condition:
                self.condition.wait_for(lambda: not control.paused or control.cancelled or pending or stopped)
                while (not control.paused and not control.cancelled and not stopped
                       and len(pending) < limit and position < len(rows)):
                    pending.add(self.workers.submit(_run_item, folder, job, position + 1, rows[position]))
                    position += 1
            if not pending:
                break
            done, pending = wait(pending, return_when=FIRST_COMPLETED)
            for future in done:
                item = future.result()
                items.append(item)
                if job.fail_fast and item["status"] == "failed":
                    stopped = True
            if time.monotonic() >= checkpoint or control.paused:
                self.store.update_task(key, items=sorted(items, key=lambda i: i["index"]), **_progress(items))
                checkpoint = time.monotonic() + 0.4
        for index, row in enumerate(rows[position:], position + 1):
            reason = "任务已取消" if control.cancelled else "上游行失败，按策略停止"
            items.append({**row.summary(), "index": index, "packet_count": 0, "status": "skipped", "error": reason})
        return sorted(items, key=lambda i: i["index"])

    def action(self, key: str, action: str) -> dict:
        task = self.get(key)
        if action == "retry":
            if task["status"] in ACTIVE:
                raise APIError(409, "BATCH_RUNNING", "请在任务结束后重试")
            job, rows = restore_job(task)
            return self.start(job, rows)
        with self.condition:
            control = self.controls.get(key)
            if not control or control.finishing or control.cancelled:
                raise APIError(409, "BATCH_FINISHED", "任务已结束或正在打包")
            if action == "cancel":
                control.cancelled = True
                status, message = "cancelling", "收到取消请求，将打包已处理的结果"
            elif action == "pause":
                control.paused = True
                status, message = "paused", "已暂停分配新记录"
            else:
                control.paused = False
                status, message = ("running" if control.started else "queued"), "继续处理"
            self.store.log(key, message)
            result = self.store.update_task(key, status=status)
            self.condition.notify_all()
            return public_task(result)

    def get(self, key: str) -> dict:
        task = self.store.get_task(key)
        if task["kind"] != "batch":
            raise APIError(404, "NOT_BATCH", "找不到批量任务")
        return task


def restore_job(task: dict) -> tuple[BatchJob, list[BatchItem]]:
    """Retry the frozen scenarios, even after the source template changes or is deleted."""
    try:
        snapshot = task["input_snapshot"]
        if len(encode(snapshot).encode()) > MAX_SNAPSHOT + 8192 or not 1 <= len(snapshot["rows"]) <= MAX_ROWS:
            raise ValueError
        job = BatchJob.model_validate({**snapshot["request"], "project_id": task["project_id"]})
        rows = [BatchItem.model_validate(value) for value in snapshot["rows"]]
        count = 0
        for item in rows:
            if item.scenario is None:
                if not item.error:
                    raise ValueError
                continue
            count += len(build_packets(item.scenario))
            if count > MAX_BATCH_PACKETS:
                raise ValueError
        return job, rows
    except (KeyError, TypeError, ValueError) as exc:
        raise APIError(422, "INVALID_SNAPSHOT", "任务快照不完整或超过当前限制") from exc


def _read_capture(store: Store, task: dict, index: int) -> tuple[bytes, SessionSpec]:
    """Read one bounded member by its manifest ID, including on restored projects."""
    if not 1 <= index <= len(task["items"]) or task["status"] in ACTIVE:
        raise APIError(404, "BATCH_ITEM_MISSING", "请在任务结束后选择已有的成功记录")
    item = task["items"][index - 1]
    if item["index"] != index or item["status"] != "success":
        raise APIError(404, "BATCH_ITEM_FAILED", "此记录没有可下载的 PCAP")
    try:
        spec = SessionSpec.model_validate(task["input_snapshot"]["rows"][index - 1]["scenario"])
        with ZipFile(store.download_path(task, "zip")) as archive:
            manifest = json.loads(archive.read("manifest.json"))
            if manifest["items"][index - 1] != item:
                raise ValueError
            member = archive.getinfo(item["file"])
            if not 24 <= member.file_size <= MAX_CAPTURE_SIZE:
                raise ValueError
            return archive.read(member), spec
    except (BadZipFile, ValueError, KeyError, IndexError, TypeError) as exc:
        raise APIError(409, "BATCH_ARCHIVE_INVALID", "无法读取批量制品，清单或文件已损坏") from exc


def register_batches(app: FastAPI, store: Store):
    queue = BatchQueue(store)
    preview_slots = threading.BoundedSemaphore(2)

    @app.post("/api/batches/preview")
    def preview_batch(job: BatchJob):
        with preview_slots:
            rows = prepare(job, store)
        return {"total": len(rows), "valid": sum(not row.error for row in rows),
                "packet_count": sum(row.packet_count for row in rows), "seed": job.seed,
                "start_time": job.start_time, "items": [row.summary() for row in rows]}

    @app.post("/api/batches", status_code=202)
    def create_batch(job: BatchJob):
        with preview_slots:
            return queue.start(job, prepare(job, store))

    @app.get("/api/batches/{task_id}")
    def batch(task_id: str):
        return public_task(queue.get(task_id))

    @app.get("/api/batches/{task_id}/items/{index}")
    def inspect_item(task_id: str, index: int):
        with preview_slots:
            data, spec = _read_capture(store, queue.get(task_id), index)
            with tempfile.TemporaryDirectory(dir=store.root) as work:
                path = Path(work) / "item.pcap"
                path.write_bytes(data)
                return validate_pcap(path, expected=spec)

    @app.get("/api/batches/{task_id}/items/{index}/pcap")
    def download_item(task_id: str, index: int):
        data, _ = _read_capture(store, queue.get(task_id), index)
        return Response(data, media_type="application/vnd.tcpdump.pcap", headers={
            "Content-Disposition": f'attachment; filename="case-{task_id[:8]}-{index:05d}.pcap"',
        })

    @app.post("/api/batches/{task_id}/{action}")
    def control(task_id: str, action: Literal["pause", "resume", "cancel", "retry"]):
        return queue.action(task_id, action)

    return queue.shutdown
