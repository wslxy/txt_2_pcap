"""Local batch queue. Only reread, validated captures enter the success archive."""
from __future__ import annotations

import hashlib
import json
import tempfile
import threading
import time
from contextlib import contextmanager
from functools import lru_cache
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path
from typing import Literal
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile

from fastapi import FastAPI, Query
from fastapi.responses import Response

from packet_engine import SessionSpec, build_packets, write_pcap
from pcap_validation import MAX_CAPTURE_SIZE, validate_pcap
from .app.services.batch_input import (
    MAX_BATCH_PACKETS, MAX_ROWS, MAX_SNAPSHOT, BatchItem, BatchJob, BatchRepair, BatchRevision, fingerprint,
    prepare, preview_items, repair_rows,
)
from .app.services.batch_preflight import Preflights, PreflightRequest, coverage, report_summary
from .app.store import ACTIVE, APIError, Store, atomic_bytes, checked_path, encode, public_task


def _item_path(folder: Path, job: BatchJob, index: int, spec: SessionSpec) -> Path:
    stem = f"{index:05d}"
    name = job.filename.replace("{index}", stem).replace("{protocol}", spec.protocol)
    name = name.replace("{seed}", str(spec.seed))
    if "{index}" not in job.filename:
        name += "-" + stem
    return checked_path(folder, f"success/{name}.pcap")


def _run_item(folder: Path, job: BatchJob, index: int, row: BatchItem) -> dict:
    result = {**row.summary(), "index": index, "status": "failed", "packet_count": 0}
    stem = f"{index:05d}"
    spec = row.scenario
    if spec is not None and not row.error:
        path = _item_path(folder, job, index, spec)
        try:
            packets = build_packets(spec)
            write_pcap(path, packets)
            report = validate_pcap(path, expected=spec, include_dump=False)
            report.pop("packets", None)
            result["report"] = f"reports/{stem}.json"
            atomic_bytes(folder / result["report"], encode(report).encode())
            result.update(report_summary(report))
            if report["passed"] and not report["counts"]["failed"] and report["packet_count"] == len(packets):
                result.update(status="success", packet_count=len(packets), file="success/" + path.name,
                              sha256=hashlib.sha256(path.read_bytes()).hexdigest())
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
    if revision := task["input_snapshot"].get("revision"):
        manifest["revision"] = revision
    manifest.update(status=status, total=len(items), items=items, **_progress(items), **coverage(items))
    store.save_json(task_id, "manifest.json", manifest)
    counts = {key: sum(item.get("checks", {}).get(key, 0) for item in items)
              for key in ("passed", "warning", "failed", "skipped")}
    report = {"status": status, "counts": counts, "items": items, **_progress(items), **coverage(items)}
    store.save_json(task_id, "report.json", report)
    lines = ["# 批量制作结果", "", f"任务 {task_id} · {status}", "",
             "| 编号 | 输入行 | 协议 | 种子 | 包数 | 状态 | 结构 | 语义 | 说明 |", "|---|---|---|---|---|---|---|---|---|"]
    for item in items:
        message = item["error"].replace("|", " / ").replace("\n", " ").replace("<", "&lt;")
        lines.append(f"| {item['index']} | {item['line']} | {item['protocol'] or '—'} | "
                     f"{item['seed']} | {item['packet_count']} | {'已复用' if item.get('reused') else item['status']} | "
                     f"{item.get('wire_status') or '未记录'} | {item.get('semantic_status') or '未记录'} | {message} |")
    atomic_bytes(folder / "report.md", ("\n".join(lines) + "\n").encode())
    temporary = folder / "batch.zip.tmp"
    try:
        with ZipFile(temporary, "w", compression=ZIP_DEFLATED) as archive:
            for filename in ("manifest.json", "config.json", "report.json", "report.md"):
                archive.write(folder / filename, filename)
            for directory in ("success", "reports", "failed"):
                archive.writestr(directory + "/", b"")
            # Publish only explicitly completed files. A failed worker may have written a partial output.
            for item in items:
                if item["status"] == "success":
                    archive.write(checked_path(folder, item["file"]), item["file"])
                elif item["status"] == "failed":
                    archive.writestr(f"failed/{item['index']:05d}.json", encode(item).encode())
                if item.get("report") and checked_path(folder, item["report"]).is_file():
                    archive.write(checked_path(folder, item["report"]), item["report"])
        temporary.replace(folder / "batch.zip")
    finally:
        temporary.unlink(missing_ok=True)
    files = {"manifest": "manifest.json", "report": "report.json", "markdown": "report.md", "zip": "batch.zip"}
    store.log(task_id, f"批量任务结束，成功 {manifest['succeeded']} 条，失败 {manifest['failed_count']} 条")
    error = {}
    if manifest["failed_count"]:
        error = dict(error_code="BATCH_ITEM_FAILED", error_message="部分输入或生成结果未通过检查，详见清单")
    store.update_task(task_id, publish=files, status=status, items=items, filename="batch.zip",
                      **_progress(items), **coverage(items), **error)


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

    def stats(self) -> dict:
        with self.condition:
            return {"open": not self.closed, "running": self.running,
                    "queued": sum(not c.started and not c.cancelled for c in self.controls.values()),
                    "paused": sum(c.paused and not c.cancelled for c in self.controls.values())}

    def shutdown(self):
        with self.condition:
            self.closed = True
            for control in self.controls.values():
                control.cancelled = True
            self.condition.notify_all()
        self.jobs.shutdown(wait=True)
        self.workers.shutdown(wait=True)

    def start(self, job: BatchJob, rows: list[BatchItem], *, resume: dict | None = None,
              revision: dict | None = None) -> dict:
        snapshot = {"request": job.model_dump(), "rows": [row.model_dump() for row in rows]}
        if revision:
            snapshot["revision"] = revision
        if len(encode(snapshot).encode()) > MAX_SNAPSHOT + 8192:
            raise APIError(422, "BATCH_INPUT", "修订后的批次超过 6 MiB 配置限制")
        with self.condition:
            if self.closed or len(self.controls) >= 8:
                raise APIError(429, "QUEUE_FULL", "本地批量队列已满，请稍后重试")
            task = self.store.new_task(
                "batch", job.project_id, job.name, snapshot, job.seed, job.template_id,
                status="queued", total=len(rows), items=[], **_progress([]),
                **({"source_task_id": resume["id"]} if resume else {}),
            )
            key = task["id"]
            control = self.controls[key] = _Control()
            try:
                self.jobs.submit(self._run, key, job, rows, control, resume)
            except RuntimeError as exc:
                self.controls.pop(key, None)
                message = "批量执行器无法接收任务，请重试"
                self.store.update_task(key, status="failed", error_code="SUBMIT_FAILED", error_message=message)
                self.store.log(key, message)
                raise APIError(503, "SUBMIT_FAILED", message, {"task_id": key}) from exc
        return public_task(task)

    def _run(self, key: str, job: BatchJob, rows: list[BatchItem], control: _Control, resume: dict | None) -> None:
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
            restored = []
            if resume and not control.cancelled:
                restored = self._reuse(folder, job, rows, resume, control)
                self.store.log(key, f"已复核并复用 {sum(bool(i.get('reused')) for i in restored)} 条历史成功记录")
            items = self._execute(key, folder, job, rows, control, restored)
            with self.condition:
                control.finishing = True
                cancelled = control.cancelled
            counts = _progress(items)
            status = "success"
            if cancelled:
                status = "cancelled"
            elif counts["failed_count"]:
                status = "partial" if counts["succeeded"] else "failed"
            elif counts["completed"] < len(rows):
                status = "partial"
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

    def _reuse(self, folder: Path, job: BatchJob, rows: list[BatchItem], source: dict, control: _Control) -> list[dict]:
        restored = []
        repair = source.get("_repair")
        with self.store.hold_files(source["id"]), _reuse_archive(self.store, source) as bundle:
            for item in source["items"]:
                with self.condition:
                    self.condition.wait_for(lambda: not control.paused or control.cancelled)
                    if control.cancelled:
                        break
                index = item["index"]
                row = rows[index - 1]
                if item["status"] != "success":
                    if repair and index not in repair:
                        restored.append({**row.summary(), "index": index, "status": "skipped",
                                         "packet_count": 0, "error": "本次未选择重做该跳过行"})
                    continue
                spec = row.scenario
                target = _item_path(folder, job, index, spec)
                try:
                    if repair:
                        if bundle is None:
                            raise ValueError
                        data = _verified_member(bundle, item)
                    else:
                        original = _item_path(self.store.task_dir(source["id"]), job, index, spec)
                        if original.stat().st_size > MAX_CAPTURE_SIZE:
                            raise ValueError
                        data = original.read_bytes()
                    if hashlib.sha256(data).hexdigest() != item.get("sha256"):
                        raise ValueError
                    atomic_bytes(target, data)
                    report = validate_pcap(target, expected=spec, include_dump=False)
                    if not report["passed"] or report["packet_count"] != item["packet_count"]:
                        raise ValueError
                except (OSError, BadZipFile, KeyError, ValueError, IndexError, TypeError):
                    target.unlink(missing_ok=True)
                    if repair:
                        failed = {**row.summary(), "index": index, "packet_count": 0, "status": "failed",
                                  "error": "原成功文件缺失或复验失败，请从此批次重试该行"}
                        self.store.checkpoint(folder.name, failed)
                        restored.append(failed)
                    continue
                report.pop("packets")
                report_name = f"reports/{index:05d}.json"
                atomic_bytes(folder / report_name, encode(report).encode())
                saved = {**row.summary(), "index": index, "status": "success", "sha256": item["sha256"],
                         "file": "success/" + target.name, "report": report_name,
                         **report_summary(report), "reused": True}
                self.store.checkpoint(folder.name, saved)
                restored.append(saved)
        return restored

    def _execute(self, key: str, folder: Path, job: BatchJob, rows: list[BatchItem],
                 control: _Control, items: list[dict]) -> list[dict]:
        limit = 1 if job.fail_fast else job.concurrency
        position = 0
        pending = {}
        reused = {item["index"] for item in items}
        stopped = False
        checkpoint = 0.0
        while position < len(rows) or pending:
            with self.condition:
                if not pending and not stopped:
                    self.condition.wait_for(lambda: not control.paused or control.cancelled)
                while (not control.paused and not control.cancelled and not stopped
                       and len(pending) < limit and position < len(rows)):
                    position += 1
                    if position in reused:
                        continue
                    try:
                        future = self.workers.submit(_run_item, folder, job, position, rows[position - 1])
                    except RuntimeError:
                        item = {**rows[position-1].summary(), "index": position, "packet_count": 0,
                                "status": "failed", "error": "执行器无法接收该记录"}
                        self.store.checkpoint(key, item)
                        items.append(item)
                        stopped = job.fail_fast
                        continue
                    pending[future] = position
            if not pending:
                break
            done, _ = wait(pending, return_when=FIRST_COMPLETED)
            for future in done:
                index = pending.pop(future)
                try:
                    item = future.result()
                except Exception as exc:
                    row = rows[index - 1]
                    item = {**row.summary(), "index": index, "packet_count": 0,
                            "status": "failed", "error": f"记录处理异常（{type(exc).__name__}）"}
                    atomic_bytes(folder / "failed" / f"{index:05d}.json", encode(item).encode())
                self.store.checkpoint(key, item)
                items.append(item)
                if job.fail_fast and item["status"] == "failed":
                    stopped = True
            if time.monotonic() >= checkpoint or control.paused:
                self.store.update_task(key, items=sorted(items, key=lambda i: i["index"]), **_progress(items))
                checkpoint = time.monotonic() + 0.4
        processed = {item["index"] for item in items}
        for index, row in enumerate(rows, 1):
            if index in processed:
                continue
            reason = "任务已取消" if control.cancelled else "上游行失败，按策略停止"
            items.append({**row.summary(), "index": index, "packet_count": 0, "status": "skipped", "error": reason})
        return sorted(items, key=lambda i: i["index"])

    def action(self, key: str, action: str) -> dict:
        task = self.get(key)
        if action == "retry":
            if task["status"] in ACTIVE:
                raise APIError(409, "BATCH_RUNNING", "请在任务结束后重试")
            job, rows = restore_job(task)
            return self.start(job, rows, resume=task if task.get("error_code") == "INTERRUPTED" else None)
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

    def repair(self, key: str, request: BatchRepair) -> dict:
        task = self.get(key)
        if task["status"] in ACTIVE or "zip" not in task["files"]:
            raise APIError(409, "REPAIR_UNAVAILABLE", "请选择已结束且有归档的批次")
        job, rows = restore_job(task)
        revision = repair_rows(job, rows, task, request)
        task["_repair"] = set(revision["retry_indices"])
        return self.start(job, rows, resume=task, revision=revision)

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
        if job.seed is None or job.seed != task["random_seed"] or job.start_time is None:
            raise ValueError
        if "revision" in snapshot:
            BatchRevision.model_validate(snapshot["revision"]).validate_indices(len(snapshot["rows"]))
        rows = []
        for value in snapshot["rows"]:
            if isinstance(value, dict) and value.get("scenario") is not None:
                value = {**value, "scenario": SessionSpec.from_snapshot(value["scenario"])}
            rows.append(BatchItem.model_validate(value))
        count = 0
        previous = 0
        for item in rows:
            if item.line <= previous or (item.scenario is None) != bool(item.error):
                raise ValueError
            previous = item.line
            if item.scenario is None:
                if item.packet_count:
                    raise ValueError
                continue
            if item.scenario.seed is None or item.scenario.start_time is None or item.unresolved is not None:
                raise ValueError
            actual = len(build_packets(item.scenario))
            if actual != item.packet_count:
                raise ValueError
            count += actual
            if count > MAX_BATCH_PACKETS:
                raise ValueError
        if task.get("total", len(rows)) != len(rows):
            raise ValueError
        items = task.get("items", [])
        seen = set()
        for completed in items:
            index = completed["index"]
            if type(index) is not int or not 1 <= index <= len(rows) or index in seen:
                raise ValueError
            seen.add(index)
            row = rows[index - 1]
            status = completed["status"]
            if status not in {"success", "failed", "skipped"} or completed["line"] != row.line:
                raise ValueError
            if status == "success" and (row.error or completed.get("error") or not completed.get("file")):
                raise ValueError
            if status != "success" and (completed.get("file") or not completed.get("error")):
                raise ValueError
            if completed["packet_count"] != (row.packet_count if status == "success" else 0):
                raise ValueError
            if any(completed.get(field) != row.summary()[field] for field in (
                "seed", "protocol", "template_id", "template_version"
            )):
                raise ValueError
            if (completed.get("wire_status") not in (None, "passed", "failed")
                    or completed.get("semantic_status") not in (None, "passed", "failed", "partial")):
                raise ValueError
            if status == "success" and "failed" in (completed.get("wire_status"), completed.get("semantic_status")):
                raise ValueError
            if "issue" in completed:
                issue = completed["issue"]
                if (not isinstance(issue, dict) or any(not isinstance(issue.get(k), str)
                        for k in ("field", "message", "suggestion"))
                        or (issue.get("packet") is not None and type(issue["packet"]) is not int)):
                    raise ValueError
        if "zip" in task.get("files", {}):
            if len(items) != len(rows) or any(task[k] != value for k, value in _progress(items).items()):
                raise ValueError
            if task['status'] != 'cancelled':
                status = 'success' if task['succeeded'] == len(rows) else ('partial' if task['succeeded'] else 'failed')
                if status != task['status']:
                    raise ValueError
        return job, rows
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise APIError(422, "INVALID_SNAPSHOT", "任务快照不完整或超过当前限制") from exc


@contextmanager
def _reuse_archive(store: Store, source: dict):
    """Imported tasks only have their ZIP. Open it once per repair, not once per row."""
    archive = None
    try:
        if source.get("_repair"):
            try:
                archive = ZipFile(store.download_path(source, "zip"))
                if json.loads(archive.read("manifest.json"))["items"] != source["items"]:
                    raise ValueError
            except (APIError, OSError, BadZipFile, KeyError, TypeError, ValueError):
                if archive:
                    archive.close()
                archive = None
        yield archive
    finally:
        if archive:
            archive.close()


def _verified_member(archive: ZipFile, item: dict) -> bytes:
    member = archive.getinfo(item["file"])
    if not 24 <= member.file_size <= MAX_CAPTURE_SIZE:
        raise ValueError
    data = archive.read(member)
    if item.get("sha256") and hashlib.sha256(data).hexdigest() != item["sha256"]:
        raise ValueError
    return data


def _read_capture(store: Store, task: dict, index: int) -> tuple[bytes, SessionSpec]:
    """Read one bounded member by its manifest ID, including on restored projects."""
    if not 1 <= index <= len(task["items"]) or task["status"] in ACTIVE:
        raise APIError(404, "BATCH_ITEM_MISSING", "请在任务结束后选择已有的成功记录")
    item = task["items"][index - 1]
    if item["index"] != index or item["status"] != "success":
        raise APIError(404, "BATCH_ITEM_FAILED", "此记录没有可下载的 PCAP")
    try:
        spec = SessionSpec.from_snapshot(task["input_snapshot"]["rows"][index - 1]["scenario"])
        with ZipFile(store.download_path(task, "zip")) as archive:
            manifest = json.loads(archive.read("manifest.json"))
            if manifest["items"][index - 1] != item:
                raise ValueError
            return _verified_member(archive, item), spec
    except (BadZipFile, ValueError, KeyError, IndexError, TypeError) as exc:
        raise APIError(409, "BATCH_ARCHIVE_INVALID", "无法读取批量制品，清单或文件已损坏") from exc


def register_batches(app: FastAPI, store: Store):
    queue = BatchQueue(store)
    app.state.batch_queue = queue
    preview_slots = threading.BoundedSemaphore(2)
    preflights = Preflights(store)

    @app.post("/api/batches/preview")
    def preview_batch(job: BatchJob):
        with preview_slots:
            rows = prepare(job, store)
        return {"total": len(rows), "valid": sum(not row.error for row in rows),
                "packet_count": sum(row.packet_count for row in rows), "seed": job.seed,
                "start_time": job.start_time, "items": preview_items(job, rows), "fingerprint": fingerprint(job, rows)}

    @app.post("/api/batches/preflight", status_code=202)
    def preflight(job: PreflightRequest, expected: str | None = Query(None, alias="fingerprint")):
        return preflights.start(job, expected)

    @app.get("/api/batches/preflight/{check_id}")
    def preflight_state(check_id: str):
        return preflights.get(check_id)

    @app.post("/api/batches/preflight/{check_id}/cancel")
    def cancel_preflight(check_id: str):
        return preflights.get(check_id, cancel=True)

    @app.post("/api/batches", status_code=202)
    def create_batch(job: BatchJob, expected: str | None = Query(None, alias="fingerprint")):
        with preview_slots:
            rows = prepare(job, store)
            if expected is not None:
                fingerprint(job, rows, expected)
            return queue.start(job, rows)

    @app.get("/api/batches/{task_id}")
    def batch(task_id: str):
        return public_task(queue.get(task_id))

    @lru_cache(maxsize=8)
    def inspect_bytes(data: bytes, scenario: str):
        with tempfile.TemporaryDirectory(dir=store.root) as work:
            path = Path(work) / "item.pcap"
            path.write_bytes(data)
            return validate_pcap(path, expected=SessionSpec.model_validate_json(scenario))

    @app.get("/api/batches/{task_id}/items/{index}")
    def inspect_item(task_id: str, index: int):
        with preview_slots, store.hold_files(task_id):
            data, spec = _read_capture(store, queue.get(task_id), index)
            inspect = inspect_bytes if len(data) <= 128 * 1024 else inspect_bytes.__wrapped__
            return inspect(data, spec.model_dump_json())

    @app.get("/api/batches/{task_id}/items/{index}/pcap")
    def download_item(task_id: str, index: int):
        with store.hold_files(task_id):
            data, _ = _read_capture(store, queue.get(task_id), index)
        return Response(data, media_type="application/vnd.tcpdump.pcap", headers={
            "Content-Disposition": f'attachment; filename="case-{task_id[:8]}-{index:05d}.pcap"',
        })

    @app.post("/api/batches/{task_id}/repair", status_code=202)
    def repair_batch(task_id: str, request: BatchRepair):
        with preview_slots:
            return queue.repair(task_id, request)

    @app.post("/api/batches/{task_id}/{action}")
    def control(task_id: str, action: Literal["pause", "resume", "cancel", "retry"]):
        return queue.action(task_id, action)

    def shutdown():
        preflights.shutdown()
        queue.shutdown()

    return shutdown
