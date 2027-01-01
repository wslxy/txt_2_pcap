"""SQLite metadata, atomic file publication and project-scoped artifact paths."""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import threading
import tempfile
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import scapy

from capture_privacy import sensitive_categories

from . import VERSION
from .schemas import Artifact
from .migrations import BUSY_MS, SCHEMA_VERSION, begin_write, migrate, version

ACTIVE = {"running", "paused", "queued", "cancelling"}
TERMINAL = {"success", "partial", "failed", "cancelled"}
HEAVY_FIELDS = {"input_snapshot", "logs", "report", "packets", "items", "files", "pending_files"}


class APIError(Exception):
    def __init__(self, status_code: int, code: str, message: str, details: Any = None):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def encode(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def new_id() -> str:
    return uuid.uuid4().hex


def atomic_bytes(path: Path, data: bytes) -> None:
    tmp = path.with_name(new_id() + ".tmp")
    try:
        tmp.write_bytes(data)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def project_record(values: dict) -> dict:
    created = now()
    return {**values, "id": new_id(), "created_at": created, "updated_at": created}


def public_task(task: dict) -> dict:
    return {key: value for key, value in task.items() if key not in {"files", "pending_files"}}


def checked_path(root: Path, name: str) -> Path:
    if not name or "\\" in name or ":" in name or any(
        part in {"", ".", ".."} or part.endswith((" ", ".")) for part in name.split("/")
    ):
        raise APIError(400, "BAD_PATH", "文件名无效")
    path = (root / name).resolve()
    if not path.is_relative_to(root) or path == root:
        raise APIError(400, "BAD_PATH", "文件超出任务目录")
    return path


class Store:
    """One service instance owns its data directory. Writers use short transactions."""

    def __init__(self, root: Path):
        self.root = Path(root).resolve()
        self.db_path = self.root / "studio.sqlite3"
        self.artifacts = self.root / "artifacts"
        self._init_lock = threading.Lock()
        self._ready = False
        self.file_lock = threading.RLock()
        self.downloads: dict[str, int] = {}
        self.reserve_bytes = max(0, int(os.environ.get('TXT2PCAP_RESERVE_MIB', '32'))) * 1024**2

    @contextmanager
    def connect(self, *, write=False):
        self.initialize()
        db = sqlite3.connect(self.db_path, timeout=BUSY_MS / 1000)
        try:
            with db:
                db.execute("PRAGMA foreign_keys=ON")
                db.execute(f"PRAGMA busy_timeout={BUSY_MS}")
                if write:
                    begin_write(db)
                yield db
        finally:
            db.close()

    def initialize(self) -> None:
        with self._init_lock:
            if self._ready:
                return
            self.artifacts.mkdir(exist_ok=True, parents=True)
            if self.artifacts.resolve() != self.artifacts:
                raise RuntimeError("制品目录指向其他位置")
            db = sqlite3.connect(self.db_path, timeout=BUSY_MS / 1000)
            try:
                with db:
                    db.execute("PRAGMA foreign_keys=ON")
                    migrate(db, self.db_path)
                    default = project_record({"name": "默认项目", "description": "", "tags": [], "defaults": {}})
                    default["id"] = "default"
                    db.execute("INSERT OR IGNORE INTO projects VALUES (?,?)", ("default", encode(default)))
                    # A stopped local process cannot keep running its in-process jobs.
                    for task_id, summary in db.execute("SELECT id,summary FROM tasks").fetchall():
                        if json.loads(summary)["status"] in ACTIVE:
                            task = self._read(db, "tasks", task_id)
                            if task["kind"] == "batch":
                                saved = [json.loads(row[0]) for row in db.execute(
                                    "SELECT item FROM batch_checkpoint WHERE task_id=? ORDER BY row_index", (task_id,)
                                )]
                                if saved:
                                    task.update(items=saved, completed=len(saved),
                                                succeeded=sum(i["status"] == "success" for i in saved),
                                                failed_count=sum(i["status"] == "failed" for i in saved),
                                                packet_count=sum(i["packet_count"] for i in saved))
                            task.update(status="failed", error_code="INTERRUPTED", finished_at=now(),
                                        error_message="服务已重启，任务中断，可重试")
                            task["logs"].append({"time": now(), "message": task["error_message"]})
                            self._write_task(db, task)
                    for key, raw in db.execute("SELECT id,doc FROM projects").fetchall():
                        self.expire_tasks(db, key, json.loads(raw).get("retention_days"))
                self._ready = True
            finally:
                db.close()
        self.drain_deletions()

    @staticmethod
    def _read(db, table: str, item_id: str, *, include_trash=False) -> dict:
        row = db.execute(f"SELECT doc FROM {table} WHERE id=?", (item_id,)).fetchone()
        if not row:
            raise APIError(404, "NOT_FOUND", "项目、模板或任务不存在")
        doc = json.loads(row[0])
        if table == "tasks" and doc.get("trashed_at") and not include_trash:
            raise APIError(404, "NOT_FOUND", "任务已移入回收站，请先恢复")
        return doc

    def list_projects(self) -> list[dict]:
        with self.connect() as db:
            return [json.loads(row[0]) for row in db.execute("SELECT doc FROM projects ORDER BY rowid")]

    def get_project(self, project_id: str) -> dict:
        with self.connect() as db:
            return self._read(db, "projects", project_id)

    def create_project(self, values: dict) -> dict:
        project = project_record(values)
        self.import_records(project, [], [])
        return project

    def update_project(self, project_id: str, values: dict) -> dict:
        with self.connect(write=True) as db:
            project = self._read(db, "projects", project_id)
            project.update(values, updated_at=now())
            db.execute("UPDATE projects SET doc=? WHERE id=?", (encode(project), project_id))
            return project

    def import_records(self, project: dict, templates: list[dict], tasks: list[dict]) -> None:
        with self.connect(write=True) as db:
            db.execute("INSERT INTO projects VALUES (?,?)", (project["id"], encode(project)))
            for template in templates:
                db.execute("INSERT INTO templates VALUES (?,?,?)",
                           (template["id"], project["id"], encode(template)))
            for task in tasks:
                self._write_task(db, task, create=True)

    def delete_project(self, project_id: str) -> None:
        if project_id == "default":
            raise APIError(409, "DEFAULT_PROJECT", "请保留默认项目")
        with self.file_lock, self.connect(write=True) as db:
            self._read(db, "projects", project_id)
            rows = db.execute("SELECT id,summary FROM tasks WHERE project_id=?", (project_id,)).fetchall()
            if any(json.loads(summary)["status"] in ACTIVE or task_id in self.downloads for task_id, summary in rows):
                raise APIError(409, "PROJECT_BUSY", "请先等待任务或下载结束")
            if any(json.loads(summary).get("favorite") for _, summary in rows):
                raise APIError(409, "TASK_PROTECTED", "项目内有收藏任务，请先在任务中心取消收藏")
            db.executemany("INSERT OR IGNORE INTO pending_deletions VALUES (?)", [(row[0],) for row in rows])
            db.execute("DELETE FROM projects WHERE id=?", (project_id,))
        self.drain_deletions()

    def drain_deletions(self) -> None:
        """Only remove directories explicitly queued by a committed deletion."""
        with self.file_lock:
            with self.connect() as db:
                ids = db.execute("SELECT p.task_id, t.doc FROM pending_deletions p LEFT JOIN tasks t "
                                 "ON t.id=p.task_id").fetchall()
            completed = []
            for key, doc in ids:
                if key in self.downloads:
                    continue
                try:
                    path = self.task_dir(key)
                    if doc is not None:
                        # A config-only task is still visible. Retry incomplete file removals
                        # on startup without ever deleting its config or following a directory.
                        task = json.loads(doc)
                        if not task.get("config_only"):
                            continue
                        for name in task.get("pending_files", []):
                            entry = path / name
                            if (name == "config.json" or entry.parent != path or entry.is_symlink()
                                    or checked_path(path, name) != entry):
                                raise APIError(400, "BAD_PATH", "待清理文件路径无效")
                            if entry.is_file():
                                entry.unlink()
                    elif path.exists():
                        shutil.rmtree(path)
                    completed.append((key,))
                except (OSError, APIError):
                    continue
            if completed:
                with self.connect(write=True) as db:
                    for (key,) in completed:
                        row = db.execute("SELECT doc FROM tasks WHERE id=?", (key,)).fetchone()
                        if row:
                            task = json.loads(row[0])
                            task.pop("pending_files", None)
                            self._write_task(db, task)
                    db.executemany("DELETE FROM pending_deletions WHERE task_id=?", completed)

    @contextmanager
    def hold_files(self, task_id: str):
        with self.file_lock:
            self.downloads[task_id] = self.downloads.get(task_id, 0) + 1
        try:
            yield
        finally:
            with self.file_lock:
                self.downloads[task_id] -= 1
                if not self.downloads[task_id]:
                    del self.downloads[task_id]

    def checkpoint(self, task_id: str, item: dict) -> None:
        with self.connect(write=True) as db:
            db.execute("INSERT OR REPLACE INTO batch_checkpoint VALUES (?,?,?,?)",
                       (task_id, item["index"], encode(item), now()))

    @staticmethod
    def history_rows(db, project_id: str) -> list[dict]:
        return [json.loads(r[0]) for r in db.execute(
            "SELECT summary FROM tasks WHERE project_id=? ORDER BY rowid DESC", (project_id,))]

    def protected_ids(self, rows: list[dict]) -> set[str]:
        # A queued/paused repair can be waiting to reuse its parent's files.
        parents = {t["source_task_id"] for t in rows if t["status"] in ACTIVE and t.get("source_task_id")}
        return parents | set(self.downloads) | {
            t["id"] for t in rows if t["status"] not in TERMINAL or t.get("favorite")}

    @staticmethod
    def older_than(task: dict, cutoff: datetime, *, retention=False) -> bool:
        try:
            stamp = task.get("restored_at") if retention else None
            return datetime.fromisoformat(stamp or task["finished_at"]) <= cutoff
        except (KeyError, ValueError, TypeError):
            return False

    def recycle(self, db, ids: list[str], *, restore=False) -> None:
        stamp = now()
        for key in ids:
            task = self._read(db, "tasks", key, include_trash=True)
            if restore:
                task.pop("trashed_at", None)
                task["restored_at"] = stamp
            else:
                task["trashed_at"] = stamp
            self._write_task(db, task)

    def expire_tasks(self, db, project_id: str, days: int | None) -> None:
        if days not in (7, 30, 90):
            return
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        rows = self.history_rows(db, project_id)
        protected = self.protected_ids(rows)
        self.recycle(db, [t["id"] for t in rows if t["id"] not in protected and not t.get("trashed_at")
                          and self.older_than(t, cutoff, retention=True)])

    @staticmethod
    def purge(db, project_id: str, ids: list[str], total_bytes: int) -> None:
        db.executemany("INSERT OR IGNORE INTO pending_deletions VALUES (?)", [(key,) for key in ids])
        db.executemany("DELETE FROM tasks WHERE id=? AND project_id=?", [(key, project_id) for key in ids])
        db.execute("INSERT INTO cleanup_log VALUES (?,?,?,?)", (now(), project_id, len(ids), total_bytes))

    def cleanup(self, project_id: str, days: int, confirmed: list[str] | None = None) -> dict:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        with self.file_lock:
            with self.connect(write=confirmed is not None) as db:
                self._read(db, "projects", project_id)
                ids = []
                total_bytes = 0
                rows = self.history_rows(db, project_id)
                protected = self.protected_ids(rows)
                for task in reversed(rows):
                    key = task["id"]
                    if key in protected or task.get("trashed_at") or not self.older_than(task, cutoff):
                        continue
                    ids.append(key)
                    total_bytes += sum(p.stat().st_size for p in self.task_dir(key).rglob("*") if p.is_file())
                if confirmed is not None:
                    if not ids or sorted(ids) != sorted(confirmed):
                        raise APIError(409, "CLEANUP_CHANGED", "可清理的任务已改变，请重新预览")
                    self.purge(db, project_id, ids, total_bytes)
            if confirmed is not None:
                self.drain_deletions()
            return {"task_ids": ids, "count": len(ids), "bytes": total_bytes, "deleted": confirmed is not None}

    def list_templates(self, project_id: str = "default", *, compact: bool = False) -> list[dict]:
        from .templates import builtins

        with self.connect() as db:
            self._read(db, "projects", project_id)
            rows = db.execute("SELECT doc FROM templates WHERE project_id=? ORDER BY rowid DESC", (project_id,))
            templates = builtins()
            templates.extend(json.loads(row[0]) for row in rows)
            if compact:
                for template in templates:
                    template.pop('scenario', None)
            return templates

    def get_template(self, template_id: str, project_id: str = "default") -> dict:
        from .templates import builtins

        with self.connect() as db:
            self._read(db, 'projects', project_id)
            if re.fullmatch(r'[0-9a-f]{32}', template_id):
                row = db.execute('SELECT doc FROM templates WHERE id=? AND project_id=?',
                                 (template_id, project_id)).fetchone()
                if row:
                    return json.loads(row[0])
            else:
                for template in builtins():
                    if template['id'] == template_id:
                        return template
        raise APIError(404, "TEMPLATE_NOT_FOUND", "当前项目中找不到此模板")

    def save_template(self, template: dict, *, create: bool = True) -> dict:
        with self.connect(write=True) as db:
            project_id = template["project_id"]
            self._read(db, "projects", project_id)
            if create:
                db.execute("INSERT INTO templates VALUES (?,?,?)",
                           (template["id"], project_id, encode(template)))
            else:
                current = self._read(db, "templates", template["id"])
                if current["project_id"] != project_id:
                    raise APIError(409, "SCOPE_MISMATCH", "模板所属项目不能修改")
                # Version allocation and the write must serialize concurrent edits.
                template["version"] = f"1.{int(current['version'].split('.')[1]) + 1}"
                db.execute("UPDATE templates SET doc=? WHERE id=?", (encode(template), template["id"]))
        return template

    def delete_template(self, template_id: str) -> None:
        with self.connect(write=True) as db:
            self._read(db, "templates", template_id)
            db.execute("DELETE FROM templates WHERE id=?", (template_id,))

    def task_dir(self, task_id: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{32}", task_id):
            raise APIError(404, "NOT_FOUND", "任务不存在")
        path = self.artifacts / task_id
        if path.resolve() != path:
            raise APIError(400, "BAD_PATH", "任务目录无效")
        return path

    @staticmethod
    def _write_task(db, task: dict, *, create=False) -> None:
        summary = {k: v for k, v in task.items() if k not in HEAVY_FIELDS}
        # The report file already contains the packet timeline, including the full
        # hex dump. Keep only metadata in SQLite and load that file on demand.
        doc = task
        if task["kind"] != "batch" and "report" in task["files"]:
            doc = {**task, "packets": [], "report": None}
        if create:
            db.execute("INSERT INTO tasks VALUES (?,?,?,?)",
                       (task["id"], task["project_id"], encode(doc), encode(summary)))
        else:
            db.execute("UPDATE tasks SET doc=?, summary=? WHERE id=?",
                       (encode(doc), encode(summary), task["id"]))

    def new_task(self, kind: str, project_id: str, name: str, snapshot: dict,
                 seed: int | None = None, template_id: str | None = None, **extras) -> dict:
        self.initialize()
        if shutil.disk_usage(self.artifacts).free <= self.reserve_bytes:
            raise APIError(507, 'LOW_DISK_SPACE', '可用磁盘空间低于预留值，请先清理历史任务')
        task_id = new_id()
        started = now()
        task = {
            "id": task_id, "task_id": task_id, "kind": kind, "name": name,
            "project_id": project_id, "template_id": template_id,
            "input_snapshot": snapshot, "random_seed": seed,
            "sensitive_categories": sensitive_categories(encode(snapshot).encode()),
            "engine_version": VERSION, "scapy_version": scapy.__version__,
            "status": "running", "started_at": started, "finished_at": None,
            "artifact_path": None, "validation_report_path": None,
            "error_code": None, "error_message": None, "protocol": snapshot.get("protocol", kind),
            "filename": None, "packet_count": 0, "downloads": {}, "files": {}, "report": None, "packets": [],
            "logs": [{"time": started, "message": "任务已创建"}], **extras,
        }
        folder = self.task_dir(task_id)
        created = False
        try:
            with self.file_lock, self.connect(write=True) as db:
                project = self._read(db, "projects", project_id)
                if task.get("source_task_id"):
                    source = self._read(db, "tasks", task["source_task_id"])
                    if source["project_id"] != project_id:
                        raise APIError(409, "SCOPE_MISMATCH", "复用源任务不属于当前项目")
                folder.mkdir()
                created = True
                self._write_task(db, task, create=True)
                self.expire_tasks(db, project_id, project.get("retention_days"))
        except Exception:
            if created:
                folder.rmdir()
            raise
        return task

    def list_tasks(self, project_id: str | None = None) -> list[dict]:
        with self.connect() as db:
            if project_id is None:
                rows = db.execute("SELECT summary FROM tasks ORDER BY rowid DESC")
            else:
                self._read(db, "projects", project_id)
                rows = db.execute("SELECT summary FROM tasks WHERE project_id=? ORDER BY rowid DESC", (project_id,))
            return [task for row in rows if not (task := json.loads(row[0])).get("trashed_at")]

    def task_summary(self, task_id: str) -> dict:
        """Read the existing lightweight row without loading any snapshots or report files."""
        with self.connect() as db:
            row = db.execute("SELECT summary FROM tasks WHERE id=?", (task_id,)).fetchone()
        if row is None or (task := json.loads(row[0])).get("trashed_at"):
            raise APIError(404, "NOT_FOUND", "任务不存在")
        return task

    def get_task(self, task_id: str, *, include_report=True) -> dict:
        with self.connect() as db:
            task = self._read(db, "tasks", task_id)
        if include_report and task["kind"] != "batch" and "report" in task["files"]:
            path = self.download_path(task, "report")
            try:
                report = json.loads(path.read_bytes())
                task.update(packets=report.pop("packets"), report=report)
            except (KeyError, ValueError, TypeError, AttributeError, RecursionError) as exc:
                raise APIError(500, "DAMAGED_REPORT", "本地验证报告已损坏") from exc
        return task

    def update_task(self, task_id: str, *, publish: dict[str, str] | None = None, **fields) -> dict:
        with self.connect(write=True) as db:
            task = self._read(db, "tasks", task_id)
            for key, filename in (publish or {}).items():
                self.link_file(task, key, filename)
            if "status" in fields and fields["status"] not in ACTIVE:
                fields.setdefault("finished_at", now())
                if 'stage' in task:
                    fields['stage'] = fields['status']
                if task["kind"] == "batch":
                    db.execute("DELETE FROM batch_checkpoint WHERE task_id=?", (task_id,))
            task.update(fields)
            self._write_task(db, task)
            return task

    def log(self, task_id: str, message: str) -> None:
        with self.connect(write=True) as db:
            task = self._read(db, "tasks", task_id)
            task["logs"].append({"time": now(), "message": message})
            self._write_task(db, task)

    def save_json(self, task_id: str, filename: str, obj: Any) -> Path:
        path = checked_path(self.task_dir(task_id), filename)
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_bytes(path, encode(obj).encode())
        return path

    def add_file(self, task_id: str, key: str, filename: str) -> str:
        task = self.update_task(task_id, publish={key: filename})
        return task["downloads"][key]

    def link_file(self, task: dict, key: str, filename: str) -> None:
        task_id = task["id"]
        name = Path(filename).as_posix()
        path = checked_path(self.task_dir(task_id), name)
        if not re.fullmatch(r"[A-Za-z0-9_-]+", key) or not path.is_file():
            raise APIError(404, "FILE_NOT_FOUND", "文件不存在")
        url = f"/api/tasks/{task_id}/files/{key}"
        artifact = Artifact(key=key, url=url, filename=path.name, size=path.stat().st_size)
        task.setdefault("artifacts", {})[key] = artifact.model_dump()
        task["files"][key] = name
        task["downloads"][key] = url
        if key in {"pcap", "zip"}:
            task["artifact_path"] = url
        elif key == "report":
            task["validation_report_path"] = url

    def download_path(self, task: dict, key: str) -> Path:
        name = task["files"].get(key)
        if name:
            path = checked_path(self.task_dir(task["id"]), name)
            if path.is_file():
                return path
        raise APIError(404, "FILE_NOT_FOUND", "文件不存在或尚未完成")

    def readiness(self) -> dict:
        """Probe the actual data directory and writer, with a short lock budget."""
        evidence = {"ready": False, "schema_version": None, "database": False,
                    "artifacts_writable": False, "free_bytes": None, "pending_deletions": None}
        try:
            self.initialize()
            with self.connect() as db:
                db.execute("PRAGMA busy_timeout=200")
                evidence["schema_version"] = version(db)
                db.execute("BEGIN IMMEDIATE")
                db.execute("UPDATE schema_version SET version=version")
                evidence["pending_deletions"] = db.execute("SELECT COUNT(*) FROM pending_deletions").fetchone()[0]
                db.rollback()
                evidence["database"] = True
        except (sqlite3.Error, OSError, ValueError, RuntimeError):
            pass
        try:
            evidence["free_bytes"] = shutil.disk_usage(self.artifacts).free
            if self.artifacts.resolve() == self.artifacts:
                with tempfile.NamedTemporaryFile(dir=self.artifacts, prefix=".ready-") as probe:
                    probe.write(b"1")
                    probe.flush()
                evidence["artifacts_writable"] = True
        except OSError:
            pass
        evidence['reserve_bytes'] = self.reserve_bytes
        evidence["ready"] = (evidence["database"] and evidence["schema_version"] == SCHEMA_VERSION
                             and evidence["artifacts_writable"] and evidence["free_bytes"] > self.reserve_bytes)
        return evidence
