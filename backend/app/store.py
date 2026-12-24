"""SQLite metadata, atomic file publication and project-scoped artifact paths."""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import scapy

from . import VERSION
from .schemas import Artifact

ACTIVE = {"running", "paused", "queued", "cancelling"}
HEAVY_FIELDS = {"input_snapshot", "logs", "report", "packets", "items", "files"}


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
    return {key: value for key, value in task.items() if key != "files"}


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

    @contextmanager
    def connect(self, *, write=False):
        self.initialize()
        db = sqlite3.connect(self.db_path, timeout=15)
        try:
            with db:
                db.execute("PRAGMA foreign_keys=ON")
                if write:
                    db.execute("BEGIN IMMEDIATE")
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
            db = sqlite3.connect(self.db_path, timeout=15)
            try:
                with db:
                    db.executescript("""
                        PRAGMA journal_mode=WAL;
                        CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY, doc TEXT NOT NULL);
                        CREATE TABLE IF NOT EXISTS templates(
                            id TEXT PRIMARY KEY,
                            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                            doc TEXT NOT NULL
                        );
                        CREATE TABLE IF NOT EXISTS tasks(
                            id TEXT PRIMARY KEY,
                            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                            doc TEXT NOT NULL, summary TEXT NOT NULL
                        );
                        CREATE INDEX IF NOT EXISTS task_project ON tasks(project_id);
                    """)
                    default = project_record({"name": "默认项目", "description": "", "tags": [], "defaults": {}})
                    default["id"] = "default"
                    db.execute("INSERT OR IGNORE INTO projects VALUES (?,?)", ("default", encode(default)))
                    # A stopped local process cannot keep running its in-process jobs.
                    for task_id, summary in db.execute("SELECT id,summary FROM tasks").fetchall():
                        if json.loads(summary)["status"] in ACTIVE:
                            task = self._read(db, "tasks", task_id)
                            task.update(status="failed", error_code="INTERRUPTED", finished_at=now(),
                                        error_message="服务已重启，任务中断，可重试")
                            task["logs"].append({"time": now(), "message": task["error_message"]})
                            self._write_task(db, task)
                self._ready = True
            finally:
                db.close()

    @staticmethod
    def _read(db, table: str, item_id: str) -> dict:
        row = db.execute(f"SELECT doc FROM {table} WHERE id=?", (item_id,)).fetchone()
        if not row:
            raise APIError(404, "NOT_FOUND", "项目、模板或任务不存在")
        return json.loads(row[0])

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
        with self.connect(write=True) as db:
            self._read(db, "projects", project_id)
            rows = db.execute("SELECT id,summary FROM tasks WHERE project_id=?", (project_id,)).fetchall()
            if any(json.loads(summary)["status"] in ACTIVE for _, summary in rows):
                raise APIError(409, "PROJECT_BUSY", "请先等待或取消运行中的任务")
            db.execute("DELETE FROM projects WHERE id=?", (project_id,))
        for task_id, _ in rows:
            shutil.rmtree(self.task_dir(task_id), ignore_errors=True)

    def list_templates(self, project_id: str = "default") -> list[dict]:
        from .templates import builtins

        with self.connect() as db:
            self._read(db, "projects", project_id)
            rows = db.execute("SELECT doc FROM templates WHERE project_id=? ORDER BY rowid DESC", (project_id,))
            return builtins() + [json.loads(row[0]) for row in rows]

    def get_template(self, template_id: str, project_id: str = "default") -> dict:
        for template in self.list_templates(project_id):
            if template["id"] == template_id:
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
        task_id = new_id()
        started = now()
        task = {
            "id": task_id, "task_id": task_id, "kind": kind, "name": name,
            "project_id": project_id, "template_id": template_id,
            "input_snapshot": snapshot, "random_seed": seed,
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
            with self.connect(write=True) as db:
                self._read(db, "projects", project_id)
                folder.mkdir()
                created = True
                self._write_task(db, task, create=True)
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
            return [json.loads(row[0]) for row in rows]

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
