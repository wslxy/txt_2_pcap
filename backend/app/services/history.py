"""Project-local history operations. Confirm exactly the rows and bytes shown in the preview."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal

from fastapi import APIRouter
from pydantic import Field, model_validator

from ..schemas import RequestModel
from ..store import ACTIVE, APIError, Store, encode, now
from .capture_io import generation_snapshot, verified_capture

Id = Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")]
Fingerprint = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class Favorite(RequestModel):
    task_id: Id
    favorite: bool = Field(strict=True)


class Retention(RequestModel):
    days: int = Field(strict=True)
    fingerprint: Fingerprint | None = None

    @model_validator(mode="after")
    def valid_days(self):
        if self.days not in {0, 7, 30, 90}:
            raise ValueError("保留时间可设为永久、7 天、30 天或 90 天")
        return self


class Change(RequestModel):
    action: Literal["trash", "restore", "purge", "deduplicate", "files", "cleanup"]
    task_ids: list[Id] = Field(default_factory=list, max_length=5000)
    days: int | None = Field(default=None, strict=True, ge=0, le=36500)
    fingerprint: Fingerprint | None = None

    @model_validator(mode="after")
    def valid_scope(self):
        if self.action == "cleanup":
            if self.days is None or self.task_ids:
                raise ValueError("按天清理只能指定保留天数")
        elif self.days is not None or not self.task_ids or len(self.task_ids) != len(set(self.task_ids)):
            raise ValueError("请选择不重复的任务，不要同时指定保留天数")
        return self


def _inventory(store: Store, key: str) -> list[tuple[str, int, int]]:
    folder = store.task_dir(key)
    entries = []
    for item in folder.rglob("*"):
        if not item.is_symlink() and item.is_file() and item.resolve().is_relative_to(folder):
            info = item.stat()
            entries.append((item.relative_to(folder).as_posix(), info.st_size, info.st_mtime_ns))
    return sorted(entries)


def _display(task: dict, size: int) -> dict:
    return {"id": task["id"], "name": task["name"], "kind": task["kind"], "bytes": size,
            "filename": task.get("filename"), "finished_at": task["finished_at"],
            "trashed_at": task.get("trashed_at"), "config_only": bool(task.get("config_only"))}


def _changed():
    return APIError(409, "HISTORY_CHANGED", "任务、保护状态或文件已改变，未执行操作，请重新预览")


def _removable(task: dict) -> set[str]:
    return {name for key, name in task["files"].items() if key in {"pcap", "report", "markdown"}} | {"timeline.json"}


def _config_only(store, db, key: str) -> None:
    task = store._read(db, "tasks", key)
    try:
        generation_snapshot(task)
        config = store.download_path(task, "config")
        if (config.name != "config.json" or config.stat().st_size > 4 * 1024**2
                or json.loads(config.read_bytes()) != task["input_snapshot"]):
            raise ValueError
    except (ValueError, TypeError, APIError, KeyError, OSError) as exc:
        raise APIError(409, "CONFIG_DAMAGED", "配置快照与文件不一致，已中止清理") from exc
    task["pending_files"] = sorted(_removable(task))
    for name in ("files", "downloads", "artifacts"):
        task[name] = {k: v for k, v in task.get(name, {}).items() if k == "config"}
    task.update(config_only=True, filename=None, capture_sha256=None, artifact_path=None,
                validation_report_path=None, report=None, packets=[])
    task["logs"].append({"time": now(), "message": "已移除抓包和报告，保留生成配置"})
    store._write_task(db, task)
    db.execute("INSERT INTO pending_deletions VALUES (?)", (key,))


def _keep_ids(rows: list[dict], protected: set[str]) -> set[str]:
    # Rows are newest first. Prefer a protected copy over an unprotected one,
    # then the generation task (it contains a reusable configuration).
    groups: dict[str, list[dict]] = {}
    keep = set()
    for row in rows:
        digest = row.get("capture_sha256")
        if digest and "pcap" in row["downloads"]:
            groups.setdefault(digest, []).append(row)
        else:
            keep.add(row["id"])
    for group in groups.values():
        retained = max(group, key=lambda t: (t["id"] in protected, t["kind"] == "generate"))
        keep.add(retained["id"])
    return keep


def _process(store: Store, db, project: str, body: Change | Retention):
    settings = store._read(db, "projects", project)
    rows = store.history_rows(db, project)
    protected = store.protected_ids(rows)
    policy = isinstance(body, Retention)
    action = "retention" if policy else body.action
    bin_only = action in {"restore", "purge"}
    scope = [r for r in rows if bool(r.get("trashed_at")) == bin_only]
    if policy or action == "cleanup":
        cutoff = datetime.now(timezone.utc) - timedelta(days=body.days)
        scope = [t for t in scope if (body.days or not policy) and store.older_than(t, cutoff, retention=policy)]
    else:
        requested = set(body.task_ids)
        scope = [r for r in scope if r["id"] in requested]
        if len(scope) != len(requested):
            if body.fingerprint:
                raise _changed()
            raise APIError(404, "NOT_FOUND", "当前项目或所选区域中找不到部分任务，请刷新")
    keep = _keep_ids(scope, protected) if action == "deduplicate" else set()
    details, skipped, ids = [], [], []
    digest = hashlib.sha256(encode([project, action, body.days, settings.get("retention_days", 0)]).encode())
    for row in scope:
        key = row["id"]
        reason = None
        if key in protected:
            reason = "已收藏" if row.get("favorite") else "任务正在运行、下载或复用中"
        elif key in keep:
            reason = "保留原件或未找到可合并的副本"
        elif action == "files" and (row["kind"] != "generate" or row["status"] != "success"
                                     or not {"config", "pcap"}.issubset(row["downloads"])):
            reason = "仅成功的单次生成任务可保留配置"
        if action == "deduplicate" and row.get("capture_sha256") and "pcap" in row["downloads"]:
            source = store._read(db, "tasks", key)
            verified_capture(source, store.download_path(source, "pcap"))
        # Do not walk a live batch. It may be writing or replacing files while a
        # user reviews a wider selection, and must not block unrelated operations.
        inventory = [] if reason else _inventory(store, key)
        digest.update(encode([row, reason, inventory]).encode())
        if reason:
            skipped.append({"id": key, "name": row["name"], "reason": reason})
            continue
        if action == "files":
            removable = _removable(store._read(db, "tasks", key))
            inventory = [item for item in inventory if item[0] in removable]
        ids.append(key)
        details.append(_display(row, sum(file[1] for file in inventory)))
    size = sum(item["bytes"] for item in details)
    fingerprint = digest.hexdigest()
    if body.fingerprint:
        if body.fingerprint != fingerprint or (not ids and not policy):
            raise _changed()
        if policy:
            settings.update(retention_days=body.days, updated_at=now())
            db.execute("UPDATE projects SET doc=? WHERE id=?", (encode(settings), project))
        if action in {"purge", "cleanup"}:
            store.purge(db, project, ids, size)
        elif action == "files":
            for key in ids:
                _config_only(store, db, key)
            db.execute("INSERT INTO cleanup_log VALUES (?,?,?,?)", (now(), project, len(ids), size))
        else:
            store.recycle(db, ids, restore=action == "restore")
    return {"action": action, "count": len(ids), "task_ids": ids, "bytes": size, "tasks": details,
            "skipped": skipped, "fingerprint": fingerprint, "applied": bool(body.fingerprint)}


def register_history(api: APIRouter, store: Store) -> None:
    route = "/projects/{project_id}/history"

    @api.get(route)
    def history(project_id: str):
        with store.file_lock, store.connect() as db:
            settings = store._read(db, "projects", project_id)
            rows = store.history_rows(db, project_id)
            locked = store.protected_ids(rows)
            sizes, trash = {}, []
            for row in rows:
                if row["status"] in ACTIVE:
                    continue
                key = row["id"]
                try:
                    size = sum(file[1] for file in _inventory(store, key))
                except (OSError, APIError):
                    locked.add(key)
                    continue
                if row.get("trashed_at"):
                    trash.append(_display(row, size))
                else:
                    sizes[key] = size
            return {"retention_days": settings.get("retention_days", 0), "trash": trash, "sizes": sizes,
                    "busy": any(row["status"] in ACTIVE or row["id"] in store.downloads for row in rows),
                    "protected_ids": sorted(locked.intersection(t["id"] for t in rows)),
                    "trash_bytes": sum(t["bytes"] for t in trash), "bytes": sum(sizes.values())}

    @api.post(route + "/favorite")
    def favorite(project_id: str, body: Favorite):
        with store.file_lock, store.connect(write=True) as db:
            task = store._read(db, "tasks", body.task_id)
            if task["project_id"] != project_id:
                raise APIError(404, "NOT_FOUND", "当前项目没有这个任务")
            task["favorite"] = body.favorite
            store._write_task(db, task)
            return {"id": body.task_id, "favorite": body.favorite}

    def change(project_id, body):
        with store.file_lock:
            with store.connect(write=bool(body.fingerprint)) as db:
                result = _process(store, db, project_id, body)
            if result["applied"] and result["action"] in {"purge", "files", "cleanup"}:
                store.drain_deletions()
                with store.connect() as db:
                    pending = {row[0] for row in db.execute("SELECT task_id FROM pending_deletions")}
                    result["pending"] = len(pending.intersection(result["task_ids"]))
            return result

    @api.post(route)
    def manage(project_id: str, body: Change):
        """Preview a project-scoped task selection, then confirm using the returned fingerprint."""
        return change(project_id, body)

    @api.post(route + "/retention")
    def retention(project_id: str, body: Retention):
        """0 disables expiration. Other supported values only send old tasks to the recycle bin."""
        return change(project_id, body)
