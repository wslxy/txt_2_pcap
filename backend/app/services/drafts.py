"""Explicit, versioned local drafts. List operations never return packet contents."""
from __future__ import annotations

import json
import shutil

from fastapi import APIRouter, Query
from pydantic import Field

from packet_engine import SessionSpec
from ..schemas import Name, RequestModel
from ..store import APIError, Store, encode, new_id, now

HISTORY = 10
MAX_DRAFT_BYTES = 2 * 1024 * 1024


class DraftInput(RequestModel):
    name: Name
    scenario: SessionSpec
    expert: bool = False
    revision: int = Field(default=0, ge=0, le=2**31 - 1, strict=True)


def _current(db, project_id, draft_id):
    row = db.execute("SELECT MAX(revision) FROM draft_versions WHERE project_id=? AND draft_id=?",
                     (project_id, draft_id)).fetchone()
    if row[0] is None:
        raise APIError(404, "DRAFT_NOT_FOUND", "当前项目中找不到该草稿")
    return row[0]


def _confirm(current, expected):
    if current != expected:
        raise APIError(409, "DRAFT_CONFLICT", "另一窗口已更新草稿，请另存副本或重新打开最新版本")


def _item(row):
    return dict(zip(("id", "revision", "name", "updated_at"), row, strict=True))


def register_drafts(api: APIRouter, store: Store):
    base = "/projects/{project_id}/drafts"

    @api.get(base)
    def list_drafts(project_id: str):
        with store.connect() as db:
            store._read(db, "projects", project_id)
            rows = db.execute("""SELECT draft_id, revision, name, updated_at FROM draft_versions d
                WHERE project_id=? AND revision=(SELECT MAX(v.revision) FROM draft_versions v
                WHERE v.project_id=d.project_id AND v.draft_id=d.draft_id) ORDER BY updated_at DESC""", (project_id,))
            return [_item(row) for row in rows]

    def save(project_id: str, body: DraftInput, draft_id: str | None = None):
        content = encode(body.model_dump(mode="json", include={"scenario", "expert"}))
        size = len(content.encode())
        if size > MAX_DRAFT_BYTES:
            raise APIError(413, "DRAFT_TOO_LARGE", "单份草稿配置最多 2 MiB，请减少正文或逐包编辑内容")
        if shutil.disk_usage(store.root).free <= store.reserve_bytes + size:
            raise APIError(507, "LOW_DISK_SPACE", "本机空间不足，未保存草稿")
        stamp = now()
        with store.connect(write=True) as db:
            store._read(db, "projects", project_id)
            if draft_id is None:
                used = db.execute("SELECT COUNT(DISTINCT draft_id) FROM draft_versions WHERE project_id=?",
                                  (project_id,)).fetchone()[0]
                if used >= 50:
                    raise APIError(409, "DRAFT_LIMIT", "每个项目最多 50 份草稿，请先清理不需要的草稿")
                draft_id, current = new_id(), 0
            else:
                current = _current(db, project_id, draft_id)
            _confirm(current, body.revision)
            version = current + 1
            db.execute("INSERT INTO draft_versions VALUES(?,?,?,?,?,?)",
                       (project_id, draft_id, version, body.name, stamp, content))
            db.execute("DELETE FROM draft_versions WHERE project_id=? AND draft_id=? AND revision<=?",
                       (project_id, draft_id, version - HISTORY))
        return _item((draft_id, version, body.name, stamp))

    @api.post(base, status_code=201)
    def create_draft(project_id: str, body: DraftInput):
        return save(project_id, body)

    @api.put(base + "/{draft_id}")
    def update_draft(project_id: str, draft_id: str, body: DraftInput):
        return save(project_id, body, draft_id)

    @api.get(base + "/{draft_id}")
    def read_draft(project_id: str, draft_id: str, revision: int | None = Query(None, ge=1, le=2**31-1)):
        with store.connect() as db:
            versions = [_item(row) for row in db.execute("""SELECT draft_id,revision,name,updated_at FROM draft_versions
                WHERE project_id=? AND draft_id=? ORDER BY revision DESC""", (project_id, draft_id))]
            version = next((r for r in versions if revision is None or r['revision'] == revision), None)
            if not version:
                raise APIError(404, "DRAFT_NOT_FOUND", "草稿或历史版本已不存在，请刷新列表")
            doc = db.execute("SELECT doc FROM draft_versions WHERE project_id=? AND draft_id=? AND revision=?",
                             (project_id, draft_id, version['revision'])).fetchone()
            if not doc:
                raise APIError(409, "DRAFT_CONFLICT", "草稿版本已更新，请刷新列表")
            return {**version, **json.loads(doc[0]), "versions": versions}

    @api.delete(base + "/{draft_id}")
    def delete_draft(project_id: str, draft_id: str, revision: int = Query(ge=1, le=2**31-1)):
        with store.connect(write=True) as db:
            _confirm(_current(db, project_id, draft_id), revision)
            db.execute("DELETE FROM draft_versions WHERE project_id=? AND draft_id=?", (project_id, draft_id))
        return {"deleted": draft_id}
