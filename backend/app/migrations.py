"""Single-process SQLite migrations. Never mark an incomplete upgrade as current."""

from __future__ import annotations

import sqlite3
import time
from contextlib import closing
from pathlib import Path

SCHEMA_VERSION = 3
BUSY_MS = 500
RETRIES = 4


def begin_write(db: sqlite3.Connection) -> None:
    # Only retry acquisition. Replaying the caller's writes could duplicate files.
    for attempt in range(RETRIES + 1):
        try:
            db.execute("BEGIN IMMEDIATE")
            return
        except sqlite3.OperationalError as exc:
            code = getattr(exc, "sqlite_errorcode", 0) & 255
            if code not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED) or attempt == RETRIES:
                raise
            time.sleep(0.025 * 2**attempt)


def version(db: sqlite3.Connection) -> int:
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_version'").fetchone():
        return 0
    rows = db.execute("SELECT version FROM schema_version LIMIT 2").fetchall()
    if len(rows) != 1 or type(rows[0][0]) is not int or not 0 <= rows[0][0] <= SCHEMA_VERSION:
        raise ValueError("数据库版本无效或高于当前程序版本，请使用兼容版本打开")
    return rows[0][0]


def _baseline(db: sqlite3.Connection) -> None:
    db.execute("CREATE TABLE IF NOT EXISTS schema_version(version INTEGER NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY, doc TEXT NOT NULL)")
    db.execute("""CREATE TABLE IF NOT EXISTS templates(
        id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        doc TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS tasks(
        id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        doc TEXT NOT NULL, summary TEXT NOT NULL)""")
    db.execute("CREATE INDEX IF NOT EXISTS task_project ON tasks(project_id)")
    db.execute("DELETE FROM schema_version")
    db.execute("INSERT INTO schema_version VALUES (1)")


def _lifecycle(db: sqlite3.Connection) -> None:
    db.execute("CREATE TABLE pending_deletions(task_id TEXT PRIMARY KEY)")
    db.execute("""CREATE TABLE cleanup_log(
        created_at TEXT NOT NULL, project_id TEXT NOT NULL, task_count INTEGER NOT NULL,
        byte_count INTEGER NOT NULL)""")
    db.execute("""CREATE TABLE batch_checkpoint(
        task_id TEXT REFERENCES tasks(id) ON DELETE CASCADE, row_index INTEGER NOT NULL,
        item TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY(task_id, row_index))""")
    db.execute("UPDATE schema_version SET version=2")


def _drafts(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE draft_versions(
        project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        draft_id TEXT NOT NULL, revision INTEGER NOT NULL, name TEXT NOT NULL,
        updated_at TEXT NOT NULL, doc TEXT NOT NULL,
        PRIMARY KEY(project_id, draft_id, revision))""")
    db.execute("UPDATE schema_version SET version=3")


def migrate(db: sqlite3.Connection, path: Path) -> None:
    old = version(db)
    if old < SCHEMA_VERSION and db.execute("SELECT 1 FROM sqlite_master WHERE type='table'").fetchone():
        backup = path.with_name(f"studio-v{old}-{time.time_ns()}.sqlite3.bak")
        with closing(sqlite3.connect(backup)) as target:
            db.backup(target)
            if target.execute("PRAGMA quick_check").fetchone() != ("ok",):
                raise sqlite3.DatabaseError("数据库备份校验失败")
    db.execute("PRAGMA journal_mode=WAL")
    begin_write(db)
    for step in (_baseline, _lifecycle, _drafts)[version(db) :]:
        step(db)
    # Catch incompatible legacy tables within the same transaction as the DDL.
    db.execute("SELECT id,doc FROM projects LIMIT 0")
    db.execute("SELECT id,project_id,doc FROM templates LIMIT 0")
    db.execute("SELECT id,project_id,doc,summary FROM tasks LIMIT 0")
    db.execute("SELECT project_id,draft_id,revision,name,updated_at,doc FROM draft_versions LIMIT 0")
    if version(db) != SCHEMA_VERSION or db.execute("PRAGMA foreign_key_check").fetchone():
        raise sqlite3.DatabaseError("数据库结构或项目关联校验失败")
