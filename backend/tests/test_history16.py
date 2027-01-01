"""Review, recovery, isolation, retention and immutable capture checks for task history."""
from __future__ import annotations

import io
import json
import time
from datetime import datetime, timedelta, timezone
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient

from backend.app.main import create_app
from backend.app.store import Store

ROOT = "/api/projects/default/history"


@pytest.fixture
def api(tmp_path):
    with TestClient(create_app(tmp_path / "history")) as client:
        yield client


def make(api, seed=42, project="default"):
    task = api.post("/api/generate", json={"project_id": project, "name": f"测试 {seed}",
                                         "scenario": {"seed": seed, "start_time": 110}}).json()
    assert task["status"] == "success"
    return task


def check(api, body, url=ROOT, expected=200):
    response = api.post(url, json=body)
    assert response.status_code == expected, response.text[:200]
    return response.json()


def apply(api, action, ids):
    body = {"action": action, "task_ids": ids}
    plan = check(api, body)
    assert not plan["applied"] and plan["count"] > 0
    actual = check(api, {**body, "fingerprint": plan["fingerprint"]})
    assert actual["applied"] and actual["tasks"] == plan["tasks"]
    return actual


def star(api, key, value=True, url=ROOT):
    assert check(api, {"task_id": key, "favorite": value}, url + "/favorite")["favorite"] == value


def archived(api):
    export = api.get("/api/projects/default/export")
    assert export.status_code == 200
    return export.content


def test_duplicate_preview_does_not_include_unique_task_and_keeps_generation(api):
    first, unique = make(api), make(api, seed=1)
    data = api.get(first["downloads"]["pcap"]).content
    duplicate = api.post("/api/validate", files={"file": ("改名.pcap", data)}).json()
    ids = [first["id"], duplicate["id"]]
    plan = check(api, {"action": "trash", "task_ids": ids})
    assert set(plan["task_ids"]) == set(ids) and plan["count"] == 2
    assert all(t["filename"] and t["bytes"] > 0 for t in plan["tasks"])
    result = apply(api, "deduplicate", ids)
    assert result["task_ids"] == [duplicate["id"]]
    assert {t["id"] for t in api.get("/api/tasks").json()} == {unique["id"], first["id"]}
    assert api.get(duplicate["downloads"]["pcap"]).status_code == 404
    assert api.get("/api/jobs/" + duplicate["id"] + "?summary=true").status_code == 404
    assert api.get("/api/analysis?left=" + duplicate["id"]).status_code == 404
    inventory = api.get(ROOT).json()
    assert inventory["trash_bytes"] == result["bytes"] > 0
    assert inventory["trash"][0]["id"] == duplicate["id"]
    assert "downloads" not in inventory["trash"][0]
    with ZipFile(io.BytesIO(archived(api))) as archive:
        assert not any(duplicate["id"] in name for name in archive.namelist())
    with TestClient(create_app(api.app.state.store.root)) as reopened:
        assert reopened.get(ROOT).json()["trash_bytes"] == result["bytes"]
        apply(reopened, "restore", [duplicate["id"]])
        assert reopened.get(duplicate["downloads"]["pcap"]).content == data
        assert not reopened.get(ROOT).json()["trash"]


def test_corrupt_duplicate_protects_remaining_copy(api):
    a, b = make(api), make(api)
    store = api.app.state.store
    path = store.download_path(store.get_task(b["id"]), "pcap")
    path.write_bytes(b"broken")
    denial = check(api, {"action": "deduplicate", "task_ids": [a["id"], b["id"]]}, expected=409)
    assert denial["code"] == "SOURCE_CORRUPT" and not api.get(ROOT).json()["trash"]


def test_changed_download_star_status_and_file_invalidate_confirmation(api):
    task = make(api)
    key = task["id"]
    store = api.app.state.store
    body = {"action": "trash", "task_ids": [key]}
    old = {**body, "fingerprint": check(api, body)["fingerprint"]}
    with store.hold_files(key):
        assert check(api, old, expected=409)["code"] == "HISTORY_CHANGED"
    star(api, key)
    assert check(api, old, expected=409)["code"] == "HISTORY_CHANGED"
    assert check(api, body)["count"] == 0 and not store.cleanup("default", 0)["task_ids"]
    star(api, key, False)
    current = {**body, "fingerprint": check(api, body)["fingerprint"]}
    (store.task_dir(key) / "report.md").write_bytes(b"changed")
    assert check(api, current, expected=409)["code"] == "HISTORY_CHANGED"
    assert check(api, {**current, "action": "files"}, expected=409)["code"] == "HISTORY_CHANGED"
    assert api.get(task["downloads"]["pcap"]).status_code == 200


def test_purge_only_trash_and_scope_checked_at_confirmation(api):
    task = make(api)
    key = task["id"]
    second = api.post("/api/projects", json={"name": "项目"}).json()["id"]
    other = make(api, project=second)
    check(api, {"action": "purge", "task_ids": [key]}, expected=404)
    check(api, {"action": "trash", "task_ids": [key, other["id"]]}, expected=404)
    check(api, {"task_id": other["id"], "favorite": True}, ROOT + "/favorite", 404)
    star(api, other["id"], url=f"/api/projects/{second}/history")
    assert api.delete("/api/projects/" + second).json()["code"] == "TASK_PROTECTED"
    apply(api, "trash", [key])
    assert not api.post("/api/projects/default/cleanup", json={"days": 0}).json()["count"]
    plan = check(api, {"action": "purge", "task_ids": [key]})
    apply(api, "restore", [key])
    check(api, {"action": "purge", "task_ids": [key], "fingerprint": plan["fingerprint"]}, expected=409)
    apply(api, "trash", [key])
    apply(api, "purge", [key])
    assert not api.app.state.store.task_dir(key).exists()
    assert not api.get(ROOT).json()["trash"]
    assert api.get(other["downloads"]["pcap"]).status_code == 200


def test_config_only_rebuild_and_archive_restore(api):
    task = make(api)
    raw = api.get(task["downloads"]["pcap"]).content
    upload = api.post("/api/validate", files={"file": ("note.pcap", raw)}).json()
    old = task["id"]
    info = apply(api, "files", [old, upload["id"]])
    assert info["task_ids"] == [old] and info["skipped"][0]["id"] == upload["id"]
    folder = api.app.state.store.task_dir(old)
    assert [p.name for p in folder.iterdir()] == ["config.json"]
    assert api.get(task["downloads"]["pcap"]).status_code == 404
    clean = api.get("/api/tasks/" + old).json()
    assert clean["config_only"] and clean["status"] == "success" and clean["report"] is None
    assert set(clean["downloads"]) == {"config"}
    assert not clean["capture_sha256"] and not clean["packets"]
    assert clean["input_snapshot"] == json.loads((folder / "config.json").read_bytes())
    star(api, old)
    project = api.post("/api/projects/import", files={"file": ("project.zip", archived(api))}).json()
    restored = next(t for t in api.get("/api/tasks?project_id=" + project["id"]).json() if t["kind"] == "generate")
    assert restored["config_only"] and restored["favorite"]
    rebuilt = api.post("/api/generate", json={"scenario": api.get(restored["downloads"]["config"]).json()}).json()
    assert api.get(rebuilt["downloads"]["pcap"]).content == raw


def test_config_only_verification_batch_rollback_and_retry_after_disk_lock(api, monkeypatch):
    task, damaged = make(api), make(api, seed=2)
    store = api.app.state.store
    folder = store.task_dir(task["id"])
    (store.task_dir(damaged["id"]) / "config.json").write_bytes(b"{}")
    body = {"action": "files", "task_ids": [task["id"], damaged["id"]]}
    plan = check(api, body)
    assert check(api, {**body, "fingerprint": plan["fingerprint"]}, expected=409)["code"] == "CONFIG_DAMAGED"
    assert api.get(task["downloads"]["pcap"]).status_code == 200
    with monkeypatch.context() as patch:
        patch.setattr(store, "drain_deletions", lambda: None)
        assert apply(api, "files", [task["id"]])["pending"] == 1
    assert (folder / "report.json").exists()
    Store(store.root).initialize()
    assert [p.name for p in folder.iterdir()] == ["config.json"]


def test_retention_opt_in_and_restored_tasks_have_new_grace_period(api):
    store = api.app.state.store
    tasks = [make(api, i)["id"] for i in range(5)]
    old = (datetime.now(timezone.utc) - timedelta(days=60)).isoformat()
    for key in tasks:
        store.update_task(key, finished_at=old)
    star(api, tasks[0])
    assert api.get(ROOT).json()["retention_days"] == 0
    options = ROOT + "/retention"
    check(api, {"days": 1}, options, 422)
    with store.hold_files(tasks[1]):
        preview = check(api, {"days": 30}, options)
        assert preview["count"] == 3 and not api.get(ROOT).json()["trash"]
        check(api, {"days": 30, "fingerprint": preview["fingerprint"]}, options)
        apply(api, "restore", [tasks[2]])
    assert len(api.get(ROOT).json()["trash"]) == 2  # GET does not expire anything.
    make(api, 77)
    assert {t["id"] for t in api.get(ROOT).json()["trash"]} == {tasks[1], tasks[3], tasks[4]}
    task = make(api, 78)
    store.update_task(task["id"], finished_at=old)
    with TestClient(create_app(store.root)) as restarted:
        assert len(restarted.get(ROOT).json()["trash"]) == 4
        assert restarted.get("/api/tasks/" + tasks[0]).status_code == 200
        assert restarted.get("/api/tasks/" + tasks[2]).status_code == 200
        turn_off = check(restarted, {"days": 0}, options)
        assert turn_off["count"] == 0
        check(restarted, {"days": 0, "fingerprint": turn_off["fingerprint"]}, options)
        assert restarted.get(ROOT).json()["retention_days"] == 0


def test_queued_batch_parent_is_protected_until_child_finishes(api):
    store = api.app.state.store
    parent = store.new_task("batch", "default", "父批次", {}, 13)
    store.update_task(parent["id"], status="partial")
    child = store.new_task("batch", "default", "修订批次", {}, 13, source_task_id=parent["id"], status="queued")
    assert check(api, {"action": "cleanup", "days": 0})["count"] == 0
    assert not store.cleanup("default", 0)["task_ids"]
    store.update_task(child["id"], status="success")
    assert set(check(api, {"action": "cleanup", "days": 0})["task_ids"]) == {parent["id"], child["id"]}


def test_recycled_batch_cannot_be_read_repaired_retried_or_exported(api):
    source = api.post("/api/batches", json={"format": "matrix", "source": '{"ttl":[54]}'})
    assert source.status_code == 202
    key = source.json()["id"]
    root = f"/api/batches/{key}"
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        task = api.get(root).json()
        if task["status"] == "success":
            break
        time.sleep(0.04)
    assert task["status"] == "success"
    data = api.get(root + "/items/1/pcap").content
    assert len(data) > 100
    apply(api, "trash", [key])
    for url in [root, root + "/items/1", root + "/items/1/pcap", task["downloads"]["zip"],
                f"/api/tasks/{key}/report", f"/api/tasks/{key}/share", f"/api/tasks/{key}/logs"]:
        assert api.get(url).status_code == 404, url
    assert api.post(root + "/retry").status_code == 404
    assert api.post(root + "/repair", json={"edits": {"1": {"ttl": 60}}}).status_code == 404
    assert api.get("/api/tasks").json() == []
    with ZipFile(io.BytesIO(archived(api))) as archive:
        assert not any(key in name for name in archive.namelist())
    apply(api, "restore", [key])
    assert api.get(root + "/items/1/pcap").content == data


def test_low_space_cleanup_does_not_remove_favorite_or_recycled(api, monkeypatch):
    a, b, c = [make(api, n) for n in range(3)]
    store = api.app.state.store
    star(api, a["id"])
    apply(api, "trash", [b["id"]])
    monkeypatch.setattr(store, "reserve_bytes", 2**62)
    assert api.get("/api/ready").status_code == 503
    old = "/api/projects/default/cleanup"
    for body in ({"days": 0, "confirmed_ids": [a["id"]]}, {"days": 0, "confirmed_ids": [b["id"]]}):
        assert check(api, body, old, expected=409)["code"] == "CLEANUP_CHANGED"
    review = check(api, {"action": "cleanup", "days": 0})
    assert review["task_ids"] == [c["id"]]
    check(api, {"action": "cleanup", "days": 0, "fingerprint": review["fingerprint"]})
    assert api.get(a["downloads"]["pcap"]).status_code == 200
    assert not store.task_dir(c["id"]).exists() and store.task_dir(b["id"]).exists()
    apply(api, "purge", [b["id"]])
    assert not store.task_dir(b["id"]).exists()


def test_config_only_keeps_unrelated_notes_and_rejects_cross_project_confirmation(api):
    task = make(api)
    other = api.post("/api/projects", json={"name": "另一个项目"}).json()["id"]
    note = api.app.state.store.task_dir(task["id"]) / "note.txt"
    note.write_text("keep")
    body = {"action": "files", "task_ids": [task["id"]]}
    preview = check(api, body)
    denied = check(api, {**body, "fingerprint": preview["fingerprint"]},
                   f"/api/projects/{other}/history", expected=409)
    assert denied["code"] == "HISTORY_CHANGED"
    before = api.get(ROOT).json()["sizes"][task["id"]]
    assert api.get(task["downloads"]["pcap"]).status_code == 200
    apply(api, "files", body["task_ids"])
    assert note.read_text() == "keep"
    assert api.get(ROOT).json()["sizes"][task["id"]] == before - preview["bytes"]


@pytest.mark.parametrize("body", [
    {"action": "purge", "task_ids": []}, {"action": "cleanup"},
    {"action": "cleanup", "days": 0, "task_ids": ["a" * 32]},
    {"action": "trash", "task_ids": ["a" * 32] * 2},
    {"action": "files", "task_ids": ["../data"]},
    {"action": "restore", "task_ids": ["a" * 32], "days": 0},
])
def test_invalid_scope_never_applies(api, body):
    check(api, body, expected=422)
