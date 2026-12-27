"""Fault injection and upgrade tests. Every Store has a private data directory."""

import io
import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Event
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient
from scapy.utils import PcapNgWriter, rdpcap

from backend import batches
from backend.app import migrations, store as storage
from backend.app.main import create_app
from backend.app.services import jobs
from backend.app.services.batch_input import BatchJob, prepare
from backend.app.store import Store
from packet_engine import SessionSpec, build_packets
from pcap_validation import validate_pcap


@pytest.fixture
def api(tmp_path):
    with TestClient(create_app(tmp_path)) as client:
        yield client


def finish(api, key):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        response = api.get("/api/tasks/" + key)
        assert response.status_code == 200, response.text[:180]
        task = response.json()
        if task["status"] not in storage.ACTIVE:
            return task
        time.sleep(0.04)
    pytest.fail("任务未结束")


def legacy_db(tmp_path):
    path = tmp_path / "studio.sqlite3"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE projects(id TEXT PRIMARY KEY, doc TEXT NOT NULL)")
        db.execute("INSERT INTO projects VALUES (?,?)", ("old", json.dumps({"name": "旧项目"})))
    return path


def test_legacy_backup_and_idempotent_migration(tmp_path):
    legacy_db(tmp_path)
    for _ in range(2):
        store = Store(tmp_path)
        assert store.get_project("old")["name"] == "旧项目"
        assert store.readiness()["schema_version"] == migrations.SCHEMA_VERSION
    (backup,) = tmp_path.glob("*.bak")
    with closing(sqlite3.connect(backup)) as db:
        assert migrations.version(db) == 0
        assert db.execute("SELECT id FROM projects").fetchall() == [("old",)]


def test_migration_failure_rolls_back_ddl_and_version(tmp_path, monkeypatch):
    path = legacy_db(tmp_path)

    def broken(db):
        db.execute("CREATE TABLE partial_upgrade(id TEXT)")
        raise sqlite3.OperationalError("test migration failure")

    monkeypatch.setattr(migrations, "_lifecycle", broken)
    with pytest.raises(sqlite3.OperationalError):
        Store(tmp_path).initialize()
    with closing(sqlite3.connect(path)) as db:
        assert migrations.version(db) == 0
        assert db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall() == [("projects",)]


def test_newer_database_and_failed_probes_return_503(api, monkeypatch):
    store = api.app.state.store
    with store.connect(write=True) as db:
        db.execute("UPDATE schema_version SET version=9999")
    assert api.get("/api/ready").status_code == 503
    with pytest.raises(ValueError):
        Store(store.root).initialize()
    with store.connect(write=True) as db:
        db.execute("UPDATE schema_version SET version=?", (migrations.SCHEMA_VERSION,))
    with monkeypatch.context() as patch:

        def unavailable(**kwargs):
            raise PermissionError("probe blocked")

        patch.setattr(storage.tempfile, "NamedTemporaryFile", unavailable)
        result = api.get("/api/ready")
        assert result.status_code == 503 and not result.json()["artifacts_writable"]
    assert api.get("/api/ready").status_code == 200
    api.app.state.batch_queue.shutdown()
    result = api.get("/api/ready")
    assert result.status_code == 503 and not result.json()["queue"]["open"]
    assert api.get("/api/health").status_code == 200


def test_busy_retry_only_retries_begin_and_exhaustion_is_bounded(api, monkeypatch):
    store = api.app.state.store
    monkeypatch.setattr(storage, "BUSY_MS", 10)
    with closing(sqlite3.connect(store.db_path)) as locked:
        locked.execute("BEGIN IMMEDIATE")
        observed = Event()
        original = migrations.time.sleep

        def observe(seconds):
            observed.set()
            original(seconds)

        with monkeypatch.context() as patch, ThreadPoolExecutor(1) as pool:
            patch.setattr(migrations.time, "sleep", observe)
            future = pool.submit(store.create_project, {"name": "单次写入"})
            assert observed.wait(4)
            locked.rollback()
            assert future.result(timeout=5)["name"] == "单次写入"
        locked.execute("BEGIN IMMEDIATE")
        assert api.get("/api/ready").status_code == 503
        response = api.post("/api/projects", json={"name": "忙"})
        assert response.status_code == 503 and response.json()["code"] == "DATABASE_BUSY"
    assert [p["name"] for p in store.list_projects()] == ["默认项目", "单次写入"]


def test_orphan_retry_only_removes_committed_targets(tmp_path, monkeypatch):
    store = Store(tmp_path)
    project = store.create_project({"name": "旧项目"})
    task = store.new_task("generate", project["id"], "任务", {}, status="success")
    folder = store.task_dir(task["id"])
    unrelated = store.artifacts / "manual"
    unrelated.mkdir()

    def locked(*args, **kwargs):
        raise PermissionError("locked")

    with monkeypatch.context() as patch:
        patch.setattr(storage.shutil, "rmtree", locked)
        store.delete_project(project["id"])
        assert folder.exists() and store.readiness()["pending_deletions"] == 1
    assert Store(tmp_path).readiness()["pending_deletions"] == 0
    assert unrelated.exists() and not folder.exists()


def test_cleanup_previews_and_protects_downloads(api):
    url = "/api/projects/default/cleanup"
    key = api.post("/api/generate", json={}).json()["id"]
    request = {"days": 0}
    preview = api.post(url, json=request).json()
    assert preview["count"] == 1 and preview["bytes"] > 0 and not preview["deleted"]
    request["confirmed_ids"] = preview["task_ids"]
    with api.app.state.store.hold_files(key):
        assert api.post(url, json=request).status_code == 409
        assert api.get("/api/tasks/" + key).status_code == 200
    assert api.post(url, json=request).json()["deleted"]
    assert api.get("/api/tasks/" + key).status_code == 404
    with api.app.state.store.connect() as db:
        assert db.execute("SELECT task_count FROM cleanup_log").fetchone() == (1,)


def test_parallel_worker_failure_retains_zip_and_real_line(api, monkeypatch):
    original = batches._run_item

    def run(folder, job, index, row):
        if index == 2:
            raise OverflowError("private payload")
        return original(folder, job, index, row)

    monkeypatch.setattr(batches, "_run_item", run)
    job = {"format": "csv", "source": 'request_body\n"first\nline"\nsecond\nthird', "concurrency": 3}
    key = api.post("/api/batches", json=job).json()["id"]
    task = finish(api, key)
    assert task["status"] == "partial" and task["succeeded"] == 2
    assert [i["line"] for i in task["items"]] == [2, 4, 5]
    with ZipFile(io.BytesIO(api.get(task["downloads"]["zip"]).content)) as z:
        failed = json.loads(z.read("failed/00002.json"))
        assert failed["line"] == 4 and "private" not in failed["error"]
        assert len([n for n in z.namelist() if n.endswith(".pcap")]) == 2


def test_submit_failure_cannot_leave_queued_task(api, monkeypatch):
    queue = api.app.state.batch_queue

    def reject(*args):
        raise RuntimeError("executor failed")

    monkeypatch.setattr(queue.jobs, "submit", reject)
    response = api.post("/api/batches", json={"format": "matrix", "source": '{"ttl":[64]}'})
    assert response.status_code == 503 and not queue.controls
    assert api.get("/api/tasks").json()[0]["status"] == "failed"


@pytest.mark.parametrize("corrupt", [True, False])
def test_checkpoint_revalidates_before_reuse(tmp_path, corrupt):
    store = Store(tmp_path)
    job = BatchJob(format="matrix", source='{"ttl":[64,55]}', seed=1, start_time=100)
    rows = prepare(job, store)
    snapshot = {"request": job.model_dump(), "rows": [r.model_dump() for r in rows]}
    task = store.new_task("batch", "default", "中断", snapshot, job.seed, total=2, items=[])
    folder = store.task_dir(task["id"])
    for name in ("success", "failed", "reports"):
        (folder / name).mkdir()
    item = batches._run_item(folder, job, 1, rows[0])
    store.checkpoint(task["id"], item)
    if corrupt:
        (folder / item["file"]).write_bytes(b"broken")
    with TestClient(create_app(tmp_path)) as api:
        previous = finish(api, task["id"])
        assert previous["error_code"] == "INTERRUPTED" and previous["completed"] == 1
        result = finish(api, api.post("/api/batches/" + task["id"] + "/retry").json()["id"])
        assert result["succeeded"] == 2 and bool(result["items"][0].get("reused")) != corrupt
        assert result["items"][0]["sha256"] == item["sha256"]


def test_async_job_cancel_does_not_publish(api, monkeypatch):
    started, release = Event(), Event()
    original = jobs.build_packets

    def slow(spec):
        started.set()
        assert release.wait(8)
        return original(spec)

    monkeypatch.setattr(jobs, "build_packets", slow)
    response = api.post("/api/jobs", json={})
    assert response.status_code == 202
    key = response.json()["id"]
    try:
        assert started.wait(5)
        assert api.post(f"/api/jobs/{key}/cancel").json()["status"] == "cancelling"
    finally:
        release.set()
    result = finish(api, key)
    assert result["status"] == "cancelled" and "pcap" not in result["downloads"]
    assert api.post(f"/api/jobs/{key}/cancel").status_code == 409


def test_pcapng_conversion_and_indexed_history(api, tmp_path):
    source = tmp_path / "input.pcapng"
    packets = build_packets(SessionSpec(start_time=100, seed=3))
    with PcapNgWriter(str(source)) as writer:
        writer.write(packets)
    uploaded = api.post("/api/jobs/validate", files={"file": ("test.pcapng", source.read_bytes())})
    assert uploaded.status_code == 202
    task = finish(api, uploaded.json()["id"])
    assert task["report"]["format"] == "pcapng" and task["status"] == "success"
    assert api.get(task["downloads"]["pcap"]).content == source.read_bytes()
    classic = api.get(task["downloads"]["classic"]).content
    assert [bytes(p) for p in rdpcap(io.BytesIO(classic))] == [bytes(p) for p in packets]
    url = "/api/tasks/" + task["id"]
    compact = api.get(url + "?compact=true").json()
    assert "hex" not in compact["packets"][0] and "layers" not in compact["packets"][0]
    assert api.get(url + "/packets/4").json() == task["packets"][3]
    assert api.get(url + "/packets?offset=2&limit=2").json()["packets"] == task["packets"][2:4]
    assert api.get(url + "/packets/10").status_code == 404
    assert api.get(url + "/packets?limit=101").status_code == 422
    damaged = api.post("/api/validate", files={"file": ("invalid.pcapng", source.read_bytes()[:-1])}).json()
    assert damaged["status"] == "failed" and "classic" not in damaged["downloads"]
    archive = api.get("/api/projects/default/export")
    imported = api.post("/api/projects/import", files={"file": ("saved.zip", archive.content)})
    assert imported.status_code == 200, imported.text[:120]
    restored = api.get("/api/tasks?project_id=" + imported.json()["id"]).json()
    success = next(t for t in restored if t["status"] == "success")
    assert api.get(success["downloads"]["classic"]).content == classic


def test_low_space_blocks_submission_without_an_orphan(api, monkeypatch):
    monkeypatch.setattr(api.app.state.store, "reserve_bytes", 2**62)
    ready = api.get("/api/ready")
    assert ready.status_code == 503 and ready.json()["code"] == "LOW_DISK_SPACE"
    for url, body in [
        ("/api/jobs", {}),
        ("/api/generate", {}),
        ("/api/batches", {"format": "matrix", "source": '{"ttl":[50]}'}),
    ]:
        result = api.post(url, json=body)
        assert result.status_code == 507 and result.json()["code"] == "LOW_DISK_SPACE"
    assert not api.get("/api/tasks").json()


def test_low_space_permits_cleanup_but_does_not_hide_queue_failure(api, monkeypatch):
    task = api.post("/api/generate", json={}).json()
    with monkeypatch.context() as patch:
        patch.setattr(api.app.state.store, "reserve_bytes", 2**62)
        assert api.get(task["downloads"]["pcap"]).status_code == 200
        assert api.get("/api/projects/default/export").status_code == 200
        url = "/api/projects/default/cleanup"
        ids = api.post(url, json={"days": 0}).json()["task_ids"]
        assert ids == [task["id"]]
        assert api.post(url, json={"days": 0, "confirmed_ids": ids}).json()["deleted"]
        patch.setattr(api.app.state.jobs, "stats", lambda: {"open": False})
        other = api.get("/api/ready")
        assert other.status_code == 503 and "code" not in other.json()
    assert api.get("/api/ready").json()["ready"]


def test_compact_list_and_cached_batch_item_still_check_integrity(api, monkeypatch):
    templates = api.get("/api/templates?compact=true").json()
    assert len(templates) == 16 and all("scenario" not in item for item in templates)
    assert api.get("/api/templates/http-get").json()["scenario"]["protocol"] == "http"
    job = {"format": "matrix", "source": '{"ttl":[50]}'}
    key = api.post("/api/batches", json=job).json()["id"]
    task = finish(api, key)
    url = "/api/batches/" + key + "/items/1"
    assert api.get(url).json()["passed"]
    monkeypatch.setattr(batches, "validate_pcap", lambda *a, **kw: pytest.fail("cache missed"))
    assert api.get(url).json()["passed"]
    store = api.app.state.store
    path = store.download_path(store.get_task(key), "zip")
    path.write_bytes(b"corrupt")
    assert api.get(url).status_code == 409
    assert api.get(task["downloads"]["manifest"]).status_code == 200


@pytest.mark.parametrize("field", ["line", "packet_count", "index", "status", "seed"])
def test_inconsistent_saved_item_is_rejected_before_retry(api, field):
    key = api.post("/api/batches", json={"format": "matrix", "source": '{"ttl":[64]}'}).json()["id"]
    item = finish(api, key)["items"][0]
    item[field] = "unknown" if field == "status" else item[field] + 1
    api.app.state.store.update_task(key, items=[item])
    result = api.post("/api/batches/" + key + "/retry")
    assert result.status_code == 422 and result.json()["code"] == "INVALID_SNAPSHOT"
    assert len(api.get("/api/tasks").json()) == 1

def test_single_validation_source_persists_and_retries_with_digest(api, tmp_path):
    source = tmp_path / "input.pcap"
    packets = build_packets(SessionSpec(start_time=100, seed=17))
    from packet_engine import write_pcap
    write_pcap(source, packets)
    queued = api.post("/api/jobs/validate", files={"file": ("input.pcap", source.read_bytes())})
    assert queued.status_code == 202
    original = queued.json()
    task = finish(api, original["id"])
    assert task["status"] == "success"
    snapshot = task["input_snapshot"]
    assert snapshot["source_file"] == "source.pcap"
    assert len(snapshot["source_sha256"]) == 64
    assert (api.app.state.store.task_dir(task["id"]) / snapshot["source_file"]).is_file()
    api.app.state.store.update_task(task["id"], status="failed", error_code="TEST_FAILED")
    retry = api.post(f"/api/jobs/{task['id']}/retry")
    assert retry.status_code == 202, retry.text
    retried = finish(api, retry.json()["id"])
    assert retried["status"] == "success"
    assert api.get(retried["downloads"]["pcap"]).content == source.read_bytes()


def test_single_validation_retry_rejects_missing_or_changed_source(api, tmp_path):
    source = tmp_path / "input.pcap"
    from packet_engine import write_pcap
    write_pcap(source, build_packets(SessionSpec(start_time=100, seed=18)))
    task = finish(api, api.post("/api/jobs/validate", files={"file": ("input.pcap", source.read_bytes())}).json()["id"])
    api.app.state.store.update_task(task["id"], status="failed", error_code="TEST_FAILED")
    folder = api.app.state.store.task_dir(task["id"])
    (folder / "source.pcap").write_bytes(b"changed")
    result = api.post(f"/api/jobs/{task['id']}/retry")
    assert result.status_code == 409 and result.json()["code"] == "SOURCE_CORRUPT"
    (folder / "source.pcap").unlink()
    result = api.post(f"/api/jobs/{task['id']}/retry")
    assert result.status_code == 409 and result.json()["code"] == "SOURCE_UNAVAILABLE"


def test_project_archive_preserves_single_validation_source_for_retry(api, tmp_path):
    from packet_engine import write_pcap
    source = tmp_path / "archive-input.pcap"
    write_pcap(source, build_packets(SessionSpec(start_time=100, seed=19)))
    task = finish(api, api.post("/api/jobs/validate", files={"file": ("input.pcap", source.read_bytes())}).json()["id"])
    api.app.state.store.update_task(task["id"], status="failed", error_code="TEST_FAILED")
    archive = api.get("/api/projects/default/export")
    imported = api.post("/api/projects/import", files={"file": ("project.zip", archive.content)})
    assert imported.status_code == 200, imported.text[:200]
    imported_tasks = api.get("/api/tasks?project_id=" + imported.json()["id"]).json()
    restored = next(item for item in imported_tasks if item["kind"] == "validate")
    retry = api.post("/api/jobs/" + restored["id"] + "/retry")
    assert retry.status_code == 202, retry.text[:200]
    assert finish(api, retry.json()["id"])["status"] == "success"


def test_single_retry_state_conflicts_and_generated_retry(api):
    success = finish(api, api.post("/api/jobs", json={}).json()["id"])
    assert api.post(f"/api/jobs/{success['id']}/retry").status_code == 409
    failed = api.post("/api/generate", json={"scenario": {"overrides": [{"index": 5, "ack": 7}]}}).json()
    assert failed["status"] == "failed"
    retry = api.post(f"/api/jobs/{failed['id']}/retry")
    assert retry.status_code == 202
    assert finish(api, retry.json()["id"])["status"] == "failed"
    assert api.post(f"/api/jobs/{failed['id']}/retry").status_code == 202


def test_arp_request_relations_are_checked(api, tmp_path):
    from scapy.layers.l2 import ARP, Ether
    from scapy.utils import wrpcap
    path = tmp_path / "arp.pcap"
    wrpcap(str(path), [Ether(src="00:0c:29:aa:bb:cc", dst="ff:ff:ff:ff:ff:ff") /
            ARP(op=1, hwsrc="00:0c:29:aa:bb:cc", hwdst="11:22:33:44:55:66",
                psrc="192.0.2.10", pdst="192.0.2.1")])
    report = validate_pcap(path)
    assert not report["passed"]
    assert any(item["field"] == "arp.request_target_mac" for item in report["checks"])
