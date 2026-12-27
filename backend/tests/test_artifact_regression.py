"""Round-trip and retry the exact bytes accepted by each single-task API."""

import hashlib
import io
import json
import time
from threading import Event
from zipfile import ZIP_DEFLATED, ZipFile

import pytest
from fastapi.testclient import TestClient
from scapy.utils import PcapNgWriter

from backend.app.main import create_app
from backend.app.services import jobs
from backend.app.store import ACTIVE
from packet_engine import SessionSpec, build_packets, write_pcap


@pytest.fixture
def api(tmp_path):
    with TestClient(create_app(tmp_path / "studio")) as client:
        yield client


def capture(tmp_path, seed=0, pcapng=False):
    packets = build_packets(SessionSpec(start_time=0, seed=seed, capture_profile="lan"))
    path = tmp_path / ("sample.pcapng" if pcapng else "sample.pcap")
    if pcapng:
        with PcapNgWriter(str(path)) as writer:
            writer.write(packets)
    else:
        write_pcap(path, packets)
    return path.read_bytes()


def completed(api, response):
    assert response.status_code in (200, 202), response.text[:120]
    task = response.json()
    deadline = time.monotonic() + 10
    while task["status"] in ACTIVE:
        assert time.monotonic() < deadline
        time.sleep(0.02)
        task = api.get("/api/tasks/" + task["id"]).json()
    return task


def export(api, project="default"):
    result = api.get(f"/api/projects/{project}/export")
    assert result.status_code == 200, result.text[:120]
    with ZipFile(io.BytesIO(result.content)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def restore(api, files, *, invalid=False):
    out = io.BytesIO()
    with ZipFile(out, "w", ZIP_DEFLATED) as archive:
        for filename, content in files.items():
            archive.writestr(filename, content)
    folders = api.app.state.store.artifacts
    before = set(folders.iterdir())
    response = api.post("/api/projects/import", files={"file": ("project.zip", out.getvalue())})
    if invalid:
        assert response.status_code == 422 and response.json()["code"] == "INVALID_ARCHIVE"
        assert set(folders.iterdir()) == before
        assert len(api.get("/api/projects").json()) == 1
        return None
    assert response.status_code == 200, response.text[:120]
    project = response.json()["id"]
    task, = api.get("/api/tasks?project_id=" + project).json()
    return api.get("/api/tasks/" + task["id"]).json()


@pytest.mark.parametrize("route", ["/api/validate", "/api/jobs/validate"])
@pytest.mark.parametrize("pcapng", [False, True])
def test_upload_artifacts_round_trip_and_reexport(api, tmp_path, route, pcapng):
    data = capture(tmp_path, pcapng=pcapng)
    original = completed(api, api.post(route, files={"file": ("no-extension", data)}))
    assert original["status"] == "success"
    snapshot = original["input_snapshot"]
    assert snapshot["source_file"] == ("source.pcapng" if pcapng else "source.pcap")
    assert snapshot["source_sha256"] == hashlib.sha256(data).hexdigest()
    assert snapshot["source_size"] == snapshot["size"] == len(data)
    restored = restore(api, export(api))
    again = restore(api, export(api, restored["project_id"]))
    for task in (original, restored, again):
        links = task["downloads"]
        assert links.keys() == original["downloads"].keys()
        assert api.get(links["pcap"]).content == data
        assert api.get(links["config"]).json() == snapshot
        assert api.get(links["report"]).json()["capture_summary"]["source"] == "unknown"
        assert api.get(links["markdown"]).text.startswith("# PCAP")
        if pcapng:
            assert api.get(links["classic"]).content == api.get(original["downloads"]["classic"]).content


@pytest.mark.parametrize("route", ["/api/validate", "/api/jobs/validate"])
def test_verification_failure_remains_retryable_after_import(api, route):
    data = b"invalid capture"
    failed = completed(api, api.post(route, files={"file": ("sample.pcap", data)}))
    assert failed["status"] == "failed"
    restored = restore(api, export(api))
    for task in (failed, restored):
        retried = completed(api, api.post(f"/api/jobs/{task['id']}/retry"))
        assert retried["id"] != task["id"] and retried["project_id"] == task["project_id"]
        assert retried["status"] == "failed" and retried["error_code"] == "VALIDATION_FAILED"
        assert retried["input_snapshot"] == failed["input_snapshot"]
        assert api.get(retried["downloads"]["pcap"]).content == data


@pytest.mark.parametrize("legacy_async", [True, False])
def test_legacy_upload_snapshot_only_allows_verified_retries(api, legacy_async):
    data = b"broken legacy file"
    task = completed(api, api.post("/api/jobs/validate", files={"file": ("data.pcap", data)}))
    files = export(api)
    name = f"scenarios/{task['id']}.json"
    record = json.loads(files[name])
    record["engine_version"] = "1.2.1"
    if not legacy_async:
        del files[f"artifacts/{task['id']}/source.pcap"]
        record["source_file"] = None
        for field in ("source_file", "source_size", "source_sha256"):
            del record["input_snapshot"][field]
        files[f"artifacts/{task['id']}/config.json"] = json.dumps(record["input_snapshot"]).encode()
    files[name] = json.dumps(record).encode()
    restored = restore(api, files)
    assert api.get(restored["downloads"]["pcap"]).content == data
    assert restored["input_snapshot"] == record["input_snapshot"]
    export(api, restored["project_id"])
    retry = api.post(f"/api/jobs/{restored['id']}/retry")
    if legacy_async:
        retried = completed(api, retry)
        assert api.get(retried["downloads"]["pcap"]).content == data
    else:
        assert retry.status_code == 409 and retry.json()["code"] == "SOURCE_UNAVAILABLE"


@pytest.mark.parametrize("change", ["download", "source", "omitted", "wrong-format", "size", "no-digest"])
def test_upload_archive_rejects_inconsistent_bytes_and_metadata(api, tmp_path, change):
    data, other = capture(tmp_path, 7), capture(tmp_path, 8)
    assert data != other and len(data) == len(other)
    task = completed(api, api.post("/api/jobs/validate", files={"file": ("input.pcap", data)}))
    files = export(api)
    name = f"scenarios/{task['id']}.json"
    folder = f"artifacts/{task['id']}/"
    record = json.loads(files[name])
    snapshot = record["input_snapshot"]
    if change == "download":
        files[folder + "pcap.pcap"] = other
    elif change == "source":
        files[folder + "source.pcap"] = other
    elif change == "omitted":
        del record["source_file"], files[folder + "source.pcap"]
    elif change == "wrong-format":
        record["source_file"] = snapshot["source_file"] = "source.pcapng"
        files[folder + "source.pcapng"] = files.pop(folder + "source.pcap")
    elif change == "size":
        snapshot["size"] += 1
    else:
        del snapshot["source_sha256"]
    files[name] = json.dumps(record).encode()
    files[folder + "config.json"] = json.dumps(snapshot).encode()
    restore(api, files, invalid=True)


def test_export_rejects_replaced_download_artifact(api, tmp_path):
    data, other = capture(tmp_path, 7), capture(tmp_path, 8)
    task = completed(api, api.post("/api/validate", files={"file": ("input.pcap", data)}))
    store = api.app.state.store
    store.download_path(store.get_task(task["id"]), "pcap").write_bytes(other)
    result = api.get("/api/projects/default/export")
    assert result.status_code == 409 and result.json()["code"] == "SOURCE_CORRUPT"


@pytest.mark.parametrize("change", ["start_time", "seed", "random_seed"])
def test_generation_archive_requires_frozen_seed_and_time(api, change):
    task = completed(api, api.post("/api/jobs", json={"scenario": {"seed": 0, "start_time": 0}}))
    files = export(api)
    name = f"scenarios/{task['id']}.json"
    record = json.loads(files[name])
    if change == "random_seed":
        record[change] = 7
    else:
        record["input_snapshot"][change] = None
    files[name] = json.dumps(record).encode()
    files[f"artifacts/{task['id']}/config.json"] = json.dumps(record["input_snapshot"]).encode()
    restore(api, files, invalid=True)


def test_failed_construction_preserves_config_but_no_capture(api):
    body = {"scenario": {"seed": 0, "start_time": 0, "overrides": [{"index": 40, "ttl": 54}]}}
    failed = completed(api, api.post("/api/jobs", json=body))
    restored = restore(api, export(api))
    retried = completed(api, api.post(f"/api/jobs/{restored['id']}/retry"))
    for task in (failed, restored, retried):
        assert task["status"] == "failed" and set(task["downloads"]) == {"config"}
        assert api.get(task["downloads"]["config"]).json() == failed["input_snapshot"]


def test_cancel_before_write_keeps_downloadable_snapshot_and_can_retry(api, monkeypatch):
    entered, resume = Event(), Event()
    original = jobs.build_packets

    def wait_for_cancel(spec):
        entered.set()
        assert resume.wait(8)
        return original(spec)

    with monkeypatch.context() as patch:
        patch.setattr(jobs, "build_packets", wait_for_cancel)
        queued = api.post("/api/jobs", json={"scenario": {"seed": 0, "start_time": 0}}).json()
        try:
            assert entered.wait(5)
            assert api.get(queued["downloads"]["config"]).json() == queued["input_snapshot"]
            result = api.post(f"/api/jobs/{queued['id']}/cancel")
            assert result.status_code == 200
        finally:
            resume.set()
    cancelled = completed(api, result)
    assert cancelled["status"] == "cancelled" and set(cancelled["downloads"]) == {"config"}
    retried = completed(api, api.post(f"/api/jobs/{queued['id']}/retry"))
    assert retried["status"] == "success" and retried["input_snapshot"] == queued["input_snapshot"]
