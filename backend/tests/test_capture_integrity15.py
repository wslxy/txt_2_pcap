"""Validate stored capture identity, lightweight polling, and 1.4 project compatibility."""
from __future__ import annotations

import hashlib
import io
import json
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient
from scapy.utils import PcapNgWriter, rdpcap

from backend.app.main import create_app
from backend.app.services import capture_io, captures


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(tmp_path / "data")) as api:
        yield api


def generate(client):
    result = client.post("/api/generate", json={"name": "本地测试", "scenario": {
        "seed": 555, "start_time": 100, "response_body": "只保留在原文中" + "a" * 32768,
    }})
    assert result.status_code == 200
    task = result.json()
    assert task["status"] == "success"
    return task


def test_digest_for_generation_upload_and_summary_does_not_load_report(client, monkeypatch):
    original = generate(client)
    downloaded = client.get(original["downloads"]["pcap"])
    checksum = hashlib.sha256(downloaded.content).hexdigest()
    assert checksum == original["capture_sha256"] == downloaded.headers["X-Capture-SHA256"]
    assert len(rdpcap(io.BytesIO(downloaded.content))) == original["packet_count"]
    upload = client.post("/api/validate", files={"file": ("renamed.pcap", downloaded.content)}).json()
    assert upload["id"] != original["id"] and upload["capture_sha256"] == checksum
    summaries = client.get("/api/tasks").json()
    assert [x["capture_sha256"] for x in summaries] == [checksum, checksum]
    assert checksum not in client.get("/api/projects/default/share?format=json").text
    assert checksum not in client.get(f"/api/tasks/{upload['id']}/share?format=md").text
    # Summary-only requests must keep working if the timeline cannot be loaded.
    def forbidden(*args, **options):
        pytest.fail("summary=true should only use SQLite summary")
    monkeypatch.setattr(client.app.state.store, "get_task", forbidden)
    for index, key in enumerate([upload["id"], original["id"]]):
        for base in ("jobs", "tasks"):
            response = client.get(f"/api/{base}/{key}?summary=true&compact=true")
            assert response.json() == summaries[index]
            assert len(response.content) < 4096
            assert {"input_snapshot", "report", "packets", "items", "files", "logs"}.isdisjoint(response.json())
    assert client.get("/api/jobs/missing?summary=true").status_code == 404


def test_replaced_capture_is_rejected_for_full_range_export_and_analysis(client):
    task = generate(client)
    url = task["downloads"]["pcap"]
    data = client.get(url).content
    first = client.get(url, headers={"Range": "bytes=0-23"})
    assert first.status_code == 206 and first.content == data[:24]
    store = client.app.state.store
    path = store.download_path(store.get_task(task["id"], include_report=False), "pcap")
    path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    for res in [client.get(url), client.get(url, headers={"Range": "bytes=0-23"}),
                client.get("/api/projects/default/export"), client.get("/api/analysis?left=" + task["id"]),
                client.post(f"/api/tasks/{task['id']}/subset", json={"project_id": "default", "packets": [1]})]:
        assert res.status_code == 409 and res.json()["code"] == "SOURCE_CORRUPT"
    assert client.get(task["downloads"]["report"]).status_code == 200
    assert store.downloads == {}


def test_capture_replacement_during_generation_prevents_publication(client, monkeypatch):
    original = captures.validate_pcap

    def change_after_check(path, **options):
        report = original(path, **options)
        path.write_bytes(path.read_bytes()[:-1])
        return report

    monkeypatch.setattr(captures, "validate_pcap", change_after_check)
    failed = client.post("/api/generate", json={"scenario": {"seed": 42}})
    assert failed.status_code == 409 and failed.json()["code"] == "SOURCE_CORRUPT"
    task, = client.get("/api/tasks").json()
    assert task["status"] == "failed" and set(task["downloads"]) == {"config"}


def test_verified_range_download_reads_only_one_snapshot(client, monkeypatch):
    task = generate(client)
    url = task["downloads"]["pcap"]
    data = client.get(url).content
    etag = f'"{task["capture_sha256"]}"'
    for requested, expected in (("-18", data[-18:]), ("128-", data[128:]), ("0-31", data[:32])):
        response = client.get(url, headers={"Range": "bytes=" + requested, "If-Range": etag})
        assert response.status_code == 206 and response.content == expected
        assert response.headers["etag"] == etag and int(response.headers["content-length"]) == len(expected)
    mismatch = client.get(url, headers={"Range": "bytes=1-", "If-Range": '"invalid"'})
    assert mismatch.status_code == 200 and mismatch.content == data
    assert client.get(url, headers={"Range": "bytes=0-8,12-13"}).content == data
    assert client.get(url, headers={"Range": "bytes=1-x"}).status_code == 400
    assert client.get(url, headers={"Range": f"bytes={len(data)}-"}).status_code == 416
    read = capture_io.verified_capture

    def swap(task, path):
        checked = read(task, path)
        path.write_bytes(b"x" * len(checked[0]))
        return checked

    monkeypatch.setattr(capture_io, "verified_capture", swap)
    response = client.get(url, headers={"Range": "bytes=0-31"})
    assert response.status_code == 206 and response.content == data[:32]
    assert client.get(url).status_code == 409


def test_classic_conversion_is_checked_before_download_and_export(client, tmp_path):
    source = client.get(generate(client)["downloads"]["pcap"]).content
    path = tmp_path / "converted.pcapng"
    with PcapNgWriter(str(path)) as writer:
        writer.write(rdpcap(io.BytesIO(source)))
    task = client.post("/api/validate", files={"file": (path.name, path.read_bytes())}).json()
    converted = client.get(task["downloads"]["classic"])
    assert converted.status_code == 200 and converted.content == source
    assert converted.headers["X-Capture-SHA256"] == hashlib.sha256(source).hexdigest()
    store = client.app.state.store
    dest = store.download_path(store.get_task(task["id"], include_report=False), "classic")
    dest.write_bytes(source[:-20])
    for url in (task["downloads"]["classic"], "/api/projects/default/export"):
        result = client.get(url)
        assert result.status_code == 409 and result.json()["code"] == "SOURCE_CORRUPT"
    assert client.get(task["downloads"]["pcap"]).content == path.read_bytes()


@pytest.mark.parametrize("archive", ["legacy", "valid", "wrong_digest", "wrong_bytes", "wrong_legacy"])
def test_import_checks_stored_identity_and_bootstraps_legacy_archive(client, archive):
    task = generate(client)
    result = client.get("/api/projects/default/export")
    with ZipFile(io.BytesIO(result.content)) as old:
        files = {name: old.read(name) for name in old.namelist()}
    name = f"scenarios/{task['id']}.json"
    capture = f"artifacts/{task['id']}/pcap.pcap"
    metadata = json.loads(files[name])
    assert metadata["capture_sha256"] == task["capture_sha256"]
    if archive in ("legacy", "wrong_legacy"):
        del metadata["capture_sha256"]
        metadata["engine_version"] = "1.4.0"
    if archive == "wrong_digest":
        metadata["capture_sha256"] = "0" * 64
    if archive in ("wrong_bytes", "wrong_legacy"):
        # A valid snaplen change does not affect any decoded packets.
        files[capture] = files[capture][:16] + (65534).to_bytes(4, "little") + files[capture][20:]
        assert len(rdpcap(io.BytesIO(files[capture]))) == task["packet_count"]
    files[name] = json.dumps(metadata).encode()
    out = io.BytesIO()
    with ZipFile(out, "w") as target:
        for filename, data in files.items():
            target.writestr(filename, data)
    restored = client.post("/api/projects/import", files={"file": ("project.zip", out.getvalue())})
    if archive.startswith("wrong"):
        assert restored.status_code == 422 and restored.json()["code"] == "INVALID_ARCHIVE"
        assert len(client.get("/api/projects").json()) == 1
        assert len(client.get("/api/tasks").json()) == 1
    else:
        assert restored.status_code == 200
        cloned, = client.get("/api/tasks?project_id=" + restored.json()["id"]).json()
        assert cloned["capture_sha256"] == task["capture_sha256"]
        assert client.get(cloned["downloads"]["pcap"]).content == files[capture]


@pytest.mark.parametrize("endpoint,limit", [("analysis/search", 12288), ("tasks/" + "a" * 32 + "/subset", 65536)])
def test_bounded_new_endpoints(client, endpoint, limit):
    result = client.post("/api/" + endpoint, json={"query": "a" * limit})
    assert result.status_code == 413 and result.json()["code"] == "INPUT_TOO_LARGE"
