"""Verify preview bytes, privacy boundaries and persistent check coverage."""
from __future__ import annotations

import gzip
import io
import json
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient
from scapy.layers.inet import TCP
from scapy.utils import rdpcap

from backend.app.main import create_app
from backend.app.services import captures, previews
from backend.app.services.sharing import summary
from capture_privacy import sensitive_categories
from packet_engine import SessionSpec, build_packets, write_pcap


@pytest.fixture
def api(tmp_path):
    with TestClient(create_app(tmp_path / "db")) as client:
        yield client


def test_compact_preview_reduces_response_without_losing_wire_bytes(api):
    request = {"scenario": {"seed": 42, "start_time": 100, "response_body": "a" * 131072}}
    full = api.post("/api/preview", json=request)
    compact = api.post("/api/preview?compact=true", json=request)
    assert full.status_code == compact.status_code == 200
    assert len(compact.content) < min(100 * 1024, len(full.content) // 8)
    doc = compact.json()
    original = full.json()
    assert doc["packet_count"] == original["packet_count"] == 142
    assert doc["report"] == original["report"]
    assert doc["scenario"] == {"seed": 42, "start_time": 100}
    assert all(not {"hex", "ascii", "layers"}.intersection(p) for p in doc["packets"])
    assert api.get("/api/tasks").json() == []
    assert not list(api.app.state.store.artifacts.iterdir())
    url = f"/api/preview/{doc['preview_id']}/packets/"
    task = api.post("/api/generate", json=request).json()
    packets = rdpcap(io.BytesIO(api.get(task["downloads"]["pcap"]).content))
    for index in (1, 4, 6, 41, 101, 142):
        detail = api.get(url + str(index))
        assert detail.headers["cache-control"] == "no-store"
        assert detail.json() == original["packets"][index - 1]
        assert bytes.fromhex(detail.json()["hex"]) == bytes(packets[index - 1])
    assert api.get(url + "0").status_code == api.get(url + "143").status_code == 404


def test_cache_scope_eviction_and_expiry(api, tmp_path, monkeypatch):
    cache = api.app.state.previews
    cache.capacity = 2
    with TestClient(create_app(tmp_path / "other")) as other:
        def preview(project="default"):
            r = api.post("/api/preview?compact=true", json={"project_id": project}).json()
            return f"/api/preview/{r['preview_id']}/packets/1"

        first = preview()
        assert other.get(first).status_code == 410
        second = preview()
        project = api.post("/api/projects", json={"name": "cache"}).json()["id"]
        third = preview(project)
        assert api.get(first).json()["code"] == "PREVIEW_EXPIRED"
        assert api.delete("/api/projects/" + project).status_code == 200
        assert api.get(third).status_code == 410 and api.get(second).status_code == 200
        with monkeypatch.context() as patch:
            clock = previews.time.monotonic() + 400
            patch.setattr(previews, "time", type("Clock", (), {"monotonic": staticmethod(lambda: clock)}))
            assert api.get(second).status_code == 410
        cache.budget = 1
        assert api.post("/api/preview?compact=true", json={}).status_code == 413
        assert not cache._entries and cache._size == 0


def test_concurrent_preview_tokens_are_not_crossed(api):
    def issue(i):
        request = {"scenario": {"seed": i, "client_port": 30000 + i}}
        r = api.post("/api/preview?compact=true", json=request).json()
        url = f"/api/preview/{r['preview_id']}/packets/4"
        assert api.get(url).json()["sport"] == 30000 + i
        return r["preview_id"]

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert len(set(pool.map(issue, range(8)))) == 8


def test_deleting_project_invalidates_inflight_preview(api, monkeypatch):
    project = api.post("/api/projects", json={"name": "temporary"}).json()["id"]
    verify = captures.validate_pcap
    started, release = Event(), Event()

    def delay(*args, **kwargs):
        report = verify(*args, **kwargs)
        started.set()
        assert release.wait(10)
        return report

    monkeypatch.setattr(captures, "validate_pcap", delay)
    with ThreadPoolExecutor(max_workers=1) as pool:
        result = pool.submit(api.post, "/api/preview?compact=true", json={"project_id": project})
        try:
            assert started.wait(8)
            assert api.delete("/api/projects/" + project).status_code == 200
        finally:
            release.set()
        assert result.result().status_code == 404
    assert not api.app.state.previews._entries


def test_coverage_survives_upload_listing_and_import(api, tmp_path):
    body = gzip.compress("中文正文".encode(), mtime=0)
    raw = f"Content-Type: text/plain; charset=utf-8\r\nContent-Encoding: gzip\r\nContent-Length: {len(body)}"
    packets = build_packets(SessionSpec(seed=42, response_headers=raw, auto_content_length=False,
                                        response_body="a" * len(body)))
    packets[5][TCP].payload.load = bytes(packets[5][TCP].payload)[:-len(body)] + body
    path = tmp_path / "compressed.pcap"
    write_pcap(path, packets)
    uploaded = api.post("/api/validate", files={"file": (path.name, path.read_bytes())}).json()
    assert uploaded["status"] == "success" and uploaded["semantic_status"] == "partial"
    assert api.get("/api/tasks").json()[0]["semantic_status"] == "partial"
    share = api.get(f"/api/tasks/{uploaded['id']}/share?format=json").json()
    assert {"rule": "http.utf8", "packet": 6, "status": "skipped"} in share["findings"]
    restore = api.post("/api/projects/import", files={"file": ("project.zip", api.get("/api/projects/default/export").content)})
    restored = api.get("/api/tasks?project_id=" + restore.json()["id"]).json()[0]
    assert restored["wire_status"] == "passed" and restored["semantic_status"] == "partial"
    plain = api.post("/api/generate", json={}).json()
    assert plain["semantic_status"] == plain["wire_status"] == "passed"  # TShark not selected


def test_safe_sharing_never_copies_user_values_or_full_artifacts(api):
    marker = "DUMMY-PRIVATE-573951"
    project = api.post("/api/projects", json={"name": marker, "tags": [marker]}).json()
    spec = {"method": "POST", "url": "/?token=" + marker, "request_body": json.dumps({"password": marker}),
            "request_headers": f"Authorization: Bearer {marker}\nCookie: session={marker}",
            "response_body": "test@example.test 13800000000", "seed": 42, "start_time": 100, "mss": 32}
    task = api.post("/api/generate", json={"name": marker, "project_id": project["id"], "scenario": spec}).json()
    assert task["status"] == "success"
    assert set(task["sensitive_categories"]) == {"身份凭据", "Cookie", "密码字段", "邮箱", "手机号码"}
    original = api.get(task["downloads"]["pcap"]).content
    uploaded = api.post("/api/validate", files={"file": (marker + ".pcap", original)}).json()
    assert "身份凭据" in uploaded["sensitive_categories"]
    for path in ["/api/projects/" + project["id"], "/api/tasks/" + task["id"], "/api/tasks/" + uploaded["id"]]:
        for fmt in ["json", "md"]:
            resp = api.get(path + "/share?format=" + fmt)
            assert resp.status_code == 200 and "attachment" in resp.headers["content-disposition"]
            assert resp.headers["cache-control"] == "no-store"
            for value in [marker, task["id"], project["id"], "example.test", "13800000000", "203.0.113.10",
                          marker.encode().hex(" "), marker.encode().hex(), "request_headers", "input_snapshot"]:
                assert value not in resp.text
            if fmt == "json":
                assert resp.json()["tasks"] == 1
    full = api.get(f"/api/projects/{project['id']}/export").content
    with ZipFile(io.BytesIO(full)) as archive:
        assert marker.encode() in archive.read(f"artifacts/{task['id']}/config.json")
    assert api.get(task["downloads"]["pcap"]).content == original
    assert api.get(f"/api/tasks/{task['id']}/share?format=zip").status_code == 422
    assert api.get("/api/projects/no-such-id/share").status_code == 404


def test_share_rejects_untrusted_report_keys_and_values():
    marker = 'TEST-UNTRUSTED-ARCHIVE'
    task = dict(kind=marker, protocol=marker, packet_count=marker, wire_status=marker, sensitive_categories=[marker])
    report = {"checks": [{"field": "tcp." + marker, "message": marker, "packet": marker, "status": "failed"}],
              "counts": {"passed": marker}}
    data = summary([task], report)
    assert marker not in json.dumps(data) and data["findings"][0]["rule"] == "unknown"
    assert sensitive_categories(b'X-Api-Key: test') == ["身份凭据"]
    assert not sensitive_categories(b'GET / HTTP/1.1\r\nHost: example.test\r\n\r\n')


@pytest.mark.parametrize("protocol", ["tcp", "udp", "icmp"])
def test_sensitive_categories_survive_reassembly_and_reupload(api, protocol):
    body = "session=demo&passphrase=example&token=TESTING-CREDENTIAL"
    generated = api.post("/api/generate", json={"scenario": {
        "protocol": protocol, "request_body": body, "server_port": 9021, "mss": 4,
    }}).json()
    content = api.get(generated["downloads"]["pcap"]).content
    upload = api.post("/api/validate", files={"file": ("test.pcap", content)}).json()
    assert set(upload["sensitive_categories"]) == {"身份凭据", "Cookie", "密码字段"}
    assert "TESTING-CREDENTIAL" not in api.get(f"/api/tasks/{upload['id']}/share").text
