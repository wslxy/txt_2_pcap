import io
import json
import time
from concurrent.futures import ThreadPoolExecutor
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient
from scapy.layers.inet import IP, TCP
from scapy.utils import rdpcap

from backend.app.main import create_app


@pytest.fixture
def api(tmp_path):
    with TestClient(create_app(tmp_path)) as client:
        yield client


def request_json(response):
    assert response.status_code == 200, response.text[:500]
    return response.json()


def test_offline_generation_and_download_are_reproducible(api, tmp_path):
    assert request_json(api.get("/api/health"))["status"] == "ok"
    assert request_json(api.get("/api/projects"))[0]["id"] == "default"
    data = {"name": "../示例", "template_id": "http-post", "scenario": {
        "client_ip": "192.0.2.7", "server_ip": "203.0.113.20", "client_port": 12345, "server_port": 8080,
        "request_body": "  好\n", "response_body": "世界", "seed": 1456, "start_time": 1700000000,
    }}
    preview = request_json(api.post("/api/preview", json=data))
    assert preview["packet_count"] == 9 and preview["report"]["passed"]
    assert request_json(api.get("/api/tasks")) == []
    with ThreadPoolExecutor(max_workers=2) as pool:
        one, two = list(pool.map(lambda _: request_json(api.post("/api/generate", json=data)), [0, 1]))
    assert one["status"] == two["status"] == "success"
    assert one["downloads"]["pcap"] != two["downloads"]["pcap"]
    assert one["random_seed"] == data["scenario"]["seed"]
    assert one["packets"] == preview["packets"]
    assert one["engine_version"] and one["scapy_version"] and one["logs"]
    assert one["filename"].endswith(".pcap") and "/" not in one["filename"]
    assert "files" not in one and str(tmp_path) not in json.dumps(one)
    urls = one["downloads"]
    assert request_json(api.get(urls["config"])) == one["input_snapshot"]
    assert request_json(api.get(urls["report"]))["packet_count"] == 9
    assert api.get(urls["markdown"]).text.startswith("#")
    capture = api.get(urls["pcap"])
    assert "attachment" in capture.headers["Content-Disposition"]
    assert capture.content == api.get(two["downloads"]["pcap"]).content
    packets = rdpcap(io.BytesIO(capture.content))
    assert len(packets) == 9
    req = packets[3]
    assert (req[IP].src, req[IP].dst) == ("192.0.2.7", "203.0.113.20")
    assert (req[TCP].sport, req[TCP].dport, str(req[TCP].flags)) == (12345, 8080, "PA")
    assert packets[4][TCP].ack == (req[TCP].seq + len(bytes(req[TCP].payload))) % 2**32
    assert b"Content-Length: 6" in bytes(req[TCP].payload)
    assert bytes(req[TCP].payload).endswith("  好\n".encode())
    assert bytes(packets[5][TCP].payload).endswith("世界".encode())
    uploaded = request_json(api.post("/api/validate", files={"file": ("demo.pcap", capture.content)}))
    assert uploaded["status"] == "success" and uploaded["kind"] == "validate"
    assert uploaded["packet_count"] == 9
    assert len(request_json(api.get("/api/tasks"))) == 3
    with TestClient(create_app(tmp_path)) as new_client:
        saved = request_json(new_client.get(f"/api/tasks/{one['id']}"))
        assert saved == one
        assert new_client.get(urls["pcap"]).content == capture.content


def test_every_preset_has_valid_wire_bytes(api):
    templates = request_json(api.get("/api/templates"))
    assert len(templates) >= 16
    for item in templates:
        assert item["parameters"] and item["lesson"] and item["rule"] and item["version"]
        task = request_json(api.post("/api/generate", json={"template_id": item["id"]}))
        assert task["status"] == "success", (item["id"], task["report"]["checks"])
        assert task["packet_count"] == item["expected_packets"]
        packets = rdpcap(io.BytesIO(api.get(task["downloads"]["pcap"]).content))
        assert len(packets) == item["expected_packets"]
        if item["id"] == "tcp-rst":
            assert packets[-1][TCP].flags.R
        if item["id"] == "http-404":
            assert b"HTTP/1.1 404" in bytes(packets[5])


def test_corrupt_capture_and_expert_edits_cannot_pass(api):
    task = request_json(api.post("/api/validate", files={"file": ("broken.pcap", b"not a capture")}))
    assert task["status"] == "failed" and task["report"]["counts"]["failed"] > 0
    assert task["error_code"] == "VALIDATION_FAILED"
    assert task["finished_at"] and task["downloads"]["report"]
    body = {"scenario": {"overrides": [{"index": 5, "ack": 7}]}}
    task = request_json(api.post("/api/generate", json=body))
    assert task["status"] == "failed" and "pcap" not in task["downloads"]
    assert task["report"]["counts"]["failed"] > 0
    assert api.get(f"/api/tasks/{task['id']}/files/pcap").status_code == 404
    invalid = api.post("/api/templates", json={"name": "broken", **body})
    assert invalid.status_code == 422 and invalid.json()["code"] == "INVALID_TEMPLATE"


def test_local_boundaries_and_input_errors(api):
    assert api.get("/api/health", headers={"host": "outside.example"}).status_code == 403
    ready = api.get("/api/ready")
    assert ready.status_code == 200 and ready.json()["ready"] and ready.json()["schema_version"] == 2
    assert api.get("/api/health", headers={"origin": "https://outside.example"}).status_code == 403
    assert api.get("/api/tasks/missing/files/pcap").status_code == 404
    assert api.delete("/api/projects/default").status_code == 409
    assert api.post("/api/generate", json={"template_id": "unknown"}).status_code == 404
    for scenario in [{"client_port": 65536}, {"client_ip": "not-an-ip"}, {"host": "bad:port"},
                     {"request_headers": "wrong"}, {"overrides": [{"index": 22, "ttl": 2}]}]:
        response = api.post("/api/generate", json={"scenario": scenario})
        assert response.status_code == 422 and response.json()["code"]
    assert request_json(api.get("/api/tasks")) == []
    assert api.post("/api/validate", files={"file": ("x", b"x" * (16 * 1024**2 + 1))}).status_code == 413
    assert api.post("/api/templates/import", files={"file": ("x", b"{")}).status_code == 422


def test_project_and_template_round_trip(api):
    project = request_json(api.post("/api/projects", json={
        "name": "实验 1", "tags": ["内网"], "defaults": {"client_ip": "192.0.2.5", "ttl": 50},
    }))
    project_id = project["id"]
    base = f"/api/projects/{project_id}"
    query = f"?project_id={project_id}"
    edited = request_json(api.put(base, json={"name": "实验 2", "description": "测试"}))
    assert edited["tags"] == ["内网"] and edited["defaults"]["ttl"] == 50
    template = request_json(api.post("/api/templates/http-get/copy" + query))
    t_url = f"/api/templates/{template['id']}"
    assert api.get(t_url).status_code == 404
    template = request_json(api.put(t_url, json={
        "project_id": project_id, "name": "自定义预置", "scenario": {"url": "/example"},
    }))
    assert template["version"] == "1.1"
    template_bytes = api.get(t_url + "/export" + query).content
    imported = request_json(api.post("/api/templates/import" + query, files={"file": ("demo.json", template_bytes)}))
    assert imported["id"] != template["id"] and imported["scenario"] == template["scenario"]
    assert api.delete("/api/templates/" + imported["id"]).status_code == 200
    task = request_json(api.post("/api/generate", json={"project_id": project_id, "template_id": template["id"]}))
    assert task["input_snapshot"]["ttl"] == 50
    copied = request_json(api.post(base + "/copy"))
    assert copied["id"] != project_id and copied["defaults"] == edited["defaults"]
    assert request_json(api.get("/api/tasks?project_id=" + copied["id"])) == []
    archive = api.get(base + "/export")
    assert archive.status_code == 200
    with ZipFile(io.BytesIO(archive.content)) as saved:
        assert {"templates/", "scenarios/", "batch_jobs/", "artifacts/", "validation_reports/",
                "project.json"}.issubset(saved.namelist())
    restored = request_json(api.post("/api/projects/import", files={"file": ("project.zip", archive.content)}))
    restored_id = restored["id"]
    assert restored_id != project_id
    restored_task = request_json(api.get("/api/tasks?project_id=" + restored_id))[0]
    assert restored_task["id"] != task["id"] and restored_task["template_id"] != template["id"]
    restored_template = request_json(api.get(f"/api/templates/{restored_task['template_id']}?project_id={restored_id}"))
    assert restored_template["version"] == template["version"]
    assert api.get(restored_task["downloads"]["pcap"]).content == api.get(task["downloads"]["pcap"]).content
    assert api.delete(base).status_code == 200
    assert api.get(task["downloads"]["pcap"]).status_code == 404
    assert api.get(restored_task["downloads"]["pcap"]).status_code == 200


def test_unsafe_project_import_is_atomic(api, tmp_path):
    data = io.BytesIO()
    with ZipFile(data, "w") as archive:
        archive.writestr("project.json", json.dumps({"format_version": 1, "name": "无效"}))
        archive.writestr("../oops", "bad")
    response = api.post("/api/projects/import", files={"file": ("test.zip", data.getvalue())})
    assert response.status_code == 422 and response.json()["code"] == "UNSAFE_ARCHIVE"
    assert not (tmp_path.parent / "oops").exists()
    assert len(request_json(api.get("/api/projects"))) == 1


def test_tampered_capture_rolls_back_every_project_member(api, tmp_path):
    generated = [request_json(api.post("/api/generate", json={"template_id": name}))
                 for name in ("http-get", "udp")]
    exported = api.get("/api/projects/default/export")
    assert exported.status_code == 200
    data = io.BytesIO()
    with ZipFile(io.BytesIO(exported.content)) as original, ZipFile(data, "w") as modified:
        for name in original.namelist():
            content = original.read(name)
            if name == f"artifacts/{generated[-1]['id']}/pcap.pcap":
                content = content[:-1]
            modified.writestr(name, content)
    before = set((tmp_path / "artifacts").iterdir())
    response = api.post("/api/projects/import", files={"file": ("edited.zip", data.getvalue())})
    assert response.status_code == 422 and response.json()["code"] == "INVALID_ARCHIVE"
    assert len(request_json(api.get("/api/projects"))) == 1
    assert set((tmp_path / "artifacts").iterdir()) == before
    assert len(request_json(api.get("/api/tasks"))) == 2


def test_concurrent_template_updates_get_distinct_versions(api):
    template = request_json(api.post("/api/templates/http-get/copy"))
    url = "/api/templates/" + template["id"]

    def edit(n):
        return request_json(api.put(url, json={"name": f"v{n}", "scenario": {"response_body": str(n)}}))

    with ThreadPoolExecutor(max_workers=2) as pool:
        edits = list(pool.map(edit, [1, 2]))
    assert sorted(t["version"] for t in edits) == ["1.1", "1.2"]
    assert request_json(api.get(url)) == next(t for t in edits if t["version"] == "1.2")


def test_report_write_failure_never_publishes_capture(api, monkeypatch):
    def unavailable(path, data):
        raise OSError("disk full")

    monkeypatch.setattr("backend.app.services.captures.atomic_bytes", unavailable)
    response = api.post("/api/generate", json={"template_id": "http-get"})
    assert response.status_code == 500 and response.json()["code"] == "IO_ERROR"
    task_id = response.json()["details"]["task_id"]
    task = request_json(api.get("/api/tasks/" + task_id))
    assert task["status"] == "failed" and task["finished_at"]
    assert task["error_code"] == "IO_ERROR" and set(task["downloads"]) == {"config"}
    assert api.get(f"/api/tasks/{task_id}/files/pcap").status_code == 404
    assert request_json(api.get(task["downloads"]["config"])) == task["input_snapshot"]


def _finish_batch(api, task_id):
    expiry = time.monotonic() + 20
    while time.monotonic() < expiry:
        task = request_json(api.get("/api/batches/" + task_id))
        if task["status"] not in {"queued", "running"}:
            return task
        time.sleep(0.05)
    pytest.fail("批量任务未在限定时间内结束")


def test_batch_project_archive_keeps_files_and_frozen_retry(api):
    project = request_json(api.post("/api/projects", json={"name": "测试批量归档"}))
    source_id = project["id"]
    job = {
        "format": "jsonl", "project_id": source_id,
        "source": '{"protocol":"dns"}\n{"protocol":"udp","server_port":70000}',
        "seed": 42, "start_time": 1700000000,
    }
    queued = api.post("/api/batches", json=job)
    assert queued.status_code == 202
    source = _finish_batch(api, queued.json()["id"])
    assert source["status"] == "partial" and source["succeeded"] == source["failed_count"] == 1
    archive = api.get(f"/api/projects/{source_id}/export")
    assert archive.status_code == 200
    project_copy = request_json(api.post("/api/projects/import", files={"file": ("p.zip", archive.content)}))
    copied_id = project_copy["id"]
    copied = request_json(api.get("/api/tasks?project_id=" + copied_id))[0]
    restored = request_json(api.get("/api/batches/" + copied["id"]))
    assert restored["id"] != source["id"] and restored["project_id"] == copied_id
    assert restored["input_snapshot"] == source["input_snapshot"]
    assert restored["items"] == source["items"]
    for key in ("manifest", "config", "zip", "report", "markdown"):
        old_url, new_url = source["downloads"][key], restored["downloads"][key]
        assert old_url != new_url
        assert api.get(old_url).content == api.get(new_url).content
    assert api.delete("/api/projects/" + source_id).status_code == 200
    retry = request_json(api.post("/api/batches/" + copied["id"] + "/retry"))
    result = _finish_batch(api, retry["id"])
    assert result["project_id"] == copied_id
    assert result["status"] == "partial" and result["items"] == restored["items"]
    file = result["items"][0]["file"]
    with ZipFile(io.BytesIO(api.get(result["downloads"]["zip"]).content)) as retried:
        with ZipFile(io.BytesIO(api.get(copied["downloads"]["zip"]).content)) as initial:
            assert retried.read(file) == initial.read(file)
            assert api.get(f"/api/batches/{copied['id']}/items/1/pcap").content == initial.read(file)
