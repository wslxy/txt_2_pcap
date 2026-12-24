import io
import json
import time
from pathlib import Path
from threading import Event
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient
from scapy.layers.inet import IP, TCP
from scapy.utils import rdpcap

from backend import batches
from backend.app.main import create_app

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(tmp_path)) as api:
        yield api


def finish(client, key):
    until = time.monotonic() + 25
    while time.monotonic() < until:
        task = client.get("/api/batches/" + key).json()
        if task["status"] not in {"queued", "running", "paused", "cancelling"}:
            return task
        time.sleep(.05)
    pytest.fail("批量任务未完成")


@pytest.mark.parametrize(("mode", "file", "count"), [
    ("matrix", "matrix.json", 8), ("csv", "batch.csv", 2),
    ("csv", "http.csv", 2), ("jsonl", "batch.jsonl", 3),
])
def test_batch_examples_read_back_real_bytes(client, mode, file, count):
    job = {"format": mode, "source": (EXAMPLES / file).read_text(encoding="utf-8"),
           "seed": 0, "start_time": 1700000000, "filename": "case-{protocol}"}
    preview = client.post("/api/batches/preview", json=job).json()
    assert preview["total"] == preview["valid"] == count
    assert not client.get("/api/tasks").json()
    response = client.post("/api/batches", json=job)
    assert response.status_code == 202
    task = finish(client, response.json()["id"])
    assert task["status"] == "success" and task["completed"] == count
    links = task["downloads"]
    manifest = client.get(links["manifest"]).json()
    assert manifest["items"] == task["items"]
    with ZipFile(io.BytesIO(client.get(links["zip"]).content)) as archive:
        assert json.loads(archive.read("manifest.json")) == manifest
        assert len({item["file"] for item in task["items"]}) == count
        for i, item in enumerate(task["items"]):
            assert item["seed"] == preview["items"][i]["seed"]
            raw = archive.read(item["file"])
            if not i:
                url = f"/api/batches/{task['id']}/items/1"
                assert client.get(url + "/pcap").content == raw
                report = client.get(url).json()
                assert report["passed"] and len(report["packets"]) == item["packet_count"]
                assert bytes.fromhex(report["packets"][0]["hex"]) == bytes(rdpcap(io.BytesIO(raw))[0])
            packets = rdpcap(io.BytesIO(raw))
            assert len(packets) == item["packet_count"]
            assert packets[0].time == 1700000000
            assert json.loads(archive.read(item["report"]))["passed"]
            if file == "http.csv":
                assert packets[0][IP].dst == f"203.0.113.{10+i}"
                assert packets[0][TCP].dport == [8080, 80][i]
                assert packets[4][TCP].ack == packets[3][TCP].seq + len(bytes(packets[3][TCP].payload))
            if mode == "matrix":
                assert packets[0][IP].src == ("192.0.2.10" if i < 4 else "192.0.2.11")
                assert bytes(packets[5][TCP].payload).startswith([b"HTTP/1.1 200", b"HTTP/1.1 404"][i%2])


@pytest.mark.parametrize("fail_fast", [False, True])
def test_stop_or_continue_and_physical_line_numbers(client, fail_fast):
    job = {"format": "csv", "fail_fast": fail_fast, "concurrency": 4,
           "source": 'request_body,server_port,seed\n"first\nline",80,11\ntwo,65536,22\nthree,8080,33'}
    preview = client.post("/api/batches/preview", json=job).json()
    assert preview["valid"] == 2
    assert [r["line"] for r in preview["items"]] == [2, 4, 5]
    assert "server_port" in preview["items"][1]["error"]
    task = finish(client, client.post("/api/batches", json=job).json()["id"])
    assert task["status"] == "partial" and task["failed_count"] == 1
    assert task["items"][2]["status"] == ("skipped" if fail_fast else "success")
    assert task["succeeded"] == (1 if fail_fast else 2)
    for index in (0, 2, 4):
        assert client.get(f"/api/batches/{task['id']}/items/{index}/pcap").status_code == 404
    with ZipFile(io.BytesIO(client.get(task["downloads"]["zip"]).content)) as archive:
        assert json.loads(archive.read("failed/00002.json"))["line"] == 4


def test_pause_continue_cancel_retry_are_record_boundaries(client, monkeypatch):
    started, release = Event(), Event()
    run_item = batches._run_item

    def hold_first(*args):
        started.set()
        assert release.wait(10)
        return run_item(*args)

    monkeypatch.setattr(batches, "_run_item", hold_first)
    job = {"format": "matrix", "source": '{"server_port":[80,81,82]}', "concurrency": 1}
    key = client.post("/api/batches", json=job).json()["id"]
    base = "/api/batches/" + key
    try:
        assert started.wait(10)
        assert client.post(base + "/pause").json()["status"] == "paused"
        assert client.post(base + "/resume").json()["status"] == "running"
        assert client.post(base + "/retry").status_code == 409
        assert client.post(base + "/pause").json()["status"] == "paused"
        assert client.post(base + "/cancel").json()["status"] == "cancelling"
    finally:
        release.set()
    task = finish(client, key)
    assert task["status"] == "cancelled" and task["completed"] == 1
    assert [i["status"] for i in task["items"]] == ["success", "skipped", "skipped"]
    assert client.get(task["downloads"]["manifest"]).json()["status"] == "cancelled"
    retry = finish(client, client.post(base + "/retry").json()["id"])
    assert retry["id"] != key and retry["status"] == "success"
    assert retry["input_snapshot"] == task["input_snapshot"]
    assert client.get(base).json()["status"] == "cancelled"


def test_queued_cancellation_is_independent_of_paused_jobs(client, monkeypatch):
    release = Event()
    run_item = batches._run_item

    def hold(*args):
        assert release.wait(20)
        return run_item(*args)

    monkeypatch.setattr(batches, "_run_item", hold)
    job = {"format": "jsonl", "source": '{"protocol":"dns"}', "concurrency": 1}
    paused = []
    try:
        for _ in range(2):
            key = client.post("/api/batches", json=job).json()["id"]
            url = "/api/batches/" + key
            paused.append(url)
            until = time.monotonic() + 5
            while client.get(url).json()["status"] != "running":
                assert time.monotonic() < until
                time.sleep(.02)
            assert client.post(url + "/pause").json()["status"] == "paused"
        key = client.post("/api/batches", json=job).json()["id"]
        assert client.post(f"/api/batches/{key}/cancel").json()["status"] == "cancelling"
        task = finish(client, key)
        assert task["status"] == "cancelled" and task["completed"] == 0
        assert task["items"][0]["status"] == "skipped"
        assert client.get(task["downloads"]["manifest"]).status_code == 200
    finally:
        release.set()
        for url in paused:
            client.post(url + "/cancel")


def test_invalid_jsonl_reports_the_row_and_error_in_chinese(client):
    job = {"format": "jsonl", "source": '{bad}\n{"server_port":70000}\n{"template_id":[]}'}
    preview = client.post("/api/batches/preview", json=job).json()
    assert preview["valid"] == 0
    assert "JSON 格式错误" in preview["items"][0]["error"]
    assert "server_port · 最大值为 65535" == preview["items"][1]["error"]
    assert preview["items"][2]["line"] == 3


@pytest.mark.parametrize("params", [
    {"source": '{"ttl":[]}'}, {"source": '{"ttl":1}'}, {"source": '{"ttl":' + json.dumps(list(range(501))) + '}'},
    {"concurrency":5}, {"filename":"../{index}"}, {"filename":"{seed.__class__}"}, {"source":"{}"},
])
def test_reject_unbounded_or_unsafe_job_before_creating_files(client, params):
    job = {"format": "matrix", "source": '{"ttl":[64]}', **params}
    result = client.post("/api/batches", json=job)
    assert result.status_code == 422 and result.json()["code"]
    assert client.get("/api/tasks").json() == []
