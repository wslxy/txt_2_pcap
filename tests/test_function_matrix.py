"""Stable product-level regression matrix for the Studio API and CLI."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import time
import uuid
from pathlib import Path
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient
from scapy.utils import rdpcap

from backend.app.main import create_app
from pcap_validation import validate_pcap
from txt_2_pcap import csv_to_pcap

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_IDS = (
    "http-get", "http-post", "http-login", "http-401", "http-403", "http-404",
    "http-500", "http-download", "tcp-handshake", "tcp-rst", "udp", "dns",
    "icmp", "arp", "mqtt", "modbus",
)


@pytest.fixture
def repo_temp_dir():
    """Use a repo-local disposable directory instead of Windows' shared temp ACL."""
    base = ROOT / ".test-tmp"
    directory = base / f"matrix-{uuid.uuid4().hex}"
    directory.mkdir(parents=True, exist_ok=False)
    try:
        yield directory
    finally:
        shutil.rmtree(directory, ignore_errors=True)


@pytest.fixture
def client(repo_temp_dir):
    with TestClient(create_app(repo_temp_dir)) as test_client:
        yield test_client


def response_json(response, status=200):
    assert response.status_code == status, response.text[:500]
    return response.json()


def finish_batch(client: TestClient, task_id: str) -> dict:
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        task = response_json(client.get(f"/api/batches/{task_id}"))
        if task["status"] not in {"queued", "running", "paused", "cancelling"}:
            return task
        time.sleep(0.03)
    pytest.fail("批量任务未在 20 秒内完成")


def test_matrix_health_openapi_routes_and_frontend_contract(client):
    health = response_json(client.get("/api/health"))
    assert health["status"] == "ok"
    assert "available" in health["tshark"]

    schema = response_json(client.get("/openapi.json"))
    paths = set(schema["paths"])
    required = {
        "/api/ready", "/api/jobs", "/api/jobs/validate", "/api/jobs/{task_id}/cancel", "/api/jobs/{task_id}/retry",
        "/api/tasks/{task_id}/packets", "/api/tasks/{task_id}/packets/{index}",
        "/api/projects/{project_id}/cleanup",
        "/api/health", "/api/projects", "/api/templates", "/api/preview", "/api/generate",
        "/api/validate", "/api/tasks", "/api/batches", "/api/batches/preview",
        "/api/batches/{task_id}/items/{index}", "/api/batches/{task_id}/items/{index}/pcap",
    }
    assert required <= paths

    package = json.loads((ROOT / "frontend" / "package.json").read_text(encoding="utf-8"))
    assert package["scripts"]["typecheck"] == "tsc --noEmit"
    assert package["scripts"]["build"]
    app_text = (ROOT / "frontend" / "src" / "App.tsx").read_text(encoding="utf-8")
    for route in ("/", "/builder", "/templates", "/batch", "/validate", "/tasks", "/projects", "/knowledge"):
        assert route in app_text


@pytest.mark.parametrize("template_id", TEMPLATE_IDS)
def test_matrix_all_presets_generate_download_and_revalidate(client, template_id):
    task = response_json(client.post("/api/generate", json={
        "name": f"回归 · {template_id}",
        "template_id": template_id,
        "scenario": {"seed": 20261224, "start_time": 1700000000},
    }))
    assert task["status"] == "success"
    assert task["report"]["passed"]
    capture = client.get(task["downloads"]["pcap"])
    assert capture.status_code == 200
    packets = rdpcap(io.BytesIO(capture.content))
    assert len(packets) == task["packet_count"] > 0
    report = response_json(client.get(task["downloads"]["report"]))
    assert report["passed"] and report["packet_count"] == len(packets)


def test_matrix_cli_example_is_a_real_reproducible_pcap(repo_temp_dir):
    output = repo_temp_dir / "examples.pcap"
    count = csv_to_pcap(ROOT / "examples" / "http.csv", output, seed=42, start_time=1700000000)
    assert count == 2
    packets = rdpcap(str(output))
    assert len(packets) == 18
    report = validate_pcap(output)
    assert report["passed"] and report["counts"]["failed"] == 0


def test_matrix_generation_upload_download_and_project_archive(client):
    project = response_json(client.post("/api/projects", json={
        "name": "功能矩阵项目", "tags": ["回归"], "defaults": {"ttl": 55},
    }))
    project_id = project["id"]
    custom = response_json(client.post("/api/templates/http-get/copy?project_id=" + project_id))
    assert custom["project_id"] == project_id
    task = response_json(client.post("/api/generate", json={
        "project_id": project_id, "template_id": custom["id"],
        "name": "矩阵生成", "scenario": {"response_body": "回归通过", "seed": 9},
    }))
    assert task["input_snapshot"]["ttl"] == 55
    pcap = client.get(task["downloads"]["pcap"]).content
    uploaded = response_json(client.post(f"/api/validate?project_id={project_id}", files={"file": ("matrix.pcap", pcap)}))
    assert uploaded["status"] == "success" and uploaded["packet_count"] == task["packet_count"]
    assert client.get(task["downloads"]["config"]).json() == task["input_snapshot"]
    archive = client.get(f"/api/projects/{project_id}/export")
    assert archive.status_code == 200
    with ZipFile(io.BytesIO(archive.content)) as zip_file:
        assert {"project.json", "templates/", "scenarios/", "artifacts/", "validation_reports/"} <= set(zip_file.namelist())
    restored = response_json(client.post("/api/projects/import", files={"file": ("matrix.zip", archive.content)}))
    restored_tasks = response_json(client.get(f"/api/tasks?project_id={restored['id']}"))
    assert len(restored_tasks) == 2
    restored_generate = next(item for item in restored_tasks if item["kind"] == "generate")
    assert client.get(restored_generate["downloads"]["pcap"]).content == pcap


def test_matrix_batch_success_partial_and_row_download(client):
    source = "{\"protocol\":\"dns\",\"dns_name\":\"example.test\"}\n{bad}\n{\"protocol\":\"udp\",\"server_port\":70000}"
    preview = response_json(client.post("/api/batches/preview", json={
        "format": "jsonl", "source": source, "seed": 42, "start_time": 1700000000,
    }))
    assert (preview["total"], preview["valid"]) == (3, 1)
    queued = response_json(client.post("/api/batches", json={
        "format": "jsonl", "source": source, "seed": 42, "start_time": 1700000000,
    }), 202)
    task = finish_batch(client, queued["id"])
    assert task["status"] == "partial"
    assert task["succeeded"] == 1 and task["failed_count"] == 2
    item = task["items"][0]
    assert item["status"] == "success"
    detail = response_json(client.get(f"/api/batches/{task['id']}/items/1"))
    assert detail["passed"] and detail["packet_count"] == item["packet_count"]
    assert client.get(f"/api/batches/{task['id']}/items/1/pcap").status_code == 200
    assert client.get(f"/api/batches/{task['id']}/items/2/pcap").status_code == 404
    with ZipFile(io.BytesIO(client.get(task["downloads"]["zip"]).content)) as zip_file:
        manifest = json.loads(zip_file.read("manifest.json"))
        assert manifest["items"] == task["items"]


@pytest.mark.parametrize("payload", [
    {"template_id": "missing-template"},
    {"scenario": {"client_ip": "not-an-ip"}},
    {"scenario": {"client_port": 65536}},
    {"scenario": {"overrides": [{"index": 50, "ttl": 2}]}},
])
def test_matrix_error_boundaries_are_structured_and_side_effect_free(client, payload):
    result = client.post("/api/generate", json=payload)
    assert result.status_code in {404, 422}
    body = result.json()
    assert body["code"] and body["message"]
    assert response_json(client.get("/api/tasks")) == []


def test_matrix_cli_and_frontend_build_entrypoints_exist():
    assert (ROOT / "txt_2_pcap.py").is_file()
    assert (ROOT / "frontend" / "package-lock.json").is_file()
    assert (ROOT / "frontend" / "src" / "App.tsx").is_file()
    npm = "npm.cmd" if os.name == "nt" else "npm"
    result = subprocess.run(
        [npm, "run", "typecheck"], cwd=ROOT / "frontend", capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
