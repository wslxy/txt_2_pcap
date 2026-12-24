"""Resolve one session, build and reread real PCAP bytes, then publish its report."""

from __future__ import annotations

import re
import secrets
import tempfile
import time
from pathlib import Path

from packet_engine import SessionSpec, build_packets, write_pcap
from pcap_validation import report_markdown, validate_pcap

from ..schemas import Scenario
from ..store import APIError, Store, atomic_bytes, public_task


def resolve_scenario(store: Store, request: Scenario) -> SessionSpec:
    project = store.get_project(request.project_id)
    values = {}
    if request.template_id:
        template = store.get_template(request.template_id, request.project_id)
        values.update(template["scenario"])
    values.update(project["defaults"])
    values.update(request.scenario)
    if values.get("seed") is None:
        values["seed"] = secrets.randbits(32)
    if values.get("start_time") is None:
        values["start_time"] = round(time.time(), 6)
    return SessionSpec.model_validate(values)


def safe_filename(name: str, task_id: str) -> str:
    stem = re.sub(r"[^\w.-]+", "-", name).strip(".-")[:64] or "capture"
    if stem.lower().endswith(".pcap"):
        stem = stem[:-5]
    if re.match(r"^(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])\.", stem, re.IGNORECASE):
        stem = "capture-" + stem
    return f"{stem}-{task_id[:8]}.pcap"


def preview(store: Store, request: Scenario) -> dict:
    spec = resolve_scenario(store, request)
    packets = build_packets(spec)
    with tempfile.TemporaryDirectory(dir=store.root) as temp:
        path = Path(temp) / "preview.pcap"
        write_pcap(path, packets)
        report = validate_pcap(path, expected=spec, use_tshark=request.tshark)
    return {
        "packet_count": report["packet_count"], "packets": report.pop("packets"),
        "report": report, "scenario": spec.model_dump(mode="json"),
    }


def _publish(store: Store, task: dict, path: Path, report: dict) -> dict:
    task_id = task["id"]
    store.save_json(task_id, "report.json", report)
    atomic_bytes(path.parent / "report.md", report_markdown(report).encode("utf-8"))
    publish = {"report": "report.json", "markdown": "report.md"}
    packets = report.pop("packets")
    passed = report["passed"] and report["packet_count"] > 0 and not report["counts"]["failed"]
    protocol = task["protocol"]
    if task["kind"] == "validate":
        protocols = {str(packet["protocol"]).lower() for packet in packets}
        protocol = next((p for p in ("http", "mqtt", "modbus", "dns", "tcp", "udp", "icmp", "arp")
                         if p in protocols), "pcap")
    if passed or task["kind"] == "validate":
        publish["pcap"] = path.name
    else:
        path.unlink(missing_ok=True)
    store.log(task_id, f"已重读 {report['packet_count']} 个包，验证状态 {report['status']}")
    result = store.update_task(
        task_id, publish=publish, status="success" if passed else "failed", report=report, packets=packets,
        packet_count=report["packet_count"], protocol=protocol, validation_status=report["status"],
        filename=path.name if path.exists() else None,
        error_code=None if passed else "VALIDATION_FAILED",
        error_message=None if passed else "PCAP 验证未通过，请查看检查项",
    )
    return public_task(result)


def _process(store: Store, task: dict, source: bytes | list, spec: SessionSpec | None, tshark: bool) -> dict:
    task_id = task["id"]
    path = store.task_dir(task_id) / safe_filename(task["name"], task_id)
    try:
        store.save_json(task_id, "config.json", task["input_snapshot"])
        store.add_file(task_id, "config", "config.json")
        if isinstance(source, bytes):
            atomic_bytes(path, source)
        else:
            write_pcap(path, source)
        store.log(task_id, "开始读取 PCAP 并校验包结构和协议字段")
        report = validate_pcap(path, expected=spec, use_tshark=tshark)
        return _publish(store, task, path, report)
    except Exception as exc:
        code = "IO_ERROR" if isinstance(exc, OSError) else "CAPTURE_ERROR"
        message = "请检查数据目录的写入权限和可用空间" if code == "IO_ERROR" else "无法完成 PCAP 处理"
        store.log(task_id, f"{message}（{type(exc).__name__}）")
        store.update_task(task_id, status="failed", error_code=code, error_message=message)
        raise APIError(500, code, message, {"task_id": task_id}) from exc


def generate(store: Store, request: Scenario) -> dict:
    spec = resolve_scenario(store, request)
    packets = build_packets(spec)
    task = store.new_task("generate", request.project_id, request.name, spec.model_dump(mode="json"),
                          spec.seed, request.template_id, tshark=request.tshark)
    return _process(store, task, packets, spec, request.tshark)


def validate_upload(store: Store, project_id: str, filename: str, data: bytes, tshark: bool) -> dict:
    name = filename.replace("\\", "/").split("/")[-1][:120] or "上传文件"
    snapshot = {"filename": name, "size": len(data), "tshark": tshark}
    task = store.new_task("validate", project_id, name, snapshot, protocol="pcap", tshark=tshark)
    return _process(store, task, data, None, tshark)
