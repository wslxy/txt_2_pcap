"""Resolve one session, build and reread real PCAP bytes, then publish its report."""

from __future__ import annotations

import hashlib
import re
import secrets
import sqlite3
import tempfile
import time
from contextlib import nullcontext, suppress
from pathlib import Path

from packet_engine import SessionSpec, build_packets, write_pcap
from capture_formats import MAX_CAPTURE_SIZE, PCAPNG, classic_bytes
from pcap_validation import report_markdown, validate_pcap

from ..schemas import Scenario, merge_session
from ..store import APIError, Store, atomic_bytes, public_task
from .capture_io import verified_capture
from .reports import write_report
from .previews import PreviewCache

SOURCE_NAMES = {"source.pcap", "source.pcapng"}


def upload_metadata(data: bytes) -> dict:
    return {
        "size": len(data), "source_size": len(data),
        "source_file": "source.pcapng" if data.startswith(PCAPNG) else "source.pcap",
        "source_sha256": hashlib.sha256(data).hexdigest(),
    }


def upload_matches(snapshot: dict, data: bytes) -> bool:
    return (len(data) <= MAX_CAPTURE_SIZE
            and all(type(snapshot.get(k)) is type(v) and snapshot[k] == v for k, v in upload_metadata(data).items()))


def read_upload(store: Store, task: dict) -> bytes:
    """Use only the frozen original. Legacy synchronous uploads had no source digest."""
    snapshot = task["input_snapshot"]
    name = snapshot.get("source_file")
    if not isinstance(name, str) or name not in SOURCE_NAMES:
        raise APIError(409, "SOURCE_UNAVAILABLE", "原始上传文件未保存，请重新上传")
    try:
        path = store.task_dir(task["id"]) / name
        if path.is_symlink() or not path.is_file():
            raise OSError
        with path.open("rb") as stream:
            data = stream.read(MAX_CAPTURE_SIZE + 1)
    except OSError as exc:
        raise APIError(409, "SOURCE_UNAVAILABLE", "原始上传文件不存在，请重新上传") from exc
    if not upload_matches(snapshot, data):
        raise APIError(409, "SOURCE_CORRUPT", "原始上传文件与配置快照不一致")
    return data


def create_capture_task(store: Store, project_id: str, name: str, tshark: bool,
                        spec: SessionSpec | None, data: bytes | None, template_id: str | None,
                        *, queued: bool = False) -> dict:
    """Freeze inputs before a worker can fail or be cancelled, for both API paths."""
    if spec is not None:
        snapshot = spec.model_dump(mode="json")
    else:
        if data is None:
            raise ValueError("缺少上传文件")
        name = name.replace("\\", "/").split("/")[-1][:120].strip() or "上传文件"
        snapshot = {"filename": name, "tshark": tshark, **upload_metadata(data)}
    task = store.new_task(
        "generate" if spec else "validate", project_id, name, snapshot,
        spec.seed if spec else None, template_id, tshark=tshark, protocol=spec.protocol if spec else "pcap",
        **({"status": "queued", "stage": "queued"} if queued else {}),
    )
    key = task["id"]
    try:
        store.save_json(key, "config.json", snapshot)
        task = store.update_task(key, publish={"config": "config.json"})
        if data is not None:
            atomic_bytes(store.task_dir(key) / snapshot["source_file"], data)
        return task
    except (OSError, sqlite3.Error, APIError) as exc:
        message = "无法保存任务配置或上传原件，请检查数据目录和可用空间"
        store.update_task(key, status="failed", error_code="IO_ERROR", error_message=message)
        raise APIError(500, "IO_ERROR", message, {"task_id": key}) from exc


def resolve_scenario(store: Store, request: Scenario) -> SessionSpec:
    project = store.get_project(request.project_id)
    values = {}
    if request.template_id:
        template = store.get_template(request.template_id, request.project_id)
        values.update(template["scenario"])
    merge_session(values, project["defaults"])
    merge_session(values, request.scenario)
    if values.get("seed") is None:
        values["seed"] = secrets.randbits(32)
    if values.get("start_time") is None:
        values["start_time"] = round(time.time(), 6)
    return SessionSpec.model_validate(values)


def safe_filename(name: str, task_id: str) -> str:
    stem = re.sub(r"[^\w.-]+", "-", name).strip(".-")[:64] or "capture"
    if stem.lower().endswith((".pcap", ".pcapng")):
        stem = stem.rsplit('.',1)[0] or 'capture'
    if re.match(r"^(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])\.", stem, re.IGNORECASE):
        stem = "capture-" + stem
    return f"{stem}-{task_id[:8]}.pcap"


def preview(store: Store, request: Scenario, *, cache: PreviewCache | None = None) -> dict:
    spec = resolve_scenario(store, request)
    packets = build_packets(spec)
    with tempfile.TemporaryDirectory(dir=store.root) as temp:
        path = Path(temp) / "preview.pcap"
        write_pcap(path, packets)
        if cache is None:
            report = validate_pcap(path, expected=spec, use_tshark=request.tshark)
        else:
            raw: list[bytes] = []
            report = validate_pcap(path, expected=spec, use_tshark=request.tshark,
                                   include_dump=False, capture_frames=raw)
            rows = report.pop("packets")
            # A delete during validation must not repopulate the project's cache.
            with store.file_lock:
                store.get_project(request.project_id)
                token = cache.save(request.project_id, rows, raw)
            return {
                "preview_id": token, "packet_count": report["packet_count"], "report": report,
                "packets": [{k: v for k, v in p.items() if k != "layers"} for p in rows],
                "scenario": {"seed": spec.seed, "start_time": spec.start_time},
            }
    return {
        "packet_count": report["packet_count"], "packets": report.pop("packets"),
        "report": report, "scenario": spec.model_dump(mode="json"),
    }


def _publish(store: Store, task: dict, path: Path, report: dict) -> dict:
    task_id = task["id"]
    if report["format"] == "pcapng" and report["passed"]:
        try:
            data = classic_bytes(path)
        except ValueError as exc:
            report["scope_warnings"].append(str(exc))
        else:
            atomic_bytes(path.parent / "converted.pcap", data)
            converted = validate_pcap(path.parent / "converted.pcap")
            if converted["passed"] and converted["packet_count"] == report["packet_count"]:
                report["classic_available"] = True
    write_report(path.parent, report)
    atomic_bytes(path.parent / "report.md", report_markdown(report).encode("utf-8"))
    publish = {"report": "report.json", "markdown": "report.md"}
    if report.get("classic_available"):
        publish["classic"] = "converted.pcap"
    packets = report.pop("packets")
    passed = report["passed"] and report["packet_count"] > 0 and not report["counts"]["failed"]
    sensitive = set(task.get("sensitive_categories", [])) | set(report.get("sensitive_categories", []))
    protocol = task["protocol"]
    if task["kind"] == "validate":
        protocols = {str(packet["protocol"]).lower() for packet in packets}
        protocol = next((p for p in ("http", "mqtt", "modbus", "dns", "tcp", "udp", "icmp", "arp")
                         if p in protocols), "pcap")
    capture_sha256 = None
    if passed or task["kind"] == "validate":
        capture_sha256 = verified_capture(task, path)[1]
        publish["pcap"] = path.name
    else:
        path.unlink(missing_ok=True)
    store.log(task_id, f"已重读 {report['packet_count']} 个包，验证状态 {report['status']}")
    result = store.update_task(
        task_id, publish=publish, status="success" if passed else "failed", report=report, packets=packets,
        packet_count=report["packet_count"], protocol=protocol, validation_status=report["status"],
        wire_status=report["wire_status"], semantic_status=report["semantic_status"],
        sensitive_categories=sorted(sensitive), capture_sha256=capture_sha256,
        filename=path.name if path.exists() else None,
        error_code=None if passed else "VALIDATION_FAILED",
        error_message=None if passed else "PCAP 验证未通过，请查看检查项",
    )
    return public_task(result)


def _process(store: Store, task: dict, source: bytes | list, spec: SessionSpec | None, tshark: bool,
             *, publication=nullcontext) -> dict:
    task_id = task["id"]
    path = store.task_dir(task_id) / safe_filename(task["name"], task_id)
    if isinstance(source, bytes) and source.startswith(PCAPNG):
        path = path.with_suffix(".pcapng")
    try:
        if isinstance(source, bytes):
            atomic_bytes(path, source)
        else:
            write_pcap(path, source)
            # Reject a replacement between writing, independent validation and publication.
            task = {**task, "capture_sha256": verified_capture(task, path)[1]}
        store.log(task_id, "开始读取 PCAP 并校验包结构和协议字段")
        report = validate_pcap(path, expected=spec, use_tshark=tshark)
        with publication() as allowed:
            if allowed is False:
                path.unlink(missing_ok=True)
                return public_task(store.update_task(task_id, status="cancelled"))
            return _publish(store, task, path, report)
    except Exception as exc:
        with suppress(OSError):
            path.unlink(missing_ok=True)
        status_code, code, message = 500, "CAPTURE_ERROR", "无法完成 PCAP 处理"
        if isinstance(exc, APIError):
            status_code, code, message = exc.status_code, exc.code, exc.message
        elif isinstance(exc, OSError):
            code, message = "IO_ERROR", "请检查数据目录的写入权限和可用空间"
        elif isinstance(exc, ValueError):
            status_code, code, message = 422, "INVALID_CAPTURE", "文件或报文配置无效，请核对输入"
        store.log(task_id, f"{message}（{type(exc).__name__}）")
        store.update_task(task_id, status="failed", error_code=code, error_message=message)
        raise APIError(status_code, code, message, {"task_id": task_id}) from exc


def generate(store: Store, request: Scenario) -> dict:
    spec = resolve_scenario(store, request)
    packets = build_packets(spec)
    task = create_capture_task(store, request.project_id, request.name, request.tshark, spec, None, request.template_id)
    return _process(store, task, packets, spec, request.tshark)


def validate_upload(store: Store, project_id: str, filename: str, data: bytes, tshark: bool) -> dict:
    task = create_capture_task(store, project_id, filename, tshark, None, data, None)
    return _process(store, task, data, None, tshark)
