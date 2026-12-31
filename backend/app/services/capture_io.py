"""Bounded snapshots shared by downloads, project export and offline analysis."""

from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path

from fastapi import Request, Response
from fastapi.responses import FileResponse

from capture_formats import MAX_CAPTURE_SIZE, classic_bytes
from packet_engine import SessionSpec, _timestamp_us, build_packets

from ..store import APIError, Store


def generation_snapshot(task: dict) -> SessionSpec:
    spec = SessionSpec.from_snapshot(task["input_snapshot"])
    if spec.seed is None or spec.seed != task["random_seed"] or spec.start_time is None:
        raise ValueError("生成任务的随机种子或起始时间缺失或不一致")
    return spec


def original_digest(spec: SessionSpec) -> str:
    """Recreate pre-1.5 Studio's classic PCAP, including the global header and timestamps."""
    expected = hashlib.sha256(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for packet in build_packets(spec):
        raw = bytes(packet)
        seconds, micros = divmod(_timestamp_us(packet.time), 1_000_000)
        expected.update(struct.pack("<IIII", seconds, micros, len(raw), len(raw)))
        expected.update(raw)
    return expected.hexdigest()


def _bounded_read(path: Path) -> bytes:
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_CAPTURE_SIZE + 1)
    except OSError as exc:
        raise APIError(404, "FILE_NOT_FOUND", "抓包文件不存在或无法读取") from exc
    if len(data) > MAX_CAPTURE_SIZE:
        raise APIError(413, "FILE_TOO_LARGE", "单个抓包文件上限为 16 MiB")
    return data


def verified_capture(task: dict, path: Path) -> tuple[bytes, str]:
    """Return the same bytes that were checked, including legacy captures without a digest."""
    data = _bounded_read(path)
    digest = hashlib.sha256(data).hexdigest()
    recorded = task.get("capture_sha256")
    if not recorded and task["kind"] == "generate" and "pcap" in task["files"]:
        try:
            recorded = original_digest(generation_snapshot(task))
        except (ValueError, KeyError, TypeError, OverflowError, struct.error) as exc:
            raise APIError(409, "SOURCE_UNAVAILABLE", "旧任务缺少完整的生成配置，请重新生成") from exc
    for expected in (recorded, task["input_snapshot"].get("source_sha256")):
        if expected is not None and digest != expected:
            raise APIError(409, "SOURCE_CORRUPT", "抓包与任务保存的 SHA-256 不一致，请重新生成或上传原件")
    return data, digest


def verified_artifact(store: Store, task: dict, key: str) -> tuple[bytes, str]:
    original, digest = verified_capture(task, store.download_path(task, "pcap"))
    if key == "pcap":
        return original, digest
    converted = _bounded_read(store.download_path(task, "classic"))
    try:
        if converted != classic_bytes(original):
            raise ValueError
    except ValueError as exc:
        raise APIError(409, "SOURCE_CORRUPT", "转换文件与 PCAPNG 原件不一致，请重新上传验证") from exc
    return converted, hashlib.sha256(converted).hexdigest()


def capture_response(request: Request, attachment: FileResponse, data: bytes, digest: str) -> Response:
    """Serve one immutable snapshot, even for clients resuming a download."""
    etag = f'"{digest}"'
    headers = {**attachment.headers, "X-Capture-SHA256": digest, "ETag": etag}
    span = request.headers.get("range", "")
    # Range is optional under RFC 9110. Return the entire representation for multiple
    # ranges, unsupported units or an outdated If-Range validator.
    if not span.lower().startswith("bytes=") or "," in span or request.headers.get("if-range", etag) != etag:
        return Response(data, headers=headers)
    bounds = re.fullmatch(r"([0-9]{0,20})-([0-9]{0,20})", span[6:].strip())
    if not bounds or not any(bounds.groups()):
        raise APIError(400, "INVALID_RANGE", "请提供有效的字节范围")
    first, last = bounds.groups()
    size = len(data)
    start = int(first) if first else max(0, size - int(last))
    end = min(size, int(last) + 1) if first and last else size
    if start >= end:
        return Response(status_code=416, headers={"Content-Range": f"bytes */{size}"})
    headers["Content-Range"] = f"bytes {start}-{end-1}/{size}"
    return Response(data[start:end], status_code=206, headers=headers)
