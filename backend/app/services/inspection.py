"""Stateless PCAP inspection. The validator consumes bytes, without creating an artifact or task."""
from __future__ import annotations

import base64
import threading

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser

from capture_formats import MAX_CAPTURE_SIZE
from pcap_validation import validate_pcap

from ..store import APIError, Store
from .sharing import summary

_BINARY = {"schema": {"type": "string", "format": "binary"}}
_CONTENT = {
    "application/octet-stream": _BINARY,
    "multipart/form-data": {
        "schema": {"type": "object", "required": ["file"], "properties": {"file": _BINARY["schema"]}},
    },
}


async def _input(request: Request) -> bytes:
    kind = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if kind == "multipart/form-data":
        # Only this request's parser may keep a larger in-memory spool. The middleware
        # caps the complete multipart body at 17 MiB, including headers and boundaries.
        parser = MultiPartParser(request.headers, request.stream(), max_files=1, max_fields=0)
        parser.spool_max_size = MAX_CAPTURE_SIZE + 1024**2
        try:
            form = await parser.parse()
        except MultiPartException as exc:
            raise APIError(422, "INVALID_UPLOAD", "请上传一个名为 file 的抓包文件") from exc
        try:
            upload = form.get("file")
            if not isinstance(upload, UploadFile):
                raise APIError(422, "INVALID_UPLOAD", "请上传一个名为 file 的抓包文件")
            data = await upload.read(MAX_CAPTURE_SIZE + 1)
        finally:
            await form.close()
    elif kind in ("application/octet-stream", "application/vnd.tcpdump.pcap", "application/x-pcapng"):
        data = await request.body()
    else:
        raise APIError(415, "CAPTURE_TYPE", "请直接发送抓包二进制内容或 multipart 文件")
    if len(data) > MAX_CAPTURE_SIZE:
        raise APIError(413, "FILE_TOO_LARGE", "单个抓包文件上限为 16 MiB，请先分割")
    return data


def _inspect(data: bytes, tshark: bool, summary_only: bool) -> JSONResponse:
    frames = None if summary_only else []
    try:
        report = validate_pcap(data, use_tshark=tshark, include_dump=False, capture_frames=frames)
    except (ValueError, TypeError, IndexError, KeyError, OverflowError, RecursionError, OSError) as exc:
        # In particular, avoid returning filenames and offending bytes in parser errors.
        raise APIError(422, "INSPECTION_FAILED", "无法读取抓包，请检查格式和文件完整性") from exc
    rows = report.pop("packets")
    protocols = {str(row["protocol"]).lower() for row in rows}
    protocol = next((p for p in ("http", "mqtt", "modbus", "dns", "tcp", "udp", "icmp", "arp")
                     if p in protocols), "pcap")
    passed = report["passed"] and report["packet_count"] > 0 and not report["counts"]["failed"]
    metadata = {
        "status": "success" if passed else "failed", "validation_status": report["status"],
        "packet_count": report["packet_count"], "wire_status": report["wire_status"],
        "semantic_status": report["semantic_status"],
    }
    item = {**metadata, "protocol": protocol, "kind": "validate",
            "sensitive_categories": report.get("sensitive_categories", [])}
    result = {**metadata, "retained": False, "summary": summary([item], report)}
    if frames is not None:
        # Store no preview handles on the server. The client expands HEX on demand.
        for row, raw in zip(rows, frames, strict=True):
            row["wire_b64"] = base64.b64encode(raw).decode("ascii")
        result.update(packets=rows, report=report)
    return JSONResponse(result)


def register_inspection(api: APIRouter, store: Store) -> None:
    slots = threading.BoundedSemaphore(2)

    @api.post("/inspect", openapi_extra={"requestBody": {"required": True, "content": _CONTENT}})
    async def inspect(request: Request, summary_only: bool = True, tshark: bool = False):
        """临时验证，不创建历史。默认只返回去除原文的统计，关闭 summary_only 时含原始帧和明细。"""
        if not slots.acquire(blocking=False):
            raise APIError(429, "INSPECTION_BUSY", "临时验证已满，请稍后重试")
        try:
            data = await _input(request)
            return await run_in_threadpool(_inspect, data, tshark, summary_only)
        finally:
            slots.release()
