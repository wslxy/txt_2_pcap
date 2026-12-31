"""Extract original packets without synthesizing traffic or storing another task."""

from __future__ import annotations

import hashlib
import struct
import threading
from typing import Annotated

from fastapi import APIRouter, Path, Response
from pydantic import Field

from capture_formats import MAX_CAPTURE_SIZE, PCAPNG, _options
from packet_engine import MAX_PACKETS
from pcap_validation import _MAGIC, _Checks, _records

from ..schemas import Name, RequestModel
from ..store import APIError, Store
from .capture_io import verified_capture

PacketNumber = Annotated[int, Field(strict=True, ge=1, le=MAX_PACKETS)]
MIME = {"pcap": "application/vnd.tcpdump.pcap", "pcapng": "application/x-pcapng"}


class Selection(RequestModel):
    project_id: Name
    packets: list[PacketNumber] = Field(min_length=1, max_length=MAX_PACKETS)


class _ContainerChecks(_Checks):
    def check(self, packet, field, expected, actual, suggestion, **kwargs):
        # Out-of-order clocks and snaplen-truncated records are evidence to preserve.
        if field == "record.timestamp_order" or (field == "record.wire_length" and actual < expected):
            return True
        return super().check(packet, field, expected, actual, suggestion, **kwargs)


def _frames(data: bytes) -> list[tuple[bytes, int | None]]:
    checks = _ContainerChecks()
    frames = [(hashlib.sha256(raw).digest(), checks.timestamps_ns.get(number))
              for number, _, raw, _ in _records(data, checks)]
    if checks.counts["failed"] or not frames:
        raise APIError(422, "INVALID_CAPTURE", "无法读取完整的抓包记录，请先检查文件格式、包长和接口类型")
    return frames


def _classic(data: bytes, wanted: set[int]) -> bytes:
    # The common reader has checked every record, including the end of the last one.
    endian, _ = _MAGIC[data[:4]]
    output = bytearray(data[:24])
    pos, index = 24, 0
    while pos < len(data):
        index += 1
        size = struct.unpack_from(endian + "I", data, pos + 8)[0]
        end = pos + 16 + size
        if index in wanted:
            output.extend(data[pos:end])  # Keep exact fractional timestamp, caplen and origlen.
        pos = end
    return bytes(output)


def _pcapng(data: bytes, wanted: set[int]) -> bytes:
    """Rebuild blocks with only the Ethernet link, timing, lengths and selected frame bytes."""
    endian = "<" if data[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
    output = bytearray()

    def block(kind: int, body: bytes) -> None:
        length = 12 + len(body)
        output.extend(struct.pack(endian + "II", kind, length))
        output.extend(body)
        output.extend(struct.pack(endian + "I", length))

    def padded(value: bytes) -> bytes:
        return value + bytes(-len(value) % 4)

    pos, index = 0, 0
    has_interface = False
    while pos < len(data):
        kind, length = struct.unpack_from(endian + "II", data, pos)
        if (kind == 0x0A0D0D0A and pos) or (kind == 1 and has_interface):
            raise APIError(422, "UNSUPPORTED_CAPTURE", "选包导出仅支持单节、单 Ethernet 接口的 PCAPNG")
        body = data[pos + 8 : pos + length - 4]
        pos += length
        if kind == 0x0A0D0D0A:
            # Section length changes; an unspecified length is valid for any stream.
            block(kind, body[:8] + struct.pack(endian + "q", -1))
        elif kind == 1:
            has_interface = True
            opts = _options(body[8:], endian)
            timing = b"".join(struct.pack(endian + "HH", key, len(opts[key])) + padded(opts[key])
                              for key in (9, 14) if key in opts)
            block(kind, body[:2] + bytes(2) + body[4:8] + (timing + bytes(4) if timing else b""))
        elif kind in (2, 3, 6):
            index += 1
            if index not in wanted:
                continue
            if kind == 3:  # A Simple Packet Block has no timestamp.
                size = struct.unpack_from(endian + "I", body)[0]
                block(3, padded(body[:4 + size]))
            else:
                # Replace obsolete Packet Blocks with EPBs. Omit their drop counters.
                size = struct.unpack_from(endian + "I", body, 12)[0]
                block(6, bytes(4) + padded(body[4:20 + size]))
        # Never copy comments, names, secrets blocks or unrecognized metadata.
    return bytes(output)


def _extract(data: bytes, wanted: set[int], count: int) -> tuple[bytes, str]:
    frames = _frames(data)
    if len(frames) != count:
        raise APIError(422, "INVALID_CAPTURE", "文件包数与原任务时间线不一致，请重新验证")
    if max(wanted) > count:
        raise APIError(422, "PACKET_OUT_OF_RANGE", f"包号超出范围，请填写 1 到 {count} 的整数")
    if data.startswith(PCAPNG):
        result, extension = _pcapng(data, wanted), "pcapng"
    else:
        result, extension = _classic(data, wanted), "pcap"
    if len(result) > MAX_CAPTURE_SIZE:
        raise APIError(413, "FILE_TOO_LARGE", "导出的抓包超过 16 MiB，请减少选中包数")
    if _frames(result) != [frames[index - 1] for index in sorted(wanted)]:
        raise APIError(500, "SUBSET_MISMATCH", "导出内容与选中数据包不一致，已停止下载")
    return result, extension


def register_subsets(api: APIRouter, store: Store) -> None:
    slots = threading.BoundedSemaphore(2)
    content = {mime: {"schema": {"type": "string", "format": "binary"}} for mime in MIME.values()}

    @api.post("/tasks/{task_id}/subset", response_class=Response, responses={200: {"content": content}})
    def subset(task_id: Annotated[str, Path(pattern=r"^[0-9a-f]{32}$")], body: Selection):
        """导出按原顺序排列的选中包。重复包号只导出一次，保留完整帧内容。"""
        wanted = set(body.packets)
        with slots, store.hold_files(task_id):
            task = store.get_task(task_id, include_report=False)
            if task["project_id"] != body.project_id:
                raise APIError(404, "NOT_FOUND", "该项目中没有此任务")
            if task["kind"] not in {"generate", "validate"} or "pcap" not in task["files"]:
                raise APIError(409, "NO_CAPTURE", "请选择有可下载抓包的单次生成或验证任务")
            data, digest = verified_capture(task, store.download_path(task, "pcap"))
            if task["kind"] == "validate" and not task["input_snapshot"].get("source_sha256"):
                raise APIError(409, "SOURCE_UNAVAILABLE", "旧任务没有原件摘要，请重新上传抓包")
            result, extension = _extract(data, wanted, task["packet_count"])
        name = f"subset-{task_id[:8]}-{len(wanted)}.{extension}"
        return Response(result, media_type=MIME[extension], headers={
            "Content-Disposition": f'attachment; filename="{name}"',
            "X-Packet-Count": str(len(wanted)),
            "X-Source-SHA256": digest,
            "X-Capture-SHA256": hashlib.sha256(result).hexdigest(),
        })
