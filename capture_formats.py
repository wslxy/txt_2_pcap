"""Bounded Ethernet pcapng reader and classic PCAP export for offline captures."""

from __future__ import annotations

import struct
from fractions import Fraction
from io import BytesIO
from pathlib import Path

from packet_engine import MAX_PACKETS

PCAPNG = b"\x0a\x0d\x0d\x0a"
MAX_CAPTURE_SIZE = 16 * 1024 * 1024


def _options(data: bytes, endian: str) -> dict:
    result = {}
    pos = 0
    while pos < len(data):
        if len(data) - pos < 4:
            raise ValueError("选项头被截断")
        key, size = struct.unpack_from(endian + "HH", data, pos)
        pos += 4
        if pos + size > len(data):
            raise ValueError("选项内容被截断")
        if key == 0:
            if size:
                raise ValueError("选项终止符无效")
            break
        if key in (1, 2, 9, 14):
            result[key] = data[pos : pos + size]
        pos += (size + 3) & ~3
    return result


def ng_records(path: Path | bytes):
    """Yield index, timestamp, exact frame and interface metadata for each record."""
    size = len(path) if isinstance(path, bytes) else path.stat().st_size
    if not 28 <= size <= MAX_CAPTURE_SIZE:
        raise ValueError("PCAPNG 大小超出限制或文件被截断")
    endian = None
    interfaces = []
    section = 0
    index = 0
    with (BytesIO(path) if isinstance(path, bytes) else path.open("rb")) as source:
        while source.tell() < size:
            start = source.tell()
            head = source.read(12)
            if len(head) < 12:
                raise ValueError("块头被截断")
            if head[:4] == PCAPNG:
                endian = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(head[8:])
                interfaces.clear()
                section += 1
            if endian is None:
                raise ValueError("节头或字节序无效")
            kind, length = struct.unpack_from(endian + "II", head)
            if length < 12 or length % 4 or start + length > size:
                raise ValueError("块长度错误或块已截断")
            block = head + source.read(length - 12)
            if len(block) != length or struct.unpack_from(endian + "I", block, length - 4)[0] != length:
                raise ValueError("块头尾长度不一致")
            body = block[8:-4]
            if block[:4] == PCAPNG:
                if length < 28 or struct.unpack_from(endian + "H", body, 4)[0] != 1:
                    raise ValueError("仅支持 PCAPNG 1.x")
            elif kind == 1:
                if len(body) < 8 or len(interfaces) >= 1024:
                    raise ValueError("接口描述无效或接口过多")
                link, _, snaplen = struct.unpack_from(endian + "HHI", body)
                opts = _options(body[8:], endian)
                resolution = opts.get(9, b"\x06")
                if len(resolution) != 1 or (14 in opts and len(opts[14]) != 8):
                    raise ValueError("接口时间精度或偏移无效")
                scale = (2 if resolution[0] & 128 else 10) ** (resolution[0] & 127)
                offset = struct.unpack(endian + "q", opts[14])[0] if 14 in opts else 0
                name = opts.get(2, b"")[:128].decode("utf-8", "replace")
                interfaces.append((link, snaplen or 65535, scale, offset, name))
            elif kind in (2, 3, 6):
                index += 1
                if index > MAX_PACKETS or len(body) < (4 if kind == 3 else 20):
                    raise ValueError("包数超限或包记录不完整")
                if kind == 3:
                    interface, payload_at = 0, 4
                    wirelen = caplen = struct.unpack_from(endian + "I", body)[0]
                else:
                    interface, high, low, caplen, wirelen = struct.unpack_from(endian + "5I", body)
                    if kind == 2:
                        interface = struct.unpack_from(endian + "H", body)[0]
                    payload_at = 20
                if interface >= len(interfaces):
                    raise ValueError("包记录引用未知接口")
                link, snaplen, scale, offset, name = interfaces[interface]
                if link != 1:
                    raise ValueError("仅支持 Ethernet 接口")
                end = payload_at + ((caplen + 3) & ~3)
                if caplen != wirelen or not 14 <= caplen <= min(snaplen, 65535) or end > len(body):
                    raise ValueError(f"第 {index} 帧包长、抓取长度或 SnapLen 不一致")
                opts = _options(body[end:], endian) if kind != 3 else {}
                # Preserve sub-microsecond differences at large Unix epochs.
                instant = None if kind == 3 else offset + Fraction((high << 32) + low, scale)
                stamp = None if instant is None else float(instant)
                metadata = {
                    "section": section,
                    "interface": interface,
                    "name": name,
                    "comment": opts.get(1, b"")[:256].decode("utf-8", "replace"),
                }
                if instant is not None:
                    metadata["timestamp_ns"] = str(round(instant * 1_000_000_000))
                    metadata["timestamp_us"] = str(round(instant * 1_000_000))
                yield index, stamp, body[payload_at : payload_at + caplen], metadata


def classic_bytes(path: Path | bytes) -> bytes:
    """Copy frame bytes exactly, rounding the timestamps to microseconds."""
    output = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for _, stamp, frame, metadata in ng_records(path):
        if stamp is None or not 0 <= int(metadata["timestamp_us"]) < 2**32 * 1_000_000:
            raise ValueError("时间戳缺失或超出经典 PCAP 范围")
        seconds, micros = divmod(int(metadata["timestamp_us"]), 1_000_000)
        output.extend(struct.pack("<IIII", seconds, micros, len(frame), len(frame)))
        output.extend(frame)
    if len(output) == 24:
        raise ValueError("文件中没有可转换的数据帧")
    return bytes(output)
