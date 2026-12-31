"""Reassemble IPv4 payloads while retaining each original frame in the timeline."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from scapy.utils import checksum


@dataclass(frozen=True)
class FragmentSource:
    """One captured IP payload interval, before stripping the transport header."""

    index: int
    start: int
    end: int
    timestamp_ns: int | None
    duplicate: bool = False


@dataclass
class _Datagram:
    first: bytes = b""
    size: int | None = None
    segments: dict[int, bytes] = field(default_factory=dict)
    first_index: int = 0
    received: int = 0
    sources: list[FragmentSource] = field(default_factory=list)
    ambiguous: bool = False


class Fragments:
    def __init__(self, *, track_sources: bool = False):
        self.groups = {}
        self.track_sources = track_sources
        self.completed: tuple[FragmentSource, ...] = ()

    def add(self, raw: bytes, row: dict, checks) -> bytes | None:
        self.completed = ()
        offset = 4 if "Loopback" in row["layers"] else (18 if "VLAN" in row["layers"] else 14)
        ip = raw[offset:]
        header = (ip[0] & 15) * 4
        total, ident, bits = struct.unpack_from("!HHH", ip, 2)
        start = 8 * (bits & 8191)
        more = bool(bits & 8192)
        data = ip[header:total]
        end = start + len(data)
        number = row["index"]
        interface = row["layers"].get("PCAPNG", {})
        key = (
            interface.get("section"),
            interface.get("interface"),
            row["layers"].get("VLAN", {}).get("id"),
            ip[12:20],
            ip[9],
            ident,
        )
        row["layers"]["Fragment"] = {"id": ident, "offset": start, "more": more}
        row["payload_length"] = len(data)
        group = self.groups.setdefault(key, _Datagram(first_index=number))
        if not data or end > 65515 or (more and len(data) % 8) or bits & 0x4000:
            group.ambiguous = True
            checks.add(
                "failed",
                number,
                "ip.fragment.length",
                "合法长度及标志",
                end,
                "分片长度或标志无效",
                "检查非末片八字节对齐和 DF 标志",
            )
            return None
        if (group.size is not None and (end > group.size or (not more and end != group.size))) or (
            not more and any(i + len(chunk) > end for i, chunk in group.segments.items())
        ):
            group.ambiguous = True
            checks.add(
                "failed", number, "ip.fragment.end", "唯一末片", end, "分片终点冲突", "检查末片标志和偏移"
            )
            return None
        for pos, chunk in group.segments.items():
            if pos < end and pos + len(chunk) > start:
                same = pos == start and data == chunk and more == (group.size != end)
                if not same:
                    group.ambiguous = True
                elif self.track_sources:
                    group.sources.append(FragmentSource(number, start, end, row.get("timestamp_ns"), True))
                checks.add(
                    "warning" if same else "failed",
                    number,
                    "ip.fragment.overlap",
                    "无重叠",
                    start,
                    "重复分片" if same else "分片范围重叠",
                    "核对分片偏移和数据",
                )
                return None
        group.segments[start] = data
        if self.track_sources:
            group.sources.append(FragmentSource(number, start, end, row.get("timestamp_ns")))
        group.received += len(data)
        if not start:
            group.first = ip[:header]
        if not more:
            group.size = end
        if not group.first or group.size != group.received:
            return None
        del self.groups[key]
        rebuilt = bytearray(group.first)
        if len(rebuilt) + group.size > 65535:
            checks.add(
                "failed",
                number,
                "ip.fragment.length",
                "<= 65535",
                len(rebuilt) + group.size,
                "重组后超出 IPv4 长度上限",
                "检查分片范围",
            )
            return None
        struct.pack_into("!H", rebuilt, 2, len(rebuilt) + group.size)
        rebuilt[6:8] = b"\0\0"
        rebuilt[10:12] = b"\0\0"
        struct.pack_into("!H", rebuilt, 10, checksum(bytes(rebuilt)))
        row["layers"]["Fragment"]["reassembled_bytes"] = group.size
        if self.track_sources and not group.ambiguous:
            self.completed = tuple(group.sources)
        checks.add(
            "passed", number, "ip.fragment.reassembled", group.size, group.received, "IPv4 分片完整重组"
        )
        return raw[:offset] + bytes(rebuilt) + b"".join(group.segments[i] for i in sorted(group.segments))

    def finish(self, checks) -> None:
        for group in self.groups.values():
            checks.add(
                "skipped",
                group.first_index,
                "ip.fragment",
                group.size or "完整分片",
                group.received,
                "IPv4 分片不完整，仅验证已捕获的首部",
                "补齐缺失分片后重验",
            )
