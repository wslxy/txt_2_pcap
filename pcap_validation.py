"""Read classic PCAP records and independently verify their serialized bytes."""
from __future__ import annotations

import base64
import hashlib
from ipaddress import ip_address
import html
import os
import re
import shutil
import struct
import subprocess
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Iterable, Literal, TypedDict

from scapy.error import Scapy_Exception
from scapy.layers.dns import DNS
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.packet import Packet
from scapy.utils import checksum

from capture_formats import MAX_CAPTURE_SIZE, PCAPNG, ng_records
from ipv4_reassembly import Fragments
from tshark_fields import FIELDS, compare_fields
from packet_engine import MASK32, MAX_PACKETS, SessionSpec, build_packets, parse_host

_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000), b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000), b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}

_IPV6_EXTENSION_NAMES = {
    0: "Hop-by-Hop",
    43: "Routing",
    44: "Fragment",
    50: "ESP",
    51: "AH",
    60: "Destination",
    135: "Mobility",
    139: "HIP",
    140: "Shim6",
}


def _ipv6_chain(data: bytes, start: int = 0) -> tuple[int, int, list[dict], str | None]:
    """Return final next-header, transport offset, and bounded extension metadata."""
    if len(data) - start < 40:
        return -1, start, [], "IPv6 首部被截断"
    if data[start] >> 4 != 6:
        return -1, start, [], "IPv6 版本无效"
    next_header = data[start + 6]
    cursor = start + 40
    extensions = []
    while next_header in _IPV6_EXTENSION_NAMES:
        name = _IPV6_EXTENSION_NAMES[next_header]
        if len(data) - cursor < 2:
            return next_header, cursor, extensions, f"IPv6 {name} 扩展首部被截断"
        original = next_header
        next_header = data[cursor]
        if original == 44:
            length = 8
            if len(data) - cursor < length:
                return next_header, cursor, extensions, "IPv6 Fragment 扩展首部被截断"
            fragment = struct.unpack_from("!H", data, cursor + 2)[0]
            extensions.append({
                "type": name,
                "next_header": next_header,
                "length": length,
                "offset": (fragment >> 3) & 8191,
                "more": bool(fragment & 1),
            })
        elif original == 51:
            length = (data[cursor + 1] + 2) * 4
            extensions.append({"type": name, "next_header": next_header, "length": length})
        else:
            length = (data[cursor + 1] + 1) * 8
            extensions.append({"type": name, "next_header": next_header, "length": length})
        if length < 8 or cursor + length > len(data):
            return next_header, cursor, extensions, f"IPv6 {name} 扩展首部长度无效"
        cursor += length
        if len(extensions) > 16:
            return next_header, cursor, extensions, "IPv6 扩展首部数量超过限制"
    return next_header, cursor, extensions, None


class ValidationReport(TypedDict):
    status: Literal["passed", "failed", "warning"]
    passed: bool
    counts: dict[str, int]
    packet_count: int
    packets: list[dict]
    checks: list[dict]
    tshark: dict
    format: str
    wire_status: str
    semantic_status: str
    scope_warnings: list[str]
    external_mismatches: list[dict]


class _Checks:
    """Keep successes per rule and failures per packet to bound large reports."""

    def __init__(self) -> None:
        self.rows = []
        self.format = "pcap"
        self.unchecked = set()
        self.wire_failures = 0
        self.success = set()
        self.statuses = {}
        self.counts = dict.fromkeys(("passed", "warning", "failed", "skipped"), 0)

    def add(self, status, packet, field, expected, actual, message, suggestion=""):
        self.counts[status] += 1
        if status == "skipped":
            self.unchecked.add(field)
        if status == "failed" and field.startswith(("record.", "pcap.", "pcapng.", "ether.", "vlan.", "ip.", "tcp.", "udp.", "icmp.", "arp.")):
            self.wire_failures += 1
        if status == "passed":
            if field in self.success:
                return
            self.success.add(field)
        if packet and status in ("failed", "warning") and self.statuses.get(packet) != "failed":
            self.statuses[packet] = status
        if len(self.rows) < 2000 or (status == "failed" and self.counts[status] == 1):
            self.rows.append({
                "status": status, "packet": packet, "field": field,
                "expected": expected, "actual": actual, "message": message,
                "suggestion": suggestion,
            })

    def check(self, packet, field, expected, actual, suggestion, *, valid=None, level="failed"):
        ok = actual == expected if valid is None else valid
        if ok:
            self.add("passed", packet, field, expected, actual, f"{field} 校验通过")
        else:
            self.add(level, packet, field, expected, actual, f"{field} 与预期不符", suggestion)
        return ok


def _records(path: Path, checks: _Checks):
    size = path.stat().st_size
    if not checks.check(None, "pcap.size", f"24..{MAX_CAPTURE_SIZE}", size,
                        "选择完整的 PCAP 文件或分割大型文件", valid=24 <= size <= MAX_CAPTURE_SIZE):
        return
    with path.open("rb") as source:
        header = source.read(24)
        magic = header[:4]
        if magic == PCAPNG:
            checks.format = "pcapng"
            previous = None
            seen = {}
            number = 0
            try:
                for number, stamp, frame, metadata in ng_records(path):
                    if stamp is None:
                        checks.add("skipped", number, "pcapng.timestamp", "时间戳", None, "简单包块未携带时间戳")
                        stamp = previous or 0.0
                    elif previous is not None:
                        checks.check(number, "record.timestamp_order", f">= {previous}", stamp,
                                     "核对接口时钟和包时间顺序", valid=stamp >= previous)
                    previous = stamp
                    digest = hashlib.sha256(frame).digest()
                    if digest in seen:
                        checks.add("warning", number, "record.duplicate", "唯一帧", seen[digest], "相同帧字节重复出现")
                    seen[digest] = number
                    yield number, stamp, frame, metadata
            except (ValueError, struct.error) as exc:
                checks.add("failed", number + 1, "pcapng.block", "完整记录", str(exc), "PCAPNG 结构无效", "检查块长度和接口类型")
            return
        if not checks.check(None, "pcap.magic", "classic PCAP", magic.hex(),
                            "请将抓包另存为经典 PCAP 格式", valid=magic in _MAGIC and len(header) == 24):
            return
        endian, scale = _MAGIC[magic]
        major, minor, _, _, snaplen, linktype = struct.unpack(endian + "HHIIII", header[4:])
        checks.check(None, "pcap.version", "2.4", f"{major}.{minor}", "检查 PCAP 全局头")
        if not checks.check(None, "pcap.linktype", 1, linktype, "请选择 Ethernet 链路类型的抓包"):
            return
        checks.check(None, "pcap.snaplen", "14..16777216", snaplen,
                     "检查抓包长度限制", valid=14 <= snaplen <= MAX_CAPTURE_SIZE)
        previous = -1
        seen = {}
        for number in range(1, MAX_PACKETS + 2):
            record = source.read(16)
            if not record:
                break
            if number > MAX_PACKETS:
                checks.check(None, "pcap.packet_limit", MAX_PACKETS, number, "请分割后再验证")
                break
            if not checks.check(number, "record.header_length", 16, len(record), "记录头被截断，请重新导出"):
                break
            seconds, fraction, length, wirelen = struct.unpack(endian + "IIII", record)
            stamp = seconds * scale + fraction
            checks.check(number, "record.timestamp_fraction", f"< {scale}", fraction,
                         "校正时间戳小数部分", valid=fraction < scale)
            checks.check(number, "record.timestamp_order", f">= {previous / scale}", stamp / scale,
                         "校正包时间顺序", valid=stamp >= previous)
            previous = stamp
            if not checks.check(number, "record.captured_length", f"14..{min(snaplen, 65535)}", length,
                                "检查记录长度与 SnapLen", valid=14 <= length <= min(snaplen, 65535)):
                break
            checks.check(number, "record.wire_length", wirelen, length, "请以完整包长重新抓取")
            frame = source.read(length)
            if not checks.check(number, "record.available_bytes", length, len(frame), "数据包被截断，请重新导出"):
                break
            digest = hashlib.sha256(frame).digest()
            if digest in seen:
                checks.add("warning", number, "record.duplicate", "唯一帧", seen[digest],
                           "与较早的帧字节完全相同", "确认是否属于合法重传")
            else:
                seen[digest] = number
            yield number, stamp / scale, frame, None


def _summary(index: int, stamp: float, initial: float, raw: bytes, frame: Packet) -> dict:
    layers = {"Ethernet": {"src": frame.src, "dst": frame.dst, "type": f"0x{frame.type:04x}"}}
    if Dot1Q in frame:
        tag = frame[Dot1Q]
        layers["VLAN"] = {"id": tag.vlan, "priority": tag.prio, "type": f"0x{tag.type:04x}"}
    row = {
        "index": index, "time": stamp, "relative_time": round(stamp - initial, 9),
        "src": frame.src, "dst": frame.dst, "sport": None, "dport": None, "direction": "c2s",
        "protocol": "Ethernet", "flags": "", "seq": None, "ack": None,
        "length": len(raw), "payload_length": 0, "hex": raw.hex(" "),
        "ascii": "".join(chr(b) if 32 <= b <= 126 else "." for b in raw),
        "layers": layers, "status": "passed",
    }
    outer = frame.payload
    if isinstance(outer, Dot1Q):
        outer = outer.payload
    if isinstance(outer, ARP):
        # Unrecognised ARP address sizes are returned as bytes by Scapy.
        arp = {key: str(getattr(outer, key)) for key in ("psrc", "pdst", "hwsrc", "hwdst")}
        row.update(src=arp["psrc"], dst=arp["pdst"], protocol="ARP")
        layers["ARP"] = {"op": outer.op, **arp}
        return row
    if not isinstance(outer, (IP, IPv6)):
        return row
    row.update(src=outer.src, dst=outer.dst, protocol="IPv4" if isinstance(outer, IP) else "IPv6")
    if isinstance(outer, IP):
        layers["IPv4"] = {
            "src": outer.src, "dst": outer.dst, "ttl": outer.ttl, "protocol": outer.proto,
            "header_length": outer.ihl * 4, "total_length": outer.len, "checksum": outer.chksum,
        }
    else:
        layers["IPv6"] = {
            "src": outer.src, "dst": outer.dst, "hop_limit": outer.hlim, "next_header": outer.nh,
            "header_length": 40, "payload_length": outer.plen,
        }
    transport = outer.payload
    if isinstance(outer, IPv6):
        try:
            next_header, offset, extensions, error = _ipv6_chain(raw, 14 + (4 if Dot1Q in frame else 0))
            layers["IPv6"]["extensions"] = extensions
            layers["IPv6"]["header_length"] = offset - (14 + (4 if Dot1Q in frame else 0))
            layers["IPv6"]["next_header"] = next_header
            if error:
                layers["IPv6"]["extension_error"] = error
            # Let Scapy decode transport if the extension chain ends in a known layer.
            candidate = frame.payload
            if Dot1Q in frame:
                candidate = candidate.payload
            candidate = candidate.payload
            for _ in extensions:
                candidate = candidate.payload if hasattr(candidate, "payload") else candidate
            if next_header == 6 and TCP in candidate:
                transport = candidate[TCP]
            elif next_header == 17 and UDP in candidate:
                transport = candidate[UDP]
        except (IndexError, TypeError, ValueError, struct.error):
            layers["IPv6"]["extension_error"] = "IPv6 扩展首部无法解析"
    if isinstance(transport, (TCP, UDP)):
        row.update(sport=transport.sport, dport=transport.dport)
        if isinstance(transport, TCP):
            row.update(protocol="TCP", flags=str(transport.flags), seq=transport.seq, ack=transport.ack)
            layers["TCP"] = {
                "sport": transport.sport, "dport": transport.dport, "flags": str(transport.flags),
                "seq": transport.seq, "ack": transport.ack, "window": transport.window,
                "header_length": transport.dataofs * 4, "checksum": transport.chksum,
                "options": ", ".join(f"{name}={value}" for name, value in transport.options),
            }
        else:
            row.update(protocol="UDP")
            layers["UDP"] = {
                "sport": transport.sport, "dport": transport.dport,
                "length": transport.len, "checksum": transport.chksum,
            }
        data = bytes(transport.payload)
        row["payload_length"] = len(data)
        if DNS in transport:
            dns = transport[DNS]
            layers["DNS"] = {"id": dns.id, "qr": dns.qr, "questions": dns.qdcount, "answers": dns.ancount}
            row["protocol"] = "DNS"
        elif data and re.match(rb"(?:HTTP/1\.[01] |\S+ \S+ HTTP/1\.[01])", data):
            row["protocol"] = "HTTP"
            layers["HTTP"] = {"start_line": data[:256].split(b"\r\n", 1)[0].decode("utf-8", "replace")}
    elif getattr(outer, "proto" if isinstance(outer, IP) else "nh") in (1, 58) and hasattr(transport, "code"):
        row.update(protocol="ICMP", payload_length=max(0, len(bytes(transport)) - 8))
        layers["ICMP"] = {"type": transport.type, "code": transport.code,
                          "checksum": getattr(transport, "cksum" if isinstance(outer, IPv6) else "chksum", None)}
        if transport.type in ((128, 129) if isinstance(outer, IPv6) else (0, 8)):
            layers["ICMP"].update(id=transport.id, seq=transport.seq)
    return row


def _flow_key(row: dict) -> tuple:
    src = (row["src"], row["sport"])
    dst = (row["dst"], row["dport"])
    transport = next((name for name in ("TCP", "UDP") if name in row["layers"]), row["protocol"])
    iface = row["layers"].get("PCAPNG", {})
    return (transport, iface.get("section"), iface.get("interface"),
            row["layers"].get("VLAN", {}).get("id"), tuple(sorted((src, dst))))


def summarize_packets(packets: Iterable[Packet]) -> list[dict]:
    rows = []
    origins = {}
    for number, packet in enumerate(packets, 1):
        raw = bytes(packet)
        stamp = float(packet.time)
        row = _summary(number, stamp, rows[0]["time"] if rows else stamp, raw, Ether(raw))
        endpoint = row["src"], row["sport"]
        if origins.setdefault(_flow_key(row), endpoint) != endpoint:
            row["direction"] = "s2c"
        rows.append(row)
    return rows


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("!H", data, offset)[0]


def _verify_frame(raw: bytes, row: dict, checks: _Checks, fragments: Fragments | None = None) -> bytes | None:
    """Use the raw record, independent of inferred Scapy fields and protocol labels."""
    i = row["index"]
    layers = row["layers"]
    offset = 14
    kind = _u16(raw, 12)
    checks.check(i, "ether.src", "单播 MAC", layers["Ethernet"]["src"], "检查源 MAC 地址",
                 valid=raw[6:12] != bytes(6) and not raw[6] & 1)
    checks.check(i, "ether.dst", "非零 MAC", layers["Ethernet"]["dst"], "检查目标 MAC 地址",
                 valid=raw[:6] != bytes(6))
    if kind == 0x8100:
        if not checks.check(i, "vlan.header", 4, len(raw) - 14, "检查 VLAN 首部", valid=len(raw) >= 18):
            return None
        tag, kind = struct.unpack_from("!HH", raw, 14)
        checks.check(i, "vlan.id", "0..4094", tag & 4095, "VLAN ID 4095 为保留值", valid=(tag & 4095) != 4095)
        checks.check(i, "vlan.priority", "0..7", tag >> 13, "检查 VLAN 优先级", valid=(tag >> 13) <= 7)
        offset = 18
    if not checks.check(i, "ether.type", "IPv4 / IPv6 / ARP", hex(kind), "请使用受支持的链路层协议",
                        valid=kind in (0x800, 0x86DD, 0x806)):
        return None
    ip = raw[offset:]
    if kind == 0x806:
        if not checks.check(i, "arp.header", "Ethernet / IPv4", ip[:6].hex(), "检查 ARP 地址类型及长度",
                            valid=len(ip) >= 28 and ip[:6] == b"\x00\x01\x08\x00\x06\x04"):
            return None
        operation = _u16(ip, 6)
        checks.check(i, "arp.op", "1 / 2", operation, "检查 ARP 操作码", valid=operation in (1, 2))
        checks.check(i, "arp.sender", raw[6:12].hex(), ip[8:14].hex(), "核对 ARP 与 Ethernet 源 MAC")
        try:
            sender_ip = str(ip_address(ip[14:18]))
            target_ip = str(ip_address(ip[24:28]))
        except ValueError:
            sender_ip = target_ip = ""
        checks.check(i, "arp.sender_ip", "合法 IPv4", sender_ip, "检查 ARP 发送方协议地址", valid=bool(sender_ip))
        checks.check(i, "arp.target_ip", "合法 IPv4", target_ip, "检查 ARP 目标协议地址", valid=bool(target_ip))
        if operation == 1:
            checks.check(i, "arp.request_ethernet", "ff:ff:ff:ff:ff:ff", raw[:6].hex(":"),
                         "ARP 请求通常使用广播以太网地址", valid=raw[:6] == b"\xff" * 6, level="warning")
            checks.check(i, "arp.request_target_mac", "00:00:00:00:00:00", ip[18:24].hex(":"),
                         "ARP 请求的目标硬件地址应为空", valid=ip[18:24] == b"\0" * 6)
        elif operation == 2:
            checks.check(i, "arp.reply_ethernet", raw[:6].hex(":"), ip[18:24].hex(":"),
                         "核对 ARP 应答与 Ethernet 目标 MAC")
            checks.check(i, "arp.reply_source", raw[6:12].hex(":"), ip[8:14].hex(":"),
                         "核对 ARP 应答与 Ethernet 源 MAC")
        return b""

    ipv6 = kind == 0x86DD
    minimum = 40 if ipv6 else 20
    if not checks.check(i, "ip.available", f">= {minimum}", len(ip), "IP 首部被截断", valid=len(ip) >= minimum):
        return None
    checks.check(i, "ip.version", 6 if ipv6 else 4, ip[0] >> 4, "核对 EtherType 与 IP 版本")
    size = 40 if ipv6 else (ip[0] & 15) * 4
    total = 40 + _u16(ip, 4) if ipv6 else _u16(ip, 2)
    if not checks.check(i, "ip.header_length", f"{minimum}..{len(ip)}", size,
                        "核对 IP 首部长度", valid=minimum <= size <= len(ip)):
        return None
    # Ethernet may pad small packets to 60 bytes (or 64 with an FCS).
    valid_length = size <= total <= len(ip) and (total == len(ip) or len(raw) in (60, 64))
    if not checks.check(i, "ip.total_length", len(ip), total,
                        "核对 IP 长度与帧长度", valid=valid_length):
        return None
    ttl = ip[7 if ipv6 else 8]
    checks.check(i, "ip.hop_limit" if ipv6 else "ip.ttl", "1..255", ttl,
                 "检查 TTL 或 Hop Limit", valid=ttl > 0)
    if not ipv6:
        checks.check(i, "ip.checksum", 0, checksum(ip[:size]), "重新计算 IPv4 首部校验和")
        if _u16(ip, 6) & 0x3FFF:
            if fragments is None:
                return None
            reconstructed = fragments.add(raw, row, checks)
            for name in ("TCP", "UDP", "ICMP", "DNS", "HTTP"):
                layers.pop(name, None)
            row.update(protocol="IPv4", sport=None, dport=None, flags="", seq=None, ack=None)
            if reconstructed is None:
                return None
            complete = _summary(i, row["time"], row["time"], reconstructed, Ether(reconstructed))
            content = _verify_frame(reconstructed, complete, checks)
            for field_name in ("protocol", "sport", "dport", "flags", "seq", "ack", "payload_length"):
                row[field_name] = complete[field_name]
            layers.update({k: v for k, v in complete["layers"].items() if k not in layers})
            return content
    transport_offset = size
    protocol = ip[6 if ipv6 else 9]
    if ipv6:
        protocol, transport_offset, extensions, extension_error = _ipv6_chain(ip)
        if extensions:
            layers.setdefault("IPv6", {})["extensions"] = extensions
            layers["IPv6"]["header_length"] = transport_offset
        if extension_error:
            checks.add("skipped", i, "ip.protocol", "完整 IPv6 扩展链", extension_error,
                       "IPv6 扩展首部无法完整解析", "检查扩展首部长度和抓包截断")
            return None
        if any(item["type"] == "Fragment" and (item.get("offset", 0) or item.get("more")) for item in extensions):
            checks.add("skipped", i, "ip.fragment", "已重组 IPv6 分片", extensions,
                       "IPv6 分片未进行上层重组", "补齐分片后在 Wireshark 中复核")
            return None
    if protocol not in (6, 17, 58 if ipv6 else 1):
        checks.add("skipped", i, "ip.protocol", "TCP / UDP / ICMP", protocol,
                   "该上层协议或扩展首部未检查", "可在 Wireshark 中复核")
        return None
    checks.add("passed", i, "ip.protocol", "TCP / UDP / ICMP", protocol, "上层协议与首部匹配")
    segment = ip[transport_offset:total]
    pseudo = (ip[8:40] + struct.pack("!I3xB", len(segment), protocol) if ipv6
              else ip[12:20] + struct.pack("!BBH", 0, protocol, len(segment)))
    if protocol in (1, 58):
        checks.check(i, "icmp.checksum", 0, checksum((pseudo if ipv6 else b"") + segment), "重新计算 ICMP 校验和")
        if not checks.check(i, "icmp.length", ">= 8", len(segment), "检查 ICMP 长度", valid=len(segment) >= 8):
            return None
        if segment[0] in ((128, 129) if ipv6 else (0, 8)):
            checks.check(i, "icmp.echo.code", 0, segment[1], "回显请求和应答的 Code 应为 0")
        return segment[8:]
    name = "tcp" if protocol == 6 else "udp"
    minimum = 20 if protocol == 6 else 8
    if not checks.check(i, f"{name}.available", f">= {minimum}", len(segment),
                        "传输层首部被截断", valid=len(segment) >= minimum):
        return None
    for field_name, position in (("sport", 0), ("dport", 2)):
        port = _u16(segment, position)
        checks.check(i, f"{name}.{field_name}", "1..65535", port, "检查端口值", valid=port > 0, level="warning")
    if protocol == 17 and not ipv6 and _u16(segment, 6) == 0:
        checks.add("skipped", i, "udp.checksum", "可选", 0, "IPv4 UDP 未启用校验和")
    elif protocol == 17 and ipv6 and _u16(segment, 6) == 0:
        checks.add("failed", i, "udp.checksum", "非零", 0, "IPv6 UDP 校验和为零", "重新计算 UDP 校验和")
    else:
        checks.check(i, f"{name}.checksum", 0, checksum(pseudo + segment),
                     "核查伪首部及传输层校验和，主机本地抓包需留意校验和卸载")
    if protocol == 17:
        checks.check(i, "udp.length", len(segment), _u16(segment, 4), "检查 UDP 首部及载荷总长度")
        size = 8
        if "UDP" not in layers:
            checks.add("failed", i, "udp.header", "UDP", row["protocol"], "UDP 首部无法解析", "检查 UDP 首部")
            return None
    else:
        size = (segment[12] >> 4) * 4
        if not checks.check(i, "tcp.header_length", f"20..{len(segment)}", size,
                            "检查 TCP Data Offset", valid=20 <= size <= len(segment)):
            return None
        flags = segment[13]
        checks.check(i, "tcp.flags", "SYN/FIN/RST 互斥", row["flags"], "检查 TCP 控制位组合",
                     valid=(flags & 7) in (0, 1, 2, 4))
        checks.check(i, "tcp.window", "> 0", _u16(segment, 14), "零窗口表示暂时无法接收数据",
                     valid=_u16(segment, 14) > 0, level="warning")
        if "TCP" not in layers:
            checks.add("failed", i, "tcp.header", "TCP", row["protocol"], "TCP 首部无法解析", "检查 TCP 首部")
            return None
    payload = segment[size:]
    row["payload_length"] = len(payload)
    return payload


def _sequence_delta(value: int, base: int) -> int:
    """Signed distance within the TCP serial number half-space, including wrap."""
    return ((value - base + 2**31) & MASK32) - 2**31


def _reassemble(segments: list[tuple[dict, bytes]], start: int | None, checks: _Checks) -> bytes:
    """Reorder the captured bytes without allocating memory for gaps in a stream."""
    if not segments:
        return b""
    anchor = segments[0][0]["seq"]
    ordered = sorted(segments, key=lambda item: _sequence_delta(item[0]["seq"], anchor))
    first = ordered[0][0]["seq"] if start is None else start
    data = bytearray()
    for row, payload in ordered:
        offset = _sequence_delta(row["seq"], first)
        if not 0 <= offset <= len(data):
            checks.add("failed", row["index"], "tcp.reassembly", (first + len(data)) & MASK32,
                       row["seq"], "序列号存在缺口，无法完整重组", "检查丢失的数据段及抓包范围")
            return b""
        overlap = min(len(data) - offset, len(payload))
        if overlap:
            same = data[offset:offset + overlap] == payload[:overlap]
            checks.add("warning" if same else "failed", row["index"], "tcp.retransmission",
                       "重叠区字节相同", overlap, "检测到重传" if same else "重传数据与原数据不一致",
                       "核对重传帧与原始段")
        data.extend(payload[overlap:])
    return bytes(data)


@dataclass
class _Connection:
    rows: list[dict] = field(default_factory=list)
    next_seq: list[int | None] = field(default_factory=lambda: [None, None])
    first_seq: list[int | None] = field(default_factory=lambda: [None, None])
    segments: list[list[tuple[dict, bytes]]] = field(default_factory=lambda: [[], []])
    fin: list[bool] = field(default_factory=lambda: [False, False])
    windows: list[int | None] = field(default_factory=lambda: [None, None])
    in_flight: list[int] = field(default_factory=lambda: [0, 0])
    last_ack: list[int | None] = field(default_factory=lambda: [None, None])
    reset: bool = False

    def consume(self, row: dict, payload: bytes, checks: _Checks, *, generated: bool) -> None:
        self.rows.append(row)
        reverse = row["direction"] == "s2c"
        number, flags, seq = row["index"], row["flags"], row["seq"]
        if self.reset or (self.fin[reverse] and payload):
            checks.add("failed", number, "tcp.close", "无后续数据", flags,
                       "关闭后仍有数据", "检查 FIN 与 RST 后的发送方向")
        if len(self.rows) > 1 and "S" not in flags and "R" not in flags:
            checks.check(number, "tcp.ack_flag", "ACK", flags, "已建立的连接需设置 ACK 标志", valid="A" in flags)
        if self.rows[0]["flags"] == "S" and len(self.rows) <= 3:
            expected = [("c2s", "S"), ("s2c", "SA"), ("c2s", "A")][len(self.rows) - 1]
            if "R" not in flags:
                checks.check(number, "tcp.handshake", " ".join(expected), row["direction"] + " " + flags,
                             "核对 SYN、SYN-ACK、ACK 顺序与方向")
        next_seq = self.next_seq[reverse]
        if "S" in flags and not payload:
            self.first_seq[reverse] = (seq + 1) & MASK32
        if next_seq is not None:
            checks.check(number, "tcp.seq", next_seq, seq,
                         "序列号按载荷字节及 SYN、FIN 递增，留意丢包和重传",
                         level="warning" if payload and not generated else "failed")
        if "A" in flags and self.next_seq[not reverse] is not None:
            ack, latest, previous = row["ack"], self.next_seq[not reverse], self.last_ack[reverse]
            delayed = (not generated and previous is not None and _sequence_delta(ack, previous) >= 0
                       and _sequence_delta(ack, latest) <= 0 and not self.fin[not reverse])
            if checks.check(number, "tcp.ack", latest, ack, "检查对端下一序号，留意延迟确认和重传",
                            valid=ack == latest or delayed):
                self.in_flight[not reverse] = 0
                self.last_ack[reverse] = ack
        elif "A" not in flags:
            checks.check(number, "tcp.ack_unused", 0, row["ack"], "未设置 ACK 标志时清零确认号")
        self.windows[reverse] = row["layers"]["TCP"]["window"]
        if payload:
            self.in_flight[reverse] += len(payload)
            limit = self.windows[not reverse]
            # Imported captures may use TCP window scaling or omit negotiation.
            if generated and limit is not None:
                checks.check(number, "tcp.in_flight", f"<= {limit}", self.in_flight[reverse],
                             "在接收窗口用尽前发送确认包", valid=self.in_flight[reverse] <= limit)
            self.segments[reverse].append((row, payload))
        end = (seq + len(payload) + int("S" in flags) + int("F" in flags)) & MASK32
        if next_seq is None or _sequence_delta(end, next_seq) > 0:
            self.next_seq[reverse] = end
        if "F" in flags:
            self.fin[reverse] = True
        self.reset = "R" in flags

    def finish(self, checks: _Checks, expected: SessionSpec | None) -> None:
        first, last = self.rows[0], self.rows[-1]
        if first["flags"] != "S" or (len(self.rows) < 3 and not self.reset):
            checks.add("failed" if expected else "warning", first["index"], "tcp.handshake", "完整握手", "不完整",
                       "未观察到完整握手", "确认抓包是否在会话中途开始")
        if expected:
            checks.check(last["index"], "tcp.reset_expected", expected.tcp_mode == "rst", self.reset,
                         "请核对 TCP 模式与 RST 标志")
            checks.check(last["index"], "tcp.close_expected", expected.tcp_mode == "full", all(self.fin),
                         "请核对 TCP 模式与 FIN 标志")
        if any(self.fin):
            checks.check(last["index"], "tcp.fin", "双向 FIN 及最终 ACK", last["flags"],
                         "检查连接关闭是否完整", valid=all(self.fin) and last["flags"] == "A",
                         level="failed" if expected else "warning")
        if self.reset:
            checks.check(last["index"], "tcp.rst", "RST", last["flags"], "检查复位位置", valid="R" in last["flags"])
        request, response = (_reassemble(segments, start, checks)
                             for segments, start in zip(self.segments, self.first_seq))
        application = expected.protocol if expected else None
        if expected and application == "mqtt":
            # The length field uses MQTT's variable-byte encoding.
            cursor = 1
            while cursor < min(len(request), 5) and request[cursor] & 128:
                cursor += 1
            cursor += 11
            valid = (cursor + 2 <= len(request) and _u16(request, cursor) == len(request) - cursor - 2
                     and request[cursor+2:] == expected.mqtt_client_id.encode())
            checks.check(self.segments[0][0][0]["index"] if self.segments[0] else first["index"], "scenario.mqtt.client_id", "与配置一致", valid,
                         "核对 MQTT CONNECT 客户端标识", valid=valid)
        if expected and application == "modbus" and len(request) >= 12 and len(response) >= 11:
            for name, want, actual in (("unit", expected.modbus_unit, request[6]),
                                       ("reply_unit", expected.modbus_unit, response[6]),
                                       ("register", expected.modbus_register, _u16(request, 8)),
                                       ("value", expected.modbus_value, _u16(response, 9))):
                group = self.segments[name in {"reply_unit", "value"}]
                checks.check(group[0][0]["index"], "scenario.modbus." + name, want, actual, "核对 Modbus 参数")
        if not application:
            if b"Sec-WebSocket-Key:" in request and b"101 Switching Protocols" in response:
                application = "websocket"
            elif b" HTTP/1." in request[:8192] or response.startswith(b"HTTP/1."):
                application = "http"
            elif request.startswith(b"\x10") and b"MQTT" in request[:12]:
                application = "mqtt"
            elif len(request) == 12 and request[2:6] == b"\x00\x00\x00\x06" and request[7] == 3:
                application = "modbus"
        if application not in {"http", "mqtt", "modbus", "websocket"}:
            return
        if application == "websocket":
            _websocket_stream(checks, self.segments, request, response)
            return
        if application == "http":
            _http_stream(checks, self.segments, request, response, expected)
            return
        for reverse, data in enumerate((request, response)):
            group = self.segments[reverse]
            if not group:
                if expected:
                    checks.add("failed", last["index"], f"{application}.payload", "双向载荷", "缺失",
                               "消息缺失", "检查请求与响应是否完整")
                continue
            number = group[0][0]["index"]
            if not data:
                continue
            if application == "mqtt":
                kind = 0x20 if reverse else 0x10
                valid = data == b"\x20\x02\x00\x00" if reverse else b"\x00\x04MQTT\x04" in data[:12]
                checks.check(number, "mqtt.type", kind, data[0], "检查 MQTT CONNECT / CONNACK",
                             valid=valid and data[0] == kind)
                details = {"type": "CONNACK" if reverse else "CONNECT"}
            else:
                valid = (len(data) >= 8 and len(request) >= 8 and _u16(data, 0) == _u16(request, 0) and _u16(data, 2) == 0
                         and _u16(data, 4) == len(data) - 6 and data[7] == 3)
                checks.check(number, "modbus.mbap", "功能码 03、长度及事务匹配", len(data),
                             "检查 MBAP 长度和事务编号", valid=valid)
                details = {"function": 3, "transaction": _u16(data, 0)} if valid else {}
            for row, _ in group:
                row["protocol"] = application.upper()
                row["layers"][application.upper()] = {**details, "reassembled_bytes": len(data)}


def _chunk_end(data: bytes, cursor: int) -> int | None:
    """Find the boundary after the zero chunk and optional trailers."""
    while cursor < len(data):
        end = data.find(b"\r\n", cursor)
        if end < 0:
            return None
        digits = data[cursor:end].partition(b";")[0]
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,16}", digits):
            return None
        length = int(digits, 16)
        cursor = end + 2
        if not length:
            if data.startswith(b"\r\n", cursor):
                return cursor + 2
            trailers = data.find(b"\r\n\r\n", cursor)
            return trailers + 4 if trailers >= 0 else None
        cursor += length
        if not data.startswith(b"\r\n", cursor):
            return None
        cursor += 2
    return None


def _message_end(data: bytes, pos: int, response: bool, head: bool) -> int:
    end = data.find(b"\r\n\r\n", pos)
    if end < 0:
        return len(data)
    header = data[pos:end]
    start = end + 4
    if response and (head or re.match(rb"HTTP/1\.[01] (?:1\d\d|204|304)\b", header)):
        return start
    if re.search(rb"(?im)^transfer-encoding:[ \t]*chunked[ \t]*\r?$", header):
        return _chunk_end(data, start) or len(data)
    length = re.search(rb"(?im)^content-length:[ \t]*([0-9]{1,16})[ \t]*\r?$", header)
    if length:
        return min(len(data), start + int(length[1]))
    if not response and re.match(rb"[^\s]+ [^\s]+ HTTP/1\.[01]\r\n", data[start:start+8192]):
        return start
    return len(data)


def _http_stream(checks, segments, request: bytes, response: bytes, expected: SessionSpec | None):
    methods = []
    responses = 0
    for reverse, data in enumerate((request, response)):
        group = segments[reverse]
        if not group:
            if expected:
                checks.add("failed", None, "http.payload", "双向载荷", "缺失", "消息缺失", "检查请求与响应是否完整")
            continue
        if not data:
            continue
        anchor = group[0][0]["seq"]
        first_seq = min((row["seq"] for row, _ in group), key=lambda seq: _sequence_delta(seq, anchor))
        messages = []
        pos = 0
        while pos < len(data):
            if len(messages) >= 512:
                checks.add('skipped', group[0][0]['index'], 'http.limit', 512, '> 512', '单方向消息超过解析上限')
                break
            head = reverse and responses < len(methods) and methods[responses] == b'HEAD'
            end = _message_end(data, pos, bool(reverse), bool(head))
            # Leave trailing non-message bytes in the body so bad Content-Length is diagnosed.
            if end < len(data):
                marker = rb"HTTP/1\.[01] \d{3}" if reverse else rb"\S+ \S+ HTTP/1\.[01]\r\n"
                if not re.match(marker, data[end:end+8192]):
                    end = len(data)
            first = next((row for row, chunk in group
                          if 0 <= pos - _sequence_delta(row['seq'], first_seq) < len(chunk)), group[0][0])
            details = _http(checks, first['index'], data[pos:end], bool(reverse), bool(head))
            if reverse:
                code = details.get('status_code', 0)
                if code >= 200 or code == 101:
                    responses += 1
            else:
                methods.append(data[pos:end].partition(b' ')[0])
            details.update(reassembled_bytes=end-pos, stream_id=first['index'], message=len(messages)+1)
            messages.append((pos, end, details))
            pos = end
        for row, chunk in group:
            offset = _sequence_delta(row['seq'], first_seq)
            matches = [detail for start, end, detail in messages if start < offset+len(chunk) and end > offset]
            if matches:
                row['protocol'] = 'HTTP'
                row['layers']['HTTP'] = dict(matches[0])
                if len(matches) > 1:
                    row['layers']['HTTP'].update(multiple=True, message_count=len(matches))
    if methods and responses != len(methods):
        checks.add('failed' if expected else 'warning', segments[0][0][0]['index'], 'http.exchange_count',
                   len(methods), responses, 'HTTP 请求与最终响应数量不同', '核对临时响应及缺失的会话数据')


_WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _ws_headers(data: bytes) -> tuple[bytes, dict[str, str], int]:
    end = data.find(b"\r\n\r\n")
    if end < 0:
        return data, {}, len(data)
    header = data[:end + 4]
    lines = header.decode("iso-8859-1", "replace").split("\r\n")
    fields = {}
    for line in lines[1:]:
        key, sep, value = line.partition(":")
        if sep:
            fields[key.strip().lower()] = value.strip()
    return header, fields, end + 4


def _websocket_stream(checks, segments, request: bytes, response: bytes) -> bool:
    """Validate a WebSocket upgrade and RFC 6455 frames on both directions."""
    req_header, req_fields, req_end = _ws_headers(request)
    rsp_header, rsp_fields, rsp_end = _ws_headers(response)
    if not (req_header.startswith(b"GET ") and rsp_header.startswith(b"HTTP/1.1 101")):
        return False
    upgrade = req_fields.get("upgrade", "").lower() == "websocket" and rsp_fields.get("upgrade", "").lower() == "websocket"
    connection = "upgrade" in req_fields.get("connection", "").lower() and "upgrade" in rsp_fields.get("connection", "").lower()
    key = req_fields.get("sec-websocket-key", "").encode("ascii", "ignore")
    try:
        decoded = base64.b64decode(key, validate=True)
    except (ValueError, base64.binascii.Error):
        decoded = b""
    accept = base64.b64encode(hashlib.sha1(key + _WS_GUID).digest()).decode("ascii") if key else ""
    checks.check(segments[0][0][0]["index"], "websocket.upgrade", True, upgrade and connection,
                 "检查 Upgrade 和 Connection 首部")
    checks.check(segments[0][0][0]["index"], "websocket.key", 16, len(decoded),
                 "Sec-WebSocket-Key 必须是 16 字节随机值", valid=len(decoded) == 16)
    checks.check(segments[1][0][0]["index"] if segments[1] else segments[0][0][0]["index"],
                 "websocket.accept", accept, rsp_fields.get("sec-websocket-accept", ""),
                 "按 RFC 6455 校验 Sec-WebSocket-Accept", valid=bool(accept))
    _http(checks, segments[0][0][0]["index"], req_header, False, False)
    if segments[1]:
        _http(checks, segments[1][0][0]["index"], rsp_header, True, False)

    def row_for(group, offset):
        if not group:
            return None
        anchor = group[0][0]["seq"]
        for row, chunk in group:
            start = _sequence_delta(row["seq"], anchor)
            if start <= offset < start + len(chunk):
                return row
        return group[0][0]

    def parse_frames(group, data, start, client):
        cursor = start
        offset = start
        fragmented = None
        frame_count = 0
        while cursor < len(data):
            frame_count += 1
            if frame_count > 4096 or len(data) - cursor < 2:
                checks.add("failed", group[0][0]["index"], "websocket.frame", "完整帧", "截断", "WebSocket 帧首部不完整", "检查抓包是否截断")
                return
            first, second = data[cursor], data[cursor + 1]
            fin, opcode, masked, length = bool(first & 0x80), first & 0x0F, bool(second & 0x80), second & 0x7F
            pos = cursor + 2
            if length == 126:
                if len(data) - pos < 2: return
                length = int.from_bytes(data[pos:pos + 2], "big"); pos += 2
            elif length == 127:
                if len(data) - pos < 8: return
                length = int.from_bytes(data[pos:pos + 8], "big"); pos += 8
                if length >> 63: length = -1
            if length < 0 or length > 16 * 1024 * 1024:
                checks.add("failed", group[0][0]["index"], "websocket.length", "<= 16 MiB", length, "WebSocket 帧长度无效", "限制单帧载荷")
                return
            key_len = 4 if masked else 0
            if len(data) - pos < key_len + length:
                checks.add("failed", group[0][0]["index"], "websocket.frame", "完整载荷", "截断", "WebSocket 帧载荷不完整", "检查抓包是否截断")
                return
            mask = data[pos:pos + 4] if masked else b""; pos += key_len
            payload = data[pos:pos + length]
            if masked:
                payload = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
            control = opcode >= 8
            valid_opcode = opcode in (0, 1, 2, 8, 9, 10)
            checks.check(group[0][0]["index"], "websocket.opcode", "0,1,2,8,9,10", opcode, "检查 WebSocket 操作码", valid=valid_opcode)
            checks.check(group[0][0]["index"], "websocket.mask", client, masked, "客户端帧必须掩码，服务端帧不应掩码")
            if control:
                checks.check(group[0][0]["index"], "websocket.control", "FIN 且 <=125", (fin, length), "控制帧不能分片", valid=fin and length <= 125)
            if opcode == 0 and fragmented is None:
                checks.add("failed", group[0][0]["index"], "websocket.continuation", "已有数据帧", "无起始帧", "Continuation 帧顺序无效")
            if opcode in (1, 2) and fragmented is not None:
                checks.add("failed", group[0][0]["index"], "websocket.fragmentation", "完成前禁止新数据帧", opcode, "数据帧交错分片", "先结束当前消息")
            if opcode in (1, 2) and not fin: fragmented = opcode
            elif opcode == 0 and fin: fragmented = None
            if opcode == 1:
                try: payload.decode("utf-8")
                except UnicodeDecodeError: checks.add("failed", group[0][0]["index"], "websocket.text_utf8", "合法 UTF-8", "invalid", "文本帧编码无效")
            row = row_for(group, cursor - start)
            if row is not None:
                row["protocol"] = "WebSocket"
                detail = {"fin": fin, "opcode": opcode, "masked": masked, "payload_length": length, "frame_index": frame_count}
                existing = row["layers"].get("WebSocket")
                if existing and "frames" in existing:
                    existing["frames"].append(detail)
                elif existing:
                    row["layers"]["WebSocket"] = {**existing, "frames": [existing, detail]}
                else:
                    row["layers"]["WebSocket"] = detail
            cursor = pos + length
        checks.add("passed", group[0][0]["index"], "websocket.frames", ">= 1", frame_count, "WebSocket 帧解析完成")

    parse_frames(segments[0], request, req_end, True)
    parse_frames(segments[1], response, rsp_end, False)
    return True


def _chunk_length(body: bytes) -> int | None:
    cursor, total = 0, 0
    while cursor < len(body):
        end = body.find(b"\r\n", cursor)
        if end < 0:
            break
        size = body[cursor:end].partition(b";")[0]
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,16}", size):
            break
        length = int(size, 16)
        cursor = end + 2
        if not length:
            trailers = body[cursor:]
            if trailers == b"\r\n" or (b":" in trailers and trailers.endswith(b"\r\n\r\n")):
                return total
            break
        cursor += length
        if body[cursor:cursor + 2] != b"\r\n":
            break
        total += length
        cursor += 2
    return None


def _http(checks: _Checks, number: int, data: bytes, response: bool, head: bool) -> dict:
    header, separator, body = data.partition(b"\r\n\r\n")
    if not checks.check(number, "http.separator", "CRLF CRLF", "CRLF CRLF" if separator else "缺失",
                        "用空行分隔首部和正文"):
        return {}
    if not checks.check(number, "http.header_bytes", "<= 65535", len(header),
                        "检查 HTTP 首部长度限制", valid=len(header) <= 65535):
        return {}
    first, *fields = header.decode("utf-8", "replace").split("\r\n")
    info = {"start_line": first[:256], "body_bytes": len(body)}
    no_body = False
    if response:
        match = re.fullmatch(r"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?", first)
        checks.check(number, "http.status", "HTTP/1.x 100..599", first[:256],
                     "核对响应方向及 HTTP 状态行", valid=bool(match))
        if match:
            status = int(match[1])
            info["status_code"] = status
            no_body = head or status < 200 or status in (204, 304)
    else:
        match = re.fullmatch(r"[!#$%&'*+.^_~|0-9A-Za-z-]+ [^\s\x00]+ HTTP/1\.[01]", first)
        checks.check(number, "http.request", "METHOD path HTTP/1.x", first[:256],
                     "检查请求方向及 HTTP 请求行", valid=bool(match))
        if first.endswith("HTTP/1.1"):
            try:
                host, _ = parse_host("\r\n".join(fields))
            except ValueError:
                host = ""
            checks.check(number, "http.host", "一个有效 Host", host, "检查 Host 与端口", valid=bool(host))
            info["host"] = host
    values: dict[str, list[str]] = {}
    for line in fields:
        key, colon, value = line.partition(":")
        if not colon or not re.fullmatch(r"[!#$%&'*+.^_~|0-9A-Za-z-]+", key) or "\x00" in value:
            checks.add("failed", number, "http.headers", "Header: value", "格式错误", "首部格式无效", "检查字段名称与换行符")
            continue
        values.setdefault(key.lower(), []).append(value.strip())
    info["headers"] = ", ".join(values)[:256]
    if "content-type" in values:
        info["content_type"] = values["content-type"][0][:128]
    lengths = values.get("content-length", [])
    transfer = values.get("transfer-encoding", [])
    if no_body:
        checks.check(number, "http.body", 0, len(body), "HEAD 及无正文状态码必须使用空正文")
    if transfer:
        checks.check(number, "http.transfer_encoding", "仅 Transfer-Encoding", len(lengths),
                     "移除与分块编码冲突的 Content-Length", valid=not lengths)
        if transfer[-1].lower().endswith("chunked") and not no_body:
            length = _chunk_length(body)
            checks.check(number, "http.chunked", "完整分块数据", length,
                         "检查每块十六进制长度与结束块", valid=length is not None)
            info["body_bytes"] = length
        elif not no_body:
            checks.add("skipped", number, "http.transfer_encoding", "chunked", transfer[-1][:80], "未解析该传输编码")
    if lengths:
        valid = len(lengths) == 1 and bool(re.fullmatch(r"[0-9]{1,16}", lengths[0]))
        if valid:
            info["content_length"] = int(lengths[0])
        if checks.check(number, "http.content_length_format", "单个非负整数", lengths[0][:20],
                        "使用单个 Content-Length 字段", valid=valid) and not no_body:
            checks.check(number, "http.content_length", int(lengths[0]), len(body),
                         "依据完整重组后的实际字节数填写 Content-Length")
    if not lengths and not transfer and body:
        checks.add("skipped", number, "http.content_length", "可选", "缺失", "按会话载荷统计正文长度")
    if any("utf-8" in value.lower() for value in values.get("content-type", [])) and not transfer:
        try:
            body.decode("utf-8")
        except UnicodeDecodeError as error:
            checks.add("failed", number, "http.utf8", "UTF-8", error.start,
                       "正文与声明的 UTF-8 编码不符", "核对正文编码与 Content-Type 字符集")
        else:
            checks.add("passed", number, "http.utf8", "UTF-8", len(body), "正文符合 UTF-8 编码")
    return info


def _verify_udp(row: dict, payload: bytes, expected: SessionSpec | None, checks: _Checks, dns_ids: dict) -> None:
    number = row["index"]
    reverse = row["direction"] == "s2c"
    if expected:
        checks.check(number, "udp.direction", "c2s" if number == 1 else "s2c", row["direction"],
                     "确认响应地址与端口和请求相反")
    elif reverse:
        checks.add("passed", number, "udp.direction", "反向四元组", "反向四元组", "已观察到反向数据报")
    if expected and expected.protocol != "dns":
        row["protocol"] = "UDP"
        row["layers"].pop("DNS", None)
        return
    if not expected and row["protocol"] != "DNS":
        return
    if not checks.check(number, "dns.length", ">= 12", len(payload), "检查 DNS 首部长度", valid=len(payload) >= 12):
        return
    dns = DNS(payload)
    key = (_flow_key(row), dns.id)
    if expected:
        checks.check(number, "dns.qr", int(number > 1), dns.qr, "检查 DNS 请求与响应标志")
    if dns.qr:
        checks.check(number, "dns.transaction_id", "匹配先前的请求", dns.id, "检查事务 ID、请求地址和端口",
                     valid=key in dns_ids, level="failed" if expected else "warning")
    else:
        dns_ids[key] = number
    details = {"id": dns.id, "qr": dns.qr, "questions": dns.qdcount, "answers": dns.ancount}
    if dns.qdcount and dns.qd:
        details["name"] = dns.qd[0].qname.decode("ascii", "replace")[:254]
    if dns.ancount and dns.an:
        details["answer"] = str(getattr(dns.an[0], "rdata", ""))[:254]
    row["protocol"] = "DNS"
    row["layers"]["DNS"] = details


def _verify_echo(row: dict, payload: bytes, echoes: dict, expected: SessionSpec | None, checks: _Checks) -> None:
    icmp = row["layers"]["ICMP"]
    if "id" not in icmp:
        return
    number = row["index"]
    request = icmp["type"] in (8, 128)
    row["direction"] = "c2s" if request else "s2c"
    key = (_flow_key(row), icmp["id"], icmp["seq"])
    if request:
        echoes[key] = (row["src"], payload)
    elif key in echoes:
        source, original = echoes[key]
        checks.check(number, "icmp.echo.direction", source, row["dst"], "回显应答的目标地址应为请求源地址")
        checks.check(number, "icmp.echo.data", "请求载荷原样返回", len(payload), "核对回显请求与应答载荷",
                     valid=payload == original)
    elif expected and expected.reply and expected.icmp_type in (None, 8, 128):
        checks.add("failed", number, "icmp.echo.id", "匹配请求", icmp["id"], "未匹配到回显请求", "核对请求和应答的地址、标识符及序号")


def _tshark_path() -> str | None:
    # Avoid repeating the full Windows PATH search for every row in a batch.
    return _find_tshark(os.environ.get("PATH", ""), int(time.monotonic() // 60))


@lru_cache(maxsize=2)
def _find_tshark(search_path: str, _minute: int) -> str | None:
    binary = shutil.which("tshark", path=search_path)
    if binary:
        return binary
    if os.name == "nt":
        # Wireshark registers its App Path even when a custom location is not on PATH.
        import winreg

        app_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Wireshark.exe"
        for root in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            try:
                with winreg.OpenKey(root, app_path) as key:
                    location, _ = winreg.QueryValueEx(key, "")
                program = Path(os.path.expandvars(location.strip('"')))
                if program.is_absolute() and program.with_name("tshark.exe").is_file():
                    return str(program.with_name("tshark.exe"))
            except (OSError, ValueError, AttributeError):
                continue
    for key in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.getenv(key):
            candidate = Path(os.environ[key]) / "Wireshark" / "tshark.exe"
            if candidate.is_file():
                return str(candidate)
    return None


@lru_cache(maxsize=4)
def _tshark_version(binary: str) -> dict:
    try:
        result = subprocess.run([binary, "--version"], capture_output=True, timeout=4,
                                encoding="utf-8", errors="replace", check=False)
        version = result.stdout.partition("\n")[0].strip()
        return {"available": result.returncode == 0 and bool(version), "version": version,
                "reason": result.stderr[:512].strip()}
    except (OSError, subprocess.TimeoutExpired):
        return {"available": False, "version": None, "reason": "tshark 版本检测失败或超时"}


def tshark_info() -> dict:
    binary = _tshark_path()
    if not binary:
        return {"available": False, "version": None, "reason": "本机未检测到 tshark"}
    return dict(_tshark_version(binary))


def _external(path: Path, requested: bool, checks: _Checks, rows: list[dict]) -> dict:
    result = {**tshark_info(), "requested": requested, "args": [], "exit_code": None,
              "external_mismatches": [], "mismatch_count": 0, "compared_fields": {}, "unchecked_fields": {}}
    binary = _tshark_path() if requested and result["available"] else None
    if not binary or checks.counts["failed"]:
        reason = "本地校验失败，跳过增强验证"
        if not requested:
            reason = "本次未选择 tshark 增强验证"
        elif not binary:
            reason = result["reason"] or "本机未检测到 tshark"
        checks.add("skipped", None, "tshark", "可选增强验证", None, reason)
        return result
    args = ["-n", "-r", str(path.resolve()), "-T", "fields", "-E", "occurrence=f"]
    for protocol in ("ip", "tcp", "udp"):
        args.extend(("-o", f"{protocol}.check_checksum:TRUE"))
    for field_name in FIELDS:
        args.extend(("-e", field_name))
    result["args"] = ["tshark", "-n", "-r", path.name, *args[3:]]
    try:
        completed = subprocess.run([binary, *args], capture_output=True, timeout=15,
                                   encoding="utf-8", errors="replace", check=False)
        result.update(exit_code=completed.returncode, stderr=completed.stderr.replace(str(path.resolve()), path.name)[:1024])
        if checks.check(None, "tshark.exit_code", 0, completed.returncode, "检查 tshark 错误输出"):
            result.update(compare_fields(rows, completed.stdout, checks))
    except (OSError, subprocess.TimeoutExpired):
        checks.add("warning", None, "tshark", "成功运行", "失败或超时", "外部工具未完成", "检查本机 tshark 安装")
    return result


def _verify_expected(path_frames: list[bytes], rows: list[dict], spec: SessionSpec, checks: _Checks) -> None:
    """Compare generated records with the user's snapshot in addition to wire checks."""
    reference = build_packets(spec)
    overrides = {item.index: item for item in spec.overrides}
    checks.check(None, "scenario.packet_count", len(reference), len(rows), "检查文件完整性、分段和协议模板")
    for row, raw, packet in zip(rows, path_frames, reference):
        number = row["index"]
        for field_name in ("src", "dst"):
            checks.check(number, f"scenario.ether.{field_name}", getattr(packet, field_name).lower(),
                         row["layers"]["Ethernet"][field_name], "校对 Ethernet 地址与场景配置")
        vlan = row["layers"].get("VLAN", {})
        checks.check(number, "scenario.vlan.id", spec.vlan, vlan.get("id"), "核对 VLAN ID")
        if spec.vlan is not None:
            checks.check(number, "scenario.vlan.priority", spec.vlan_priority, vlan.get("priority"), "核对 VLAN 优先级")
        if ARP in packet:
            arp = row["layers"].get("ARP", {})
            for field_name in ("psrc", "pdst", "hwsrc", "hwdst", "op"):
                want = getattr(packet[ARP], field_name)
                if field_name.startswith("hw"):
                    want = want.lower()
                checks.check(number, "scenario.arp." + field_name, want, arp.get(field_name), "核对 ARP 地址和操作码")
        if spec.protocol == "dns":
            dns = row["layers"].get("DNS", {})
            want = spec.dns_name.rstrip('.').encode('idna').decode().lower()
            checks.check(number, "scenario.dns.name", want, dns.get("name", "").rstrip('.').lower(), "核对 DNS 查询名")
            if number > 1:
                checks.check(number, "scenario.dns.answer", spec.dns_answer, dns.get("answer"), "核对 DNS 应答地址")
        ip = packet.getlayer(IP) or packet.getlayer(IPv6)
        if ip is not None:
            for field_name in ("src", "dst"):
                checks.check(number, f"scenario.ip.{field_name}", getattr(ip, field_name),
                             row[field_name], "校对 IP 场景配置")
            transport = ip.payload
            if spec.protocol == "icmp":
                icmp = row["layers"].get("ICMP", {})
                for field_name in ("type", "code", "id", "seq"):
                    if field_name == "id" and spec.seed is None:
                        continue
                    want = getattr(transport, field_name, None)
                    if want is not None:
                        checks.check(number, "scenario.icmp." + field_name, want, icmp.get(field_name), "核对 ICMP 头部")
            if isinstance(transport, (TCP, UDP)):
                port_overrides = overrides.get(number)
                server_field = "sport" if row["direction"] == "s2c" else "dport"
                for field_name in ("sport", "dport"):
                    port = getattr(transport, field_name)
                    specified = port_overrides and getattr(port_overrides, field_name) is not None
                    if spec.seed is not None or spec.client_port or field_name == server_field or specified:
                        checks.check(number, f"scenario.{field_name}", port, row[field_name], "核对请求和响应端口")
            if isinstance(transport, TCP):
                tcp = row["layers"].get("TCP", {})
                checks.check(number, "scenario.tcp.window", transport.window, tcp.get("window"), "核对 TCP 窗口")
                checks.check(number, "scenario.tcp.flags", str(transport.flags), row["flags"], "核对 TCP 标志位")
        if spec.seed is not None:
            data = bytes(packet)
            if data != raw:
                # Report offsets, never repeat credentials or untrusted payloads in errors.
                offset = next((n for n, (a, b) in enumerate(zip(data, raw)) if a != b), min(len(data), len(raw)))
                checks.add("failed", number, "scenario.bytes", len(data), len(raw),
                           f"第 {offset + 1} 个字节与配置不一致", "核对网络地址、端口、协议字段及载荷")
            else:
                checks.add("passed", number, "scenario.bytes", len(data), len(raw), "实际帧与生成配置一致")
        if spec.start_time is not None:
            checks.check(number, "scenario.time", round(float(packet.time) * 1_000_000),
                         round(row["time"] * 1_000_000), "核对起始时间和包间隔")


def validate_pcap(path: str | Path, *, expected: SessionSpec | None = None, use_tshark: bool = False) -> ValidationReport:
    """Validate on-disk bytes, returning a JSON-serializable report even for broken files."""
    path = Path(path)
    checks = _Checks()
    rows, raw_frames = [], []
    origins = {}
    dns_ids = {}
    echoes = {}
    fragments = Fragments()
    streams: dict[tuple, _Connection] = {}
    try:
        for number, stamp, raw, interface in _records(path, checks):
            try:
                frame = Ether(raw)
                row = _summary(number, stamp, rows[0]["time"] if rows else stamp, raw, frame)
                if interface is not None:
                    row["layers"]["PCAPNG"] = interface
                payload = _verify_frame(raw, row, checks, fragments)
                key = _flow_key(row)
                endpoint = row["src"], row["sport"]
                if row["flags"] == "S" and key in streams:
                    streams.pop(key).finish(checks, expected)
                    origins.pop(key, None)
                if origins.setdefault(key, endpoint) != endpoint:
                    row["direction"] = "s2c"
                if payload is not None and "TCP" in row["layers"]:
                    streams.setdefault(key, _Connection()).consume(row, payload, checks, generated=expected is not None)
                elif payload is not None and "UDP" in row["layers"]:
                    _verify_udp(row, payload, expected, checks, dns_ids)
                elif payload is not None and "ICMP" in row["layers"]:
                    _verify_echo(row, payload, echoes, expected, checks)
                rows.append(row)
                raw_frames.append(raw)
            except (ValueError, TypeError, AttributeError, IndexError, KeyError, struct.error,
                    RecursionError, Scapy_Exception, OverflowError, OSError) as exc:
                checks.add("failed", number, "record.decode", "可解析", type(exc).__name__,
                           "无法解析数据帧", "检查协议首部与包长度")
                break
    except OSError as exc:
        checks.add("failed", None, "pcap.read", "可读", type(exc).__name__, "文件读取失败", "检查文件及读取权限")
    fragments.finish(checks)
    for stream in streams.values():
        stream.finish(checks, expected)
    checks.check(None, "pcap.packet_count", "> 0", len(rows), "选择包含 Ethernet 帧的文件", valid=bool(rows))
    if expected and rows:
        _verify_expected(raw_frames, rows, expected, checks)
    external = _external(path, use_tshark, checks, rows)
    for row in rows:
        row["status"] = checks.statuses.get(row["index"], "passed")
    passed = checks.counts["failed"] == 0
    status = "passed" if passed else "failed"
    if passed and checks.counts["warning"]:
        status = "warning"
    scope_warnings = []
    if checks.unchecked.intersection({"ip.fragment", "ip.protocol"}):
        scope_warnings.append("部分 IP 分片或扩展首部未进行上层重组")
    if "pcapng.timestamp" in checks.unchecked:
        scope_warnings.append("PCAPNG 简单包块缺少时间戳，显示时间沿用前一帧或零")
    if any(field.startswith("http.") for field in checks.unchecked):
        scope_warnings.append("部分 HTTP 消息的长度或传输编码需人工核对")
    if external["unchecked_fields"] or (use_tshark and external["exit_code"] is None):
        scope_warnings.append("TShark 未完成全部字段对照，详见运行信息")
    if any(row.get("protocol") == "HTTP" for row in rows):
        scope_warnings.append("HTTP/1.x 按请求顺序配对，分块与定长正文按重组字节校验")
    partial = bool(checks.unchecked - {"tshark"}) or bool(use_tshark and external["exit_code"] is None)
    return {
        "format": checks.format, "wire_status": "failed" if checks.wire_failures else "passed",
        "semantic_status": "failed" if not passed else ("partial" if partial else "passed"),
        "status": status, "passed": passed, "counts": checks.counts, "packet_count": len(rows),
        "packets": rows, "checks": checks.rows, "tshark": external, "scope_warnings": scope_warnings,
        "external_mismatches": external.get("external_mismatches", []),
    }


def report_markdown(report: dict) -> str:
    def escape(value):
        if value is None:
            return "—"
        text = html.escape(str(value)).replace("\r", " ").replace("\n", " ")
        return re.sub(r"([\\|\[\]_*\x60])", r"\\\1", text)

    counts = report["counts"]
    lines = [
        "# PCAP 验证报告", "",
        f"共 {report['packet_count']} 个包，验证状态为 {report['status']}。",
        f"通过 {counts['passed']} 项，警告 {counts['warning']} 项，失败 {counts['failed']} 项，未检查 {counts['skipped']} 项。",
        "", f"格式 {report.get('format', 'pcap')}，报文结构 {report.get('wire_status', '—')}，协议语义 {report.get('semantic_status', '—')}。",
        *["- " + escape(warning) for warning in report.get("scope_warnings", [])],
        "", "同类通过项展示首个记录，统计按实际检查次数计算。", "",
        "| 包号 | 字段 | 状态 | 预期 | 实际 | 说明 | 建议 |", "|---|---|---|---|---|---|---|",
    ]
    for item in report["checks"]:
        values = [item[key] for key in ("packet", "field", "status", "expected", "actual", "message", "suggestion")]
        lines.append("| " + " | ".join(map(escape, values)) + " |")
    return "\n".join(lines) + "\n"
