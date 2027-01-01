"""Offline construction of Ethernet conversations shared by the CLI and Studio."""
from __future__ import annotations

import ipaddress
import os
import random
import re
import struct
import tempfile
import time
from collections.abc import Iterable
from http import HTTPStatus
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6DestUnreach, ICMPv6EchoReply, ICMPv6EchoRequest, ICMPv6TimeExceeded, IPv6,
)
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.packet import Packet, Raw
from scapy.utils import PcapWriter

MAX_PACKETS = 5_000
MAX_PAYLOAD = 262_144
MAX_TIMESTAMP = 2**32
MAX_DATAGRAM = 65_000
MASK32 = 0xFFFFFFFF
DEFAULT_PORTS = {"http": 80, "tcp": 80, "udp": 9000, "dns": 53, "mqtt": 1883, "modbus": 502}

Port = Annotated[int, Field(ge=1, le=65535)]
Byte = Annotated[int, Field(ge=0, le=255)]
Uint16 = Annotated[int, Field(ge=0, le=65535)]
Uint32 = Annotated[int, Field(ge=0, le=MASK32)]
Timestamp = Annotated[float, Field(ge=0, lt=MAX_TIMESTAMP)]
MAC = Annotated[str, Field(pattern=r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")]
Body = Annotated[str, Field(max_length=MAX_PAYLOAD)]


def _address(value: str) -> str:
    if "%" in value:
        raise ValueError("IP 地址请省略网卡作用域")
    return str(ipaddress.ip_address(value))


class PacketSpec(BaseModel):
    """A sparse expert edit applied after automatic sequence calculation."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    index: int = Field(ge=1, le=MAX_PACKETS)
    time: Timestamp | None = None
    src: str | None = None
    dst: str | None = None
    src_mac: MAC | None = None
    dst_mac: MAC | None = None
    ttl: Annotated[int, Field(ge=1, le=255)] | None = None
    sport: Port | None = None
    dport: Port | None = None
    flags: str | None = Field(default=None, pattern=r"^[FSRPAUECN]{1,9}$")
    seq: Uint32 | None = None
    ack: Uint32 | None = None
    window: Uint16 | None = None
    icmp_type: Byte | None = None
    icmp_code: Byte | None = None
    payload_hex: str | None = Field(default=None, max_length=3 * MAX_DATAGRAM)

    @field_validator("src", "dst")
    @classmethod
    def validate_ip(cls, value: str | None) -> str | None:
        return _address(value) if value is not None else None

    @model_validator(mode="after")
    def validate_edit(self) -> PacketSpec:
        if self.flags and len(self.flags) != len(set(self.flags)):
            raise ValueError("TCP Flags 不得包含重复位")
        if self.payload_hex is not None and len(bytes.fromhex(self.payload_hex)) > MAX_DATAGRAM:
            raise ValueError("单包载荷超过长度上限")
        return self


class HttpExchange(BaseModel):
    """Additional request and response on an existing HTTP/1.1 connection."""
    model_config = ConfigDict(extra="forbid")
    method: str = Field(default="GET", min_length=1, max_length=64)
    url: str = Field(default="/", min_length=1, max_length=8192)
    request_headers: str = Field(default="", max_length=65535)
    response_headers: str = Field(default="", max_length=65535)
    request_body: Body = ""
    response_body: Body = ""
    response_status: int = Field(default=200, ge=200, le=599)


class SessionSpec(BaseModel):
    """One immutable-in-use description, including reproducibility parameters."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    protocol: Literal["http", "tcp", "udp", "icmp", "dns", "arp", "mqtt", "modbus"] = "http"
    client_ip: str = "192.168.1.100"
    server_ip: str = "203.0.113.10"
    client_mac: MAC = "00:0c:29:aa:bb:cc"
    server_mac: MAC = "00:0c:29:dd:ee:ff"
    client_port: Port | None = None
    server_port: Port | None = None
    ttl: int = Field(default=64, ge=1, le=255)
    vlan: int | None = Field(default=None, ge=0, le=4094)
    vlan_priority: int = Field(default=0, ge=0, le=7)
    seed: int | None = None
    start_time: Timestamp | None = None
    # Old snapshots and direct Python callers retain fixed packet spacing.
    capture_profile: Literal["fixed", "lan"] = "fixed"
    rtt_ms: float = Field(default=2, ge=0.01, le=60_000)
    server_delay_ms: float = Field(default=5, ge=0, le=60_000)
    interval: float = Field(default=0.1, ge=0, lt=MAX_TIMESTAMP)
    window: Uint16 = 8192
    mss: Port = 1460
    tcp_timestamp: bool = False
    tcp_clock: Literal["capture", "legacy_index"] = "capture"
    separate_fin_acks: bool = False
    tcp_mode: Literal["full", "handshake", "rst"] = "full"
    client_isn: Uint32 | None = None
    server_isn: Uint32 | None = None
    method: str = Field(default="GET", min_length=1, max_length=64)
    url: str = Field(default="/", min_length=1, max_length=8192)
    host: str = Field(default="", max_length=512)
    request_headers: str = Field(default="", max_length=65535)
    response_headers: str = Field(default="", max_length=65535)
    request_body: Body = ""
    response_body: Body = "hello"
    request_hex: str | None = Field(default=None, max_length=3 * MAX_PAYLOAD)
    response_hex: str | None = Field(default=None, max_length=3 * MAX_PAYLOAD)
    http_mode: Literal["pair", "request", "response"] = "pair"
    response_status: int = Field(default=200, ge=100, le=599)
    auto_content_length: bool = True
    exchanges: list[HttpExchange] = Field(default_factory=list, max_length=31)
    http_pipelining: bool = False
    icmp_type: Byte | None = None
    icmp_code: Byte = 0
    reply: bool = True
    dns_name: str = Field(default="example.test", min_length=1, max_length=254)
    dns_answer: str = "203.0.113.10"
    mqtt_client_id: str = Field(default="txt2pcap", min_length=1, max_length=128)
    modbus_unit: Byte = 1
    modbus_register: Uint16 = 0
    modbus_value: Uint16 = 42
    overrides: list[PacketSpec] = Field(default_factory=list, max_length=MAX_PACKETS)

    @field_validator("client_ip", "server_ip", "dns_answer")
    @classmethod
    def validate_ip(cls, value: str) -> str:
        return _address(value)

    @model_validator(mode="after")
    def validate_session(self) -> SessionSpec:
        if self.ipv6 != (":" in self.server_ip):
            raise ValueError("客户端和服务端的 IP 地址版本必须一致")
        if self.protocol == "arp" and self.ipv6:
            raise ValueError("ARP 仅适用于 IPv4")
        if self.http_mode != "pair" and (self.protocol != "http" or self.exchanges or self.http_pipelining):
            raise ValueError("单向 HTTP 仅支持一轮消息，请关闭流水线并移除附加轮次")
        # Remove inactive input from saved snapshots as well as from the wire. A
        # binary-only API request must never acquire the historical sample reply.
        if self.http_mode == "request":
            self.response_body = self.response_headers = ""
            self.response_status = 200
        if self.http_mode == "response":
            self.request_body = self.request_headers = self.host = ""
            self.method, self.url = "GET", "/"
        if self.request_hex is not None:
            self.request_body = ""
            if self.response_hex is None and "response_body" not in self.model_fields_set:
                self.response_body = ""
                if self.protocol == "udp" and "reply" not in self.model_fields_set:
                    self.reply = False
        if self.response_hex is not None:
            self.response_body = ""
        for value in (self.request_hex, self.response_hex):
            if value is None:
                continue
            if self.protocol not in ("tcp", "udp"):
                raise ValueError("HEX 载荷只适用于 TCP 或 UDP")
            try:
                size = len(bytes.fromhex(value))
            except ValueError as exc:
                raise ValueError("HEX 载荷请使用成对的十六进制字节，可用空格分隔") from exc
            limit = MAX_DATAGRAM if self.protocol == "udp" else MAX_PAYLOAD
            if size > limit:
                raise ValueError(f"HEX 载荷长度超过 {limit} 字节")
        if self.exchanges:
            if self.protocol != "http" or not self.auto_content_length:
                raise ValueError("多轮会话要求 HTTP 自动计算消息长度")
            if sum(len(item.model_dump_json().encode()) for item in self.exchanges) > 2 * MAX_PAYLOAD:
                raise ValueError("附加 HTTP 消息过大")
        for body in (self.request_body, self.response_body):
            if calculate_tcp_length(body) > MAX_PAYLOAD:
                raise ValueError(f"载荷长度超过 {MAX_PAYLOAD} 字节")
        if len({item.index for item in self.overrides}) != len(self.overrides):
            raise ValueError("每个包只能指定一组专家修改")
        if sum(len(item.payload_hex or "") for item in self.overrides) > 3 * MAX_PAYLOAD:
            raise ValueError("专家修改载荷总量过大")
        return self

    @property
    def ipv6(self) -> bool:
        return ":" in self.client_ip

    @property
    def destination_port(self) -> int:
        return self.server_port or DEFAULT_PORTS.get(self.protocol, 0)

    @classmethod
    def from_snapshot(cls, source: dict) -> SessionSpec:
        """Preserve pre-1.3 timestamp bytes when verifying or retrying a frozen task."""
        if isinstance(source, dict) and "capture_profile" not in source and source.get("tcp_timestamp"):
            source = {"tcp_clock": "legacy_index", **source}
        return cls.model_validate(source)


def calculate_tcp_length(payload: str | bytes) -> int:
    return len(payload if isinstance(payload, bytes) else payload.encode("utf-8"))


def _lines(header: str) -> list[str]:
    return header.replace("\r\n", "\n").replace("\r", "\n").strip().split("\n")


def build_http_layer(header: str, body: str = "") -> bytes:
    """Preserve the original CLI contract, including whitespace in the body."""
    if not header.strip():
        raise ValueError("HTTP headers cannot be empty")
    return ("\r\n".join(_lines(header)) + "\r\n\r\n" + (body or "")).encode("utf-8")


def _domain(value: str) -> str:
    domain = value.removesuffix(".").encode("idna").decode("ascii")
    if len(domain) > 253 or any(
        not re.fullmatch(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?", label)
        for label in domain.split(".")
    ):
        raise ValueError("域名格式错误")
    return domain


def parse_host(header: str, default_port: int = 80) -> tuple[str, int]:
    """Parse an HTTP Host authority without resolving it over the network."""
    values = []
    for line in _lines(header):
        key, separator, value = line.partition(":")
        if separator and key.strip().lower() == "host":
            values.append(value.strip())
    if len(values) != 1 or not values[0]:
        raise ValueError("request headers must contain one Host header")
    match = re.fullmatch(r"(?:\[([^\]]+)\]|([^:\[\]\s]+))(?::([0-9]{1,5}))?", values[0])
    if not match:
        raise ValueError("invalid Host value")
    ipv6, name, port_text = match.groups()
    port = default_port if port_text is None else int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError("invalid Host port")
    if ipv6:
        if ":" not in ipv6:
            raise ValueError("brackets require an IPv6 address")
        return _address(ipv6), port
    if re.fullmatch(r"[0-9.]+", name):
        return str(ipaddress.IPv4Address(name)), port
    _domain(name)
    return name, port


def _http_message(spec: SessionSpec, response: bool, method: str) -> bytes:
    raw = spec.response_headers if response else spec.request_headers
    body = spec.response_body if response else spec.request_body
    fields = _lines(raw) if raw.strip() else []
    status = spec.response_status
    if response:
        if fields and fields[0].startswith("HTTP/"):
            first = fields.pop(0)
            match = re.fullmatch(r"HTTP/1\.[01] ([1-5]\d\d)(?: [^\r\n]*)?", first)
            if not match:
                raise ValueError("HTTP 响应行格式错误")
            status = int(match[1])
        else:
            try:
                reason = HTTPStatus(status).phrase
            except ValueError:
                reason = ""
            first = f"HTTP/1.1 {status} {reason}"
    else:
        first = f"{spec.method} {spec.url} HTTP/1.1"
        if fields and re.search(r" HTTP/1\.[01]$", fields[0]):
            first = fields.pop(0)
        if not re.fullmatch(r"[!#$%&'*+.^_~|0-9A-Za-z-]+ [^\s\x00]+ HTTP/1\.[01]", first):
            raise ValueError("HTTP 请求行格式错误")
        method = first.partition(" ")[0]
    names = []
    for field in fields:
        key, sep, value = field.partition(":")
        if not sep or not re.fullmatch(r"[!#$%&'*+.^_~|0-9A-Za-z-]+", key) or "\x00" in value:
            raise ValueError("HTTP 请求头或响应头请逐行填写名称和值")
        names.append(key.lower())
    if not response:
        if "host" not in names:
            host = f"[{spec.server_ip}]" if spec.ipv6 else spec.server_ip
            if spec.destination_port != 80:
                host += f":{spec.destination_port}"
            if "\n" in spec.host or "\r" in spec.host:
                raise ValueError("Host 中存在换行符")
            fields.insert(0, f"Host: {spec.host or host}")
            names.insert(0, "host")
        parse_host("\n".join(fields))

    if spec.auto_content_length:
        transfers = [field.partition(":")[2].strip().lower() for field, name in zip(fields, names)
                     if name == "transfer-encoding"]
        fields = [field for field, name in zip(fields, names) if name != "content-length"]
        no_body = response and (status < 200 or status in (204, 304))
        is_head = response and method == "HEAD"
        if no_body:
            body = ""
        elif transfers:
            if transfers != ["chunked"] or is_head:
                raise ValueError("自动模式只支持有正文的 chunked 传输编码")
            chunk = f"{calculate_tcp_length(body):X}\r\n{body}\r\n" if body else ""
            body = chunk + "0\r\n\r\n"
        elif response or body or method in {"POST", "PUT", "PATCH"} or "content-length" in names:
            fields.append(f"Content-Length: {calculate_tcp_length(body)}")
            if is_head:
                body = ""
    result = build_http_layer("\r\n".join([first, *fields]), body)
    if len(result.partition(b"\r\n\r\n")[0]) > 65535:
        raise ValueError("HTTP 首部长度超过 65535 字节")
    return result


def _payload(spec: SessionSpec, reverse: bool) -> bytes:
    raw = spec.response_hex if reverse else spec.request_hex
    if raw is not None:
        return bytes.fromhex(raw)
    return (spec.response_body if reverse else spec.request_body).encode()


def _tcp_messages(spec: SessionSpec) -> tuple[bytes, bytes]:
    if spec.protocol == "http":
        if spec.http_mode == "response":
            return b"", _http_message(spec, True, "")
        request = _http_message(spec, False, spec.method)
        if spec.http_mode == "request":
            return request, b""
        method = request.split(b" ", 1)[0].decode("ascii")
        return request, _http_message(spec, True, method)
    if spec.protocol == "mqtt":
        client = spec.mqtt_client_id.encode()
        if b"\x00" in client:
            raise ValueError("MQTT 客户端标识不能包含空字符")
        # MQTT 3.1.1 CONNECT, clean session, 60 second keepalive, then CONNACK.
        connect = b"\x00\x04MQTT\x04\x02\x00\x3c" + struct.pack("!H", len(client)) + client
        length = len(connect)
        remaining = bytearray()
        while length >= 128:
            remaining.append(0x80 | (length & 0x7F))
            length >>= 7
        remaining.append(length)
        return b"\x10" + remaining + connect, b"\x20\x02\x00\x00"
    if spec.protocol == "modbus":
        # MBAP length includes the unit identifier and the PDU.
        request = struct.pack("!HHHBBHH", 1, 0, 6, spec.modbus_unit, 3, spec.modbus_register, 1)
        response = struct.pack("!HHHBBBH", 1, 0, 5, spec.modbus_unit, 3, 2, spec.modbus_value)
        return request, response
    return _payload(spec, False), _payload(spec, True)


def _ether(spec: SessionSpec, reverse: bool) -> Packet:
    src, dst = spec.client_mac, spec.server_mac
    if reverse:
        src, dst = dst, src
    frame = Ether(src=src, dst=dst)
    if spec.vlan is not None:
        frame /= Dot1Q(vlan=spec.vlan, prio=spec.vlan_priority)
    return frame


def _network(spec: SessionSpec, reverse: bool) -> Packet:
    src, dst = spec.client_ip, spec.server_ip
    if reverse:
        src, dst = dst, src
    ip = IPv6(src=src, dst=dst, hlim=spec.ttl) if spec.ipv6 else IP(src=src, dst=dst, ttl=spec.ttl)
    return _ether(spec, reverse) / ip


def _tcp(spec: SessionSpec, rng: random.Random) -> list[Packet]:
    if spec.tcp_mode != "full" and spec.protocol != "tcp":
        raise ValueError("仅 TCP 模板支持单独握手及重置模式")
    seq = [
        rng.getrandbits(32) if spec.client_isn is None else spec.client_isn,
        rng.getrandbits(32) if spec.server_isn is None else spec.server_isn,
    ]
    ports = [spec.client_port or rng.randint(1024, 65535), spec.destination_port]
    outstanding = [0, 0]
    max_mss = 1440 if spec.ipv6 else 1460
    packets = []
    networks = [_network(spec, False), _network(spec, True)]

    def segment(reverse: bool, flags: str, data: bytes = b"") -> None:
        if len(packets) >= MAX_PACKETS:
            raise ValueError(f"包数量超过 {MAX_PACKETS}，请增大 MSS 或缩小载荷")
        if "A" in flags:
            outstanding[not reverse] = 0
        outstanding[reverse] += len(data)
        options = []
        if "S" in flags:
            options.append(("MSS", min(spec.mss, max_mss) if spec.capture_profile == "lan" else spec.mss))
            if spec.capture_profile == "lan":
                options.append(("SAckOK", b""))
        transport = TCP(
            sport=ports[reverse], dport=ports[not reverse], flags=flags,
            seq=seq[reverse], ack=seq[not reverse] if "A" in flags else 0,
            window=spec.window, options=options,
        )
        packet = networks[reverse] / transport
        if data:
            packet /= Raw(load=data)
        packets.append(packet)
        consumed = len(data) + int("S" in flags) + int("F" in flags)
        seq[reverse] = (seq[reverse] + consumed) & MASK32

    segment(False, "S")
    segment(True, "SA")
    segment(False, "A")
    if spec.tcp_mode == "handshake":
        return packets
    if spec.tcp_mode == "rst":
        segment(True, "RA")
        return packets

    exchanges = [_tcp_messages(spec)]
    for extra in spec.exchanges:
        exchange = spec.model_copy(update=extra.model_dump())
        exchanges.append(_tcp_messages(exchange))
    if spec.exchanges:
        for request, response in exchanges[:-1]:
            headers = request.split(b'\r\n\r\n', 1)[0] + b'\r\n' + response.split(b'\r\n\r\n', 1)[0]
            if b'HTTP/1.0' in headers or re.search(rb'(?im)^connection:\s*close', headers):
                raise ValueError("后续交换需要保持 HTTP/1.1 连接")
    # Keep the IP packet within a standard Ethernet MTU (1500 bytes).
    mtu_payload = max_mss - (12 if spec.tcp_timestamp else 0)
    if any(request or response for request, response in exchanges) and not spec.window:
        raise ValueError("传输数据时 TCP Window 必须大于 0")
    chunk_size = min(spec.mss, mtu_payload, spec.window or 1)
    # Cumulative ACK after two full segments, or sooner for a small window.
    ack_every = 2 if spec.window >= 2 * chunk_size else 1
    count = 6
    for request, response in exchanges:
        count += int(bool(request))
        for message in (request, response):
            segments = (len(message) + chunk_size - 1) // chunk_size
            count += segments + max(0, segments - 1) // ack_every
    if count > MAX_PACKETS:
        raise ValueError(f"包数量超过 {MAX_PACKETS}，请增大 MSS 或缩小载荷")
    def send_message(reverse: bool, message: bytes) -> None:
        for index, offset in enumerate(range(0, len(message), chunk_size), 1):
            end = offset + chunk_size
            data = message[offset:end]
            # An HTTP message boundary does not release the TCP receive window.
            if outstanding[reverse] + len(data) > spec.window:
                segment(not reverse, "A")
            segment(reverse, "PA" if end >= len(message) else "A", data)
            if end < len(message) and index % ack_every == 0:
                segment(not reverse, "A")
        if not reverse and message:
            segment(True, "A")

    if spec.http_pipelining and spec.protocol == "http" and len(exchanges) > 1:
        # Send all requests first, then responses in request order on one connection.
        for request, _ in exchanges:
            send_message(False, request)
        for _, response in exchanges:
            send_message(True, response)
    else:
        for request, response in exchanges:
            send_message(False, request)
            send_message(True, response)
    # Both piggybacked and independent ACKs are valid TCP teardown sequences.
    if spec.separate_fin_acks and outstanding[True]:
        segment(False, "A")
    segment(False, "FA")
    if spec.separate_fin_acks:
        segment(True, "A")
    segment(True, "FA")
    segment(False, "A")
    return packets


def _udp(spec: SessionSpec, rng: random.Random) -> list[Packet]:
    source_port = spec.client_port or rng.randint(1024, 65535)
    destination_port = spec.destination_port
    if spec.protocol == "dns":
        name = _domain(spec.dns_name)
        qtype = "AAAA" if ":" in spec.dns_answer else "A"
        question = DNSQR(qname=name, qtype=qtype)
        answer = DNSRR(rrname=name, type=qtype, rdata=spec.dns_answer, ttl=60)
        transaction_id = rng.getrandbits(16)
        request = DNS(id=transaction_id, rd=1, qd=question)
        response = DNS(id=transaction_id, rd=1, ra=1, qr=1, qd=question, an=answer)
    else:
        request = Raw(load=_payload(spec, False))
        response = Raw(load=_payload(spec, True))
        if len(request) > MAX_DATAGRAM or (spec.reply and len(response) > MAX_DATAGRAM):
            raise ValueError(f"UDP 载荷上限为 {MAX_DATAGRAM} 字节")
    packets = [_network(spec, False) / UDP(sport=source_port, dport=destination_port) / request]
    if spec.reply:
        packets.append(_network(spec, True) / UDP(sport=destination_port, dport=source_port) / response)
    return packets


def _icmp(spec: SessionSpec, rng: random.Random) -> list[Packet]:
    data = spec.request_body.encode()
    if len(data) > MAX_DATAGRAM:
        raise ValueError(f"ICMP 载荷上限为 {MAX_DATAGRAM} 字节")
    identifier = rng.getrandbits(16)
    echo, reply = (128, 129) if spec.ipv6 else (8, 0)
    kind = spec.icmp_type if spec.icmp_type is not None else echo

    def message(icmp_type: int) -> Packet:
        if not spec.ipv6:
            icmp = ICMP(type=icmp_type, code=spec.icmp_code)
            if icmp_type in (echo, reply):
                icmp.id, icmp.seq = identifier, 1
            return icmp / Raw(load=data)
        if icmp_type in (echo, reply):
            cls = ICMPv6EchoRequest if icmp_type == echo else ICMPv6EchoReply
            return cls(code=spec.icmp_code, id=identifier, seq=1, data=data)
        if icmp_type in (1, 3):
            cls = ICMPv6DestUnreach if icmp_type == 1 else ICMPv6TimeExceeded
            return cls(code=spec.icmp_code) / Raw(load=data)
        raise ValueError("ICMPv6 支持类型 1、3、128、129")

    packets = [_network(spec, kind == reply) / message(kind)]
    if kind == echo and spec.reply:
        packets.append(_network(spec, True) / message(reply))
    return packets


def _arp(spec: SessionSpec) -> list[Packet]:
    frame = _ether(spec, False)
    frame.dst = "ff:ff:ff:ff:ff:ff"
    packets = [frame / ARP(
        op=1, hwsrc=spec.client_mac, hwdst="00:00:00:00:00:00",
        psrc=spec.client_ip, pdst=spec.server_ip,
    )]
    if spec.reply:
        packets.append(_ether(spec, True) / ARP(
            op=2, hwsrc=spec.server_mac, hwdst=spec.client_mac,
            psrc=spec.server_ip, pdst=spec.client_ip,
        ))
    return packets


def _apply_edit(frame: Packet, edit: PacketSpec) -> None:
    changes = edit.model_dump(exclude_none=True, exclude={"index"})
    if "time" in changes:
        frame.time = changes.pop("time")
    for field in ("src", "dst"):
        mac_field = field + "_mac"
        if mac_field in changes:
            setattr(frame, field, changes.pop(mac_field))
    network = frame.getlayer(IP) or frame.getlayer(IPv6)
    if network is not None:
        for field in ("src", "dst"):
            if field in changes:
                address = changes.pop(field)
                if (":" in address) != isinstance(network, IPv6):
                    raise ValueError(f"第 {edit.index} 个包的 IP 地址版本有误")
                setattr(network, field, address)
        if "ttl" in changes:
            setattr(network, "ttl" if isinstance(network, IP) else "hlim", changes.pop("ttl"))
        transport = network.payload
        if isinstance(transport, (TCP, UDP)):
            allowed = {"sport", "dport"}
            if isinstance(transport, TCP):
                allowed.update({"flags", "seq", "ack", "window"})
            for field in allowed.intersection(changes):
                setattr(transport, field, changes.pop(field))
        else:
            for field in ("type", "code"):
                key = "icmp_" + field
                if key in changes:
                    setattr(transport, field, changes.pop(key))
        if "payload_hex" in changes:
            payload = bytes.fromhex(changes.pop("payload_hex"))
            if isinstance(transport, (ICMPv6EchoRequest, ICMPv6EchoReply)):
                transport.data = payload
            else:
                transport.remove_payload()
                if payload:
                    transport.add_payload(Raw(load=payload))
    elif ARP in frame:
        for field in ("src", "dst"):
            if field in changes:
                address = changes.pop(field)
                if ":" in address:
                    raise ValueError("ARP 仅支持 IPv4")
                setattr(frame[ARP], "p" + field, address)
    if changes:
        raise ValueError(f"第 {edit.index} 个包不支持字段 {', '.join(changes)}")


def _timestamp_us(value: float) -> int:
    microseconds = round(float(value) * 1_000_000)
    if not 0 <= microseconds < MAX_TIMESTAMP * 1_000_000:
        raise ValueError("时间戳超出 PCAP 的 32 位秒数范围")
    return microseconds


def _lan_schedule(spec: SessionSpec, packets: list[Packet], senders: list[bool], start: float) -> None:
    """Model a client-side capture, with RTT for replies and separate application work."""
    # This RNG must not consume any of the port, ISN, DNS or ICMP draws.
    timing = random.Random(spec.seed if spec.seed is not None else 0)
    rtt = round(spec.rtt_ms * 1000)
    processing = round(spec.server_delay_ms * 1000)
    now = _timestamp_us(start)
    first_id = timing.randrange(65536)
    ids = [first_id, first_id ^ 0x8000]
    previous_server = False
    new_response = True
    for index, (frame, server) in enumerate(zip(packets, senders)):
        ip = frame.getlayer(IP) or frame.getlayer(IPv6)
        if isinstance(ip, IP):
            ip.id = ids[server]
            ids[server] = (ids[server] + 1) & 0xffff
        tcp = ip.payload if ip is not None and isinstance(ip.payload, TCP) else None
        if index:
            if tcp is None:
                delay = rtt + (processing if spec.protocol in {"dns", "udp"} else 0)
            else:
                # At the client, an incoming SYN-ACK or ACK has already traversed
                # the return path. Local replies and same-direction bursts cost less.
                if server and not previous_server:
                    delay = rtt
                elif server == previous_server and tcp.payload and not tcp.flags.P:
                    delay = timing.randint(12, 40)
                else:
                    delay = timing.randint(40, 180)
                if server and tcp.payload:
                    if new_response:
                        delay += processing
                    new_response = bool(tcp.flags.P)
            now += delay
        frame.time = now / 1_000_000
        previous_server = server


def build_packets(spec: SessionSpec, rng: random.Random | None = None) -> list[Packet]:
    """Construct in memory. Never resolve host names or transmit a frame."""
    rng = rng or random.Random(spec.seed)
    start = time.time() if spec.start_time is None else spec.start_time
    if spec.protocol == "arp":
        packets = _arp(spec)
    elif spec.protocol == "icmp":
        packets = _icmp(spec, rng)
    elif spec.protocol in ("udp", "dns"):
        packets = _udp(spec, rng)
    else:
        packets = _tcp(spec, rng)
    # Keep the original direction even if expert edits change addresses or ports.
    is_tcp = spec.protocol in {"tcp", "http", "mqtt", "modbus"}
    if is_tcp:
        server = (spec.server_ip, spec.destination_port)
        layer = IPv6 if spec.ipv6 else IP
        senders = [(frame[layer].src, frame[TCP].sport) == server for frame in packets]
    else:
        senders = [i > 0 for i in range(len(packets))]
    if spec.capture_profile == "lan":
        _lan_schedule(spec, packets, senders, start)
    else:
        for index, packet in enumerate(packets):
            packet.time = start + index * spec.interval
    for edit in spec.overrides:
        if edit.index > len(packets):
            raise ValueError(f"仅生成 {len(packets)} 个包，无法修改第 {edit.index} 个包")
        _apply_edit(packets[edit.index - 1], edit)
    previous = -1
    origin = _timestamp_us(packets[0].time)
    clocks = [0, 0]
    for index, packet in enumerate(packets):
        stamp = _timestamp_us(packet.time)
        if stamp < previous:
            raise ValueError("包时间必须按非递减顺序排列")
        previous = stamp
        if spec.tcp_timestamp and is_tcp:
            tcp = packet[TCP]
            reverse = senders[index]
            legacy = spec.tcp_clock == "legacy_index" and spec.capture_profile == "fixed"
            elapsed_ms = index * spec.interval * 1000 if legacy else (stamp - origin) / 1000
            clocks[reverse] = (1 + round(elapsed_ms)) & MASK32
            echo = clocks[not reverse] if tcp.flags.A or legacy else 0
            tcp.options = [*tcp.options, ("Timestamp", (clocks[reverse], echo))]
    return packets


def write_pcap(path: str | Path, packets: Iterable[Packet]) -> None:
    """Install a complete classic PCAP atomically, rounding at second boundaries."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False, suffix=".tmp") as handle:
        temporary = Path(handle.name)
    try:
        count = 0
        with PcapWriter(str(temporary), linktype=1, snaplen=65535, endianness="<") as writer:
            writer.write_header(None)
            for count, packet in enumerate(packets, 1):
                if count > MAX_PACKETS:
                    raise ValueError(f"文件包数超过 {MAX_PACKETS}")
                data = bytes(packet)
                if not isinstance(packet, Ether) or not 14 <= len(data) <= 65535:
                    raise ValueError(f"第 {count} 个 Ethernet 帧格式或长度错误")
                seconds, micros = divmod(_timestamp_us(packet.time), 1_000_000)
                writer.write_packet(data, sec=seconds, usec=micros)
        if not count:
            raise ValueError("没有可写入 PCAP 的数据包")
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
