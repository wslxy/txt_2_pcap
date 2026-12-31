"""Independent field checks and regression cases for capture formats and reassembly."""

import csv
import json
import subprocess

import pytest
from scapy.layers.inet import IP, TCP, UDP, fragment
from scapy.layers.inet6 import IPv6, IPv6ExtHdrHopByHop
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import PcapNgWriter

import pcap_validation as validation
from backend.app.templates import builtins
from packet_engine import SessionSpec, build_packets, write_pcap
from tshark_fields import FIELDS
from txt_2_pcap import csv_to_pcap


def test_strict_csv_keeps_target_and_warns_on_compatibility_fallback(tmp_path, capsys):
    path = tmp_path / "legacy.csv"
    output = tmp_path / "test.pcap"
    with path.open("w", encoding="latin-1", newline="") as source:
        writer = csv.writer(source)
        writer.writerow(["request_headers", "request_body", "response_headers", "response_body"])
        writer.writerow(["GET / HTTP/1.1\nHost: 192.0.2.1", "", "HTTP/1.1 200 OK", "ÿ"])
    with pytest.raises(ValueError, match="--encoding"):
        csv_to_pcap(path, output, strict_encoding=True)
    assert not output.exists()
    assert csv_to_pcap(path, output, encoding="auto") == 1
    assert "Latin-1" in capsys.readouterr().err
    assert csv_to_pcap(path, output, encoding="latin-1", strict_encoding=True) == 1


def test_ipv4_fragments_are_validated_after_reordering(tmp_path):
    capture = tmp_path / "udp.pcap"
    original = IP(src="192.0.2.10", dst="203.0.113.9") / UDP(sport=19000, dport=9000) / Raw(b"bytes" * 10)
    ethernet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    parts = [ethernet / f for f in fragment(original, fragsize=16)]
    for part in parts:
        part.time = 100
    write_pcap(capture, reversed(parts))
    report = validation.validate_pcap(capture)
    assert report["passed"] and report["semantic_status"] == "passed"
    assert report["packets"][-1]["payload_length"] == 50
    assert any(item["field"] == "udp.checksum" for item in report["checks"])
    write_pcap(capture, parts[1:])
    missing = validation.validate_pcap(capture)
    assert missing["semantic_status"] == "partial" and missing["scope_warnings"]
    write_pcap(capture, [parts[0], parts[1], parts[1], *parts[2:]])
    assert validation.validate_pcap(capture)["status"] == "warning"
    parts[1][IP].frag = 1
    write_pcap(capture, parts)
    assert any(
        c["field"] == "ip.fragment.overlap" and c["status"] == "failed"
        for c in validation.validate_pcap(capture)["checks"]
    )


def test_multi_exchange_keep_alive_chunked_and_head(tmp_path):
    capture = tmp_path / "multiple.pcap"
    spec = SessionSpec(
        seed=8,
        start_time=50,
        mss=48,
        exchanges=[
            {
                "method": "POST",
                "url": "/two",
                "request_body": "你好",
                "response_status": 201,
                "response_headers": "Transfer-Encoding: chunked",
                "response_body": "ok",
            },
            {"method": "HEAD", "url": "/three", "response_body": "head"},
            {"url": "/four", "response_status": 204},
        ],
    )
    write_pcap(capture, build_packets(spec))
    for expected in (spec, None):
        report = validation.validate_pcap(capture, expected=expected)
        assert report["passed"], [c for c in report["checks"] if c["status"] == "failed"]
        replies = [
            p["layers"]["HTTP"]
            for p in report["packets"]
            if p["protocol"] == "HTTP" and p["direction"] == "s2c"
        ]
        assert {h["message"]: h["status_code"] for h in replies} == {1: 200, 2: 201, 3: 200, 4: 204}
        assert {h["message"]: h["body_bytes"] for h in replies} == {1: 5, 2: 2, 3: 0, 4: 0}


@pytest.mark.parametrize(
    ("protocol", "change", "field"),
    [
        ("arp", {"server_ip": "203.0.113.151"}, "scenario.arp.pdst"),
        ("dns", {"dns_answer": "192.0.2.44"}, "scenario.dns.answer"),
        ("dns", {"dns_name": "other.test"}, "scenario.dns.name"),
        ("icmp", {"icmp_type": 3}, "scenario.icmp.type"),
        ("mqtt", {"mqtt_client_id": "another"}, "scenario.mqtt.client_id"),
        ("modbus", {"modbus_value": 215}, "scenario.modbus.value"),
        ("modbus", {"modbus_register": 5}, "scenario.modbus.register"),
    ],
)
def test_valid_frames_with_different_meaning_fail_expectations(tmp_path, protocol, change, field):
    path = tmp_path / "data.pcap"
    expected = SessionSpec(protocol=protocol, start_time=31)
    write_pcap(path, build_packets(expected.model_copy(update=change)))
    report = validation.validate_pcap(path, expected=expected)
    assert not report["passed"]
    assert field in {c["field"] for c in report["checks"] if c["status"] == "failed"}


def test_tshark_differences_identify_packet_and_do_not_read_twice(tmp_path, monkeypatch):
    path = tmp_path / "sample.pcap"
    spec = SessionSpec(seed=8, start_time=0)
    packets = build_packets(spec)
    write_pcap(path, packets)

    def fake(*args, **kwargs):
        lines = []
        for i, frame in enumerate(packets, 1):
            ip = frame[IP]
            tcp = ip.payload
            fields = {
                "frame.number": i,
                "_ws.col.Protocol": "TCP",
                "ip.src": ip.src,
                "ip.dst": ip.dst,
                "ip.id": hex(ip.id),
                "ip.ttl": ip.ttl,
                "tcp.window_size_value": tcp.window,
                "tcp.options.mss_val": dict(tcp.options).get("MSS", ""),
                "tcp.srcport": tcp.sport,
                "tcp.dstport": tcp.dport,
                "tcp.flags": hex(int(tcp.flags)),
                "tcp.seq_raw": tcp.seq,
                "tcp.ack_raw": tcp.ack,
                "ip.checksum.status": 1,
                "tcp.checksum.status": 1,
            }
            if i == 4:
                fields.update({"ip.src": "192.0.2.66", "tcp.dstport": 9000, "http.request.method": "PUT"})
            if i == 6:
                fields.update({"http.response.code": 401, "tcp.checksum.status": 0})
            lines.append("\t".join(str(fields.get(name, "")) for name in FIELDS))
        return subprocess.CompletedProcess([], 0, "\n".join(lines).encode(), b"")

    original = validation._records
    reads = []

    def counted(*args):
        reads.append(1)
        yield from original(*args)

    monkeypatch.setattr(validation, "_records", counted)
    monkeypatch.setattr(validation, "tshark_info", lambda: {"available": True})
    monkeypatch.setattr(validation, "_tshark_path", lambda: "mock")
    monkeypatch.setattr(validation.subprocess, "run", fake)
    result = validation.validate_pcap(path, use_tshark=True)
    assert len(reads) == 1 and not result["passed"]
    assert {(i["packet"], i["field"]) for i in result["external_mismatches"]} == {
        (4, "ip.src"),
        (4, "tcp.dstport"),
        (4, "http.request.method"),
        (6, "http.response.code"),
        (6, "tcp.checksum.status"),
    }
    assert result["packets"][3]["status"] == result["packets"][5]["status"] == "failed"
    monkeypatch.setattr(
        validation.subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess([], 0, b"1\tTCP\n" * 9, b"")
    )
    assert not validation.validate_pcap(path, use_tshark=True)["passed"]


def test_installed_tshark_all_presets_ipv4_ipv6_vlan(tmp_path):
    if not validation.tshark_info()["available"]:
        pytest.skip("optional local TShark")
    path = tmp_path / "actual.pcap"
    results = []
    for template in builtins():
        for ipv6 in (False, True):
            if template["id"] == "arp" and ipv6:
                continue
            data = {
                **template["scenario"],
                "seed": 616,
                "start_time": 1700000000,
                "vlan": 73,
                "vlan_priority": 3,
            }
            if ipv6:
                data.update(client_ip="2001:db8::10", server_ip="2001:db8::20")
            spec = SessionSpec.model_validate(data)
            write_pcap(path, build_packets(spec))
            result = validation.validate_pcap(path, expected=spec, use_tshark=True)
            external = result["tshark"]
            assert result["passed"] and external["exit_code"] == 0, (
                template["id"],
                result["external_mismatches"],
                external,
            )
            assert not external["unchecked_fields"], (template["id"], external)
            if spec.protocol == "http":
                assert external["compared_fields"]["http.request.method"] == 1
                assert external["compared_fields"]["http.response.code"] == 1
                assert external["compared_fields"]["tcp.seq_raw"] == 9
            if spec.protocol == "dns":
                assert external["compared_fields"]["dns.qry.name"] == 2
                assert external["compared_fields"]["dns.a"] == 1
            results.append(
                (template["id"], ipv6, result["packet_count"], sum(external["compared_fields"].values()))
            )
    assert len(results) == 31 and sum(row[2] for row in results) == 208
    print(json.dumps({"captures": len(results), "fields": sum(row[3] for row in results)}))


def test_pcapng_metadata_and_block_integrity(tmp_path):
    path = tmp_path / "capture.pcapng"
    packets = build_packets(SessionSpec(protocol="dns", seed=33, start_time=10))
    packets[0].comment = b"example"
    with PcapNgWriter(str(path)) as writer:
        writer.write(packets)
    report = validation.validate_pcap(path)
    assert report["passed"] and report["packets"][0]["layers"]["PCAPNG"]["comment"] == "example"
    path.write_bytes(path.read_bytes()[:-4] + b"\0" * 4)
    assert not validation.validate_pcap(path)["passed"]


def test_websocket_upgrade_and_masked_frames(tmp_path):
    import base64
    import hashlib
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.packet import Raw

    key = base64.b64encode(b"0123456789abcdef").decode("ascii")
    accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode("ascii")
    request = (
        f"GET /chat HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\n"
        f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    ).encode()
    response = (
        f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
    ).encode()

    def ws_frame(payload: bytes, opcode: int, masked: bool, mask: bytes = b"abcd") -> bytes:
        first = 0x80 | opcode
        if not masked:
            return bytes((first, len(payload))) + payload
        encoded = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
        return bytes((first, 0x80 | len(payload))) + mask + encoded

    client_data = request + ws_frame(b"hello", 1, True)
    server_data = response + ws_frame(b"world", 1, False)
    client_data += ws_frame(b"ping", 9, True)
    server_data += ws_frame(b"ping", 10, False)
    client_ip, server_ip = "192.0.2.10", "203.0.113.10"
    client_mac, server_mac = "02:00:00:00:00:01", "02:00:00:00:00:02"
    cseq, sseq = 100, 200
    packets = []

    def packet(reverse, flags, seq, ack, payload=b""):
        src, dst = (server_ip, client_ip) if reverse else (client_ip, server_ip)
        smac, dmac = (server_mac, client_mac) if reverse else (client_mac, server_mac)
        layer = Ether(src=smac, dst=dmac) / IP(src=src, dst=dst, ttl=64) / TCP(
            sport=80 if reverse else 40000, dport=40000 if reverse else 80,
            flags=flags, seq=seq, ack=ack, window=8192,
        )
        return layer / Raw(load=payload) if payload else layer

    packets.extend([packet(False, "S", cseq, 0), packet(True, "SA", sseq, cseq + 1), packet(False, "A", cseq + 1, sseq + 1)])
    cseq += 1; sseq += 1
    packets.append(packet(False, "PA", cseq, sseq, client_data)); cseq += len(client_data)
    packets.append(packet(True, "A", sseq, cseq))
    packets.append(packet(True, "PA", sseq, cseq, server_data)); sseq += len(server_data)
    packets.append(packet(False, "A", cseq, sseq))
    packets.extend([packet(False, "FA", cseq, sseq), packet(True, "FA", sseq, cseq + 1), packet(False, "A", cseq + 1, sseq + 1)])
    for index, frame in enumerate(packets):
        frame.time = 100 + index * 0.01
    capture = tmp_path / "websocket.pcap"
    write_pcap(capture, packets)
    report = validation.validate_pcap(capture)
    assert report["passed"], [check for check in report["checks"] if check["status"] == "failed"]
    assert report["counts"]["failed"] == 0
    assert any(packet["protocol"] == "WebSocket" for packet in report["packets"])
    assert any(check["field"] == "websocket.accept" and check["status"] == "passed" for check in report["checks"])
    assert any(check["field"] == "websocket.frames" and check["status"] == "passed" for check in report["checks"])


def test_ipv6_extension_chain_reaches_tcp(tmp_path):
    capture = tmp_path / "ipv6-extension.pcap"
    packet = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / IPv6ExtHdrHopByHop()
        / TCP(sport=40000, dport=80, flags="S", seq=1)
    )
    write_pcap(capture, [packet])
    report = validation.validate_pcap(capture)
    layer = report["packets"][0]["layers"]["IPv6"]
    assert layer["extensions"][0]["type"] == "Hop-by-Hop"
    assert layer["next_header"] == 6
    assert report["packets"][0]["protocol"] == "TCP"
    assert report["semantic_status"] == "passed"
