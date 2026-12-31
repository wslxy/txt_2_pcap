"""Offline regression tests for serialized PCAP contents, not just file creation."""
import json
import socket
import struct
import tempfile
from pathlib import Path
from subprocess import CompletedProcess

import pytest
from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.utils import rdpcap

import pcap_validation
from packet_engine import MAX_PAYLOAD, SessionSpec, build_packets, parse_host, write_pcap
from pcap_validation import report_markdown, summarize_packets, validate_pcap
from tshark_fields import FIELDS


@pytest.fixture
def path():
    with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as folder:
        yield Path(folder) / "output.pcap"


def encode(path, **options):
    spec = SessionSpec(seed=2026, start_time=1_700_000_000.9999998, **options)
    packets = build_packets(spec)
    write_pcap(path, packets)
    report = validate_pcap(path, expected=spec)
    assert report["passed"], [r for r in report["checks"] if r["status"] == "failed"]
    assert report["packet_count"] == len(packets)
    assert json.loads(json.dumps(report))["status"] == "passed"
    assert "PCAP" in report_markdown(report)
    return rdpcap(str(path)), report["packets"]


def failures(report):
    assert not report["passed"]
    assert report["counts"]["failed"]
    return {(check["packet"], check["field"]) for check in report["checks"] if check["status"] == "failed"}


def test_http_end_to_end_and_reproducible_bytes(path, monkeypatch):
    def fail_if_dns(*args, **kwargs):
        pytest.fail("the engine must not resolve Host or URL")

    monkeypatch.setattr(socket, "getaddrinfo", fail_if_dns)
    body = "  你好, world\r\n"
    options = dict(
        method="POST", url="/upload", host="demo.test:8080", client_port=4242, server_port=8080,
        request_headers="Content-Type: text/plain\nContent-Length: 2", request_body=body,
        response_status=201, response_body="保存\n", ttl=128, client_isn=0xFFFFFFFF, server_isn=0xFFFFFFFE,
        window=65535, tcp_timestamp=True, mss=1300, vlan=123, vlan_priority=5,
    )
    packets, rows = encode(path, **options)
    capture = path.read_bytes()
    assert capture[:4] == b"\xd4\xc3\xb2\xa1"
    assert struct.unpack_from("<I", capture, 20)[0] == 1
    assert struct.unpack_from("<II", capture, 24) == (1_700_000_001, 0)
    assert len(packets) == 9
    assert [str(packet[TCP].flags) for packet in packets] == ["S", "SA", "A", "PA", "A", "PA", "FA", "FA", "A"]
    assert (packets[0][IP].src, packets[0][IP].dst) == ("192.168.1.100", "203.0.113.10")
    assert (packets[0][TCP].sport, packets[0][TCP].dport) == (4242, 8080)
    assert packets[1][TCP].ack == packets[3][TCP].seq == 0
    assert all(packet[IP].ttl == 128 and packet[TCP].window == 65535 for packet in packets)
    assert all(packet[Dot1Q].vlan == 123 and packet[Dot1Q].prio == 5 for packet in packets)
    assert dict(packets[0][TCP].options)["MSS"] == 1300
    assert dict(packets[1][TCP].options)["Timestamp"][1] == dict(packets[0][TCP].options)["Timestamp"][0]
    request = bytes(packets[3][TCP].payload)
    assert request == (
        "POST /upload HTTP/1.1\r\nHost: demo.test:8080\r\nContent-Type: text/plain\r\n"
        f"Content-Length: {len(body.encode())}\r\n\r\n{body}"
    ).encode()
    response = bytes(packets[5][TCP].payload)
    assert response.startswith(b"HTTP/1.1 201 Created") and response.endswith("保存\n".encode())
    assert packets[4][TCP].ack == len(request)
    assert packets[6][TCP].ack == len(response) - 1
    assert packets[-1][TCP].ack == len(response)
    assert rows[3]["layers"]["HTTP"]["body_bytes"] == len(body.encode())
    assert rows[5]["layers"]["HTTP"]["status_code"] == 201
    assert rows[5]["direction"] == "s2c"
    assert bytes.fromhex(rows[3]["hex"]) == bytes(packets[3])
    assert "POST /upload" in rows[3]["ascii"]
    assert summarize_packets(packets)[1]["direction"] == "s2c"
    encode(path, **options)
    assert path.read_bytes() == capture


def test_ipv6_large_response_stream_reassembly(path):
    body = "中文\n" * 12000
    packets, rows = encode(path, client_ip="2001:db8::1", server_ip="2001:db8::2", response_body=body,
                           ttl=42, tcp_timestamp=True, mss=1300)
    assert len(packets) > 60
    assert all(packet[IPv6].hlim == 42 and packet[IPv6].plen <= 1460 for packet in packets)
    assert all(len(bytes(packet[TCP].payload)) <= 1300 for packet in packets)
    assert b"Host: [2001:db8::2]" in bytes(packets[3][TCP].payload)
    response = b"".join(bytes(packet[TCP].payload) for packet in packets if packet[IPv6].src == "2001:db8::2")
    assert response.partition(b"\r\n\r\n")[2] == body.encode()
    assert rows[-4]["layers"]["HTTP"]["body_bytes"] == len(body.encode())
    assert validate_pcap(path)["passed"]


def test_small_receive_window_and_packet_limit(path):
    packets, _ = encode(path, request_body="x" * 700, response_body="y" * 720, window=128)
    for index, packet in enumerate(packets):
        payload = bytes(packet[TCP].payload)
        if payload:
            assert len(payload) <= 128
            ack = packets[index + 1]
            assert ack[IP].src == packet[IP].dst
            assert ack[TCP].ack == packet[TCP].seq + len(payload)
    with pytest.raises(ValueError, match="5000"):
        build_packets(SessionSpec(mss=1, response_body="x" * MAX_PAYLOAD))


def test_uploaded_tcp_reordering_retransmission_and_gap(path):
    spec = SessionSpec(start_time=100, seed=2, interval=0, mss=64, response_body="x" * 300, server_isn=0xFFFFFFF0)
    packets = build_packets(spec)
    assert packets[5][TCP].seq > packets[6][TCP].seq
    # Switch two segments across the 32-bit wrap and duplicate a segment before the ACK.
    write_pcap(path, [*packets[:5], packets[6], packets[5], packets[6], *packets[7:]])
    report = validate_pcap(path)
    assert report["passed"] and report["status"] == "warning"
    assert report["packets"][5]["layers"]["HTTP"]["body_bytes"] == 300
    assert "tcp.retransmission" in {check["field"] for check in report["checks"]}
    write_pcap(path, [*packets[:5], *packets[6:]])
    assert (6, "tcp.reassembly") in failures(validate_pcap(path))


def test_http_chunked_and_head(path):
    packets, rows = encode(path, response_headers="Transfer-Encoding: chunked", response_body="样本")
    response = bytes(packets[5][TCP].payload)
    assert b"Content-Length" not in response
    assert response.endswith("6\r\n样本\r\n0\r\n\r\n".encode())
    assert rows[5]["layers"]["HTTP"]["body_bytes"] == 6
    packets, _ = encode(path, method="HEAD", response_body="hello")
    assert bytes(packets[5][TCP].payload).endswith(b"Content-Length: 5\r\n\r\n")
    packets, _ = encode(path, response_status=204)
    assert bytes(packets[5][TCP].payload).endswith(b"204 No Content\r\n\r\n")


@pytest.mark.parametrize("mode,flags", [("handshake", ["S", "SA", "A"]), ("rst", ["S", "SA", "A", "RA"])])
def test_tcp_mode(path, mode, flags):
    packets, _ = encode(path, protocol="tcp", tcp_mode=mode)
    assert [str(packet[TCP].flags) for packet in packets] == flags


def test_udp_dns_icmp_and_arp(path):
    packets, rows = encode(path, protocol="udp", request_body="ping", response_body="pong")
    assert len(packets) == 2
    assert packets[0][UDP].dport == packets[1][UDP].sport == 9000
    assert bytes(packets[0][UDP].payload) == b"ping"
    assert bytes(packets[1][UDP].payload) == b"pong"
    assert rows[1]["direction"] == "s2c"
    packets, _ = encode(path, protocol="udp", reply=False)
    assert len(packets) == 1
    packets, rows = encode(path, protocol="dns", dns_name="docs.example", dns_answer="2001:db8::7")
    assert packets[0][DNS].qd[0].qname == b"docs.example."
    assert packets[1][DNS].an[0].rdata == "2001:db8::7"
    assert packets[0][DNS].id == packets[1][DNS].id
    assert rows[0]["protocol"] == "DNS"
    packets, _ = encode(path, protocol="icmp", request_body="example")
    assert [packet[ICMP].type for packet in packets] == [8, 0]
    assert packets[0][ICMP].id == packets[1][ICMP].id
    assert bytes(packets[0][ICMP].payload) == bytes(packets[1][ICMP].payload) == b"example"
    packets, rows = encode(path, protocol="icmp", client_ip="2001:db8::1", server_ip="2001:db8::2")
    assert [packet[IPv6].nh for packet in packets] == [58, 58]
    assert [row["layers"]["ICMP"]["type"] for row in rows] == [128, 129]
    packets, _ = encode(path, protocol="arp")
    assert packets[0][Ether].dst == "ff:ff:ff:ff:ff:ff"
    assert packets[0][ARP].pdst == packets[1][ARP].psrc
    assert [packet[ARP].op for packet in packets] == [1, 2]


def test_mqtt_and_modbus(path):
    packets, rows = encode(path, protocol="mqtt", mqtt_client_id="terminal01")
    assert packets[0][TCP].dport == 1883 and rows[3]["protocol"] == "MQTT"
    assert bytes(packets[3][TCP].payload) == b"\x10\x16\x00\x04MQTT\x04\x02\x00\x3c\x00\x0aterminal01"
    assert bytes(packets[5][TCP].payload) == b"\x20\x02\x00\x00"
    packets, rows = encode(path, protocol="modbus", modbus_unit=3, modbus_register=126, modbus_value=197)
    assert packets[0][TCP].dport == 502 and rows[3]["protocol"] == "MODBUS"
    assert bytes(packets[3][TCP].payload).hex() == "0001000000060303007e0001"
    assert bytes(packets[5][TCP].payload).hex() == "00010000000503030200c5"


@pytest.mark.parametrize("host", ["example.test:abc", "a:65536", "[2001:db8::1]suffix", "[localhost]", "a:", "a:0", "", "192.168.0.999"])
def test_invalid_authority(host):
    with pytest.raises(ValueError):
        parse_host("GET / HTTP/1.1\r\nHost: " + host)


@pytest.mark.parametrize("options", [
    {"client_ip": "::1"}, {"client_port": 0}, {"interval": float("nan")}, {"ttl": 256}, {"vlan": 4095},
    {"start_time": 2**32}, {"start_time": 2**32 - 1, "interval": 5}, {"server_ip": "example.test"},
    {"request_body": "文" * (MAX_PAYLOAD // 3 + 1)}, {"protocol": "udp", "request_body": "X" * 66000},
    {"host": "example.test\nSecond: invalid"}, {"protocol": "udp", "overrides": [{"index": 1, "seq": 0}]},
    {"overrides": [{"index": 12, "window": 0}]}, {"overrides": [{"index": 1, "flags": "SSA"}]},
    {"overrides": [{"index": 1, "payload_hex": "zzz"}]}, {"overrides": [{"index": 1}, {"index": 1}]},
])
def test_reject_invalid_spec(options):
    with pytest.raises(ValueError):
        build_packets(SessionSpec(**options))


def test_expert_edits_and_field_failures(path):
    packets, _ = encode(path, overrides=[{"index": 4, "ttl": 22, "window": 888}])
    assert packets[3][IP].ttl == 22 and packets[3][TCP].window == 888
    spec = SessionSpec(overrides=[{"index": 5, "ack": 17}], seed=7,
                       auto_content_length=False, response_headers="Content-Length: 88")
    write_pcap(path, build_packets(spec))
    report = validate_pcap(path, expected=spec)
    assert {(5, "tcp.ack"), (6, "http.content_length")} <= failures(report)
    assert report["packets"][4]["status"] == report["packets"][5]["status"] == "failed"
    assert "http.content" in report_markdown(report)
    assert failures(validate_pcap(path, expected=SessionSpec(seed=7))) >= {(5, "scenario.bytes")}


def test_malformed_arp_and_dns_have_serializable_failures(path):
    encode(path, protocol="arp")
    data = bytearray(path.read_bytes())
    data[40 + 14] = 99
    path.write_bytes(data)
    report = validate_pcap(path)
    assert (1, "arp.header") in failures(report)
    assert json.dumps(report)
    spec = SessionSpec(protocol="dns", overrides=[{"index": 2, "payload_hex": "00"}])
    write_pcap(path, build_packets(spec))
    assert (2, "dns.length") in failures(validate_pcap(path, expected=spec))
    spec = SessionSpec(protocol="icmp", request_body="a", overrides=[{"index": 2, "payload_hex": "62"}])
    write_pcap(path, build_packets(spec))
    assert (2, "icmp.echo.data") in failures(validate_pcap(path, expected=spec))


def test_classic_pcap_big_endian_nanoseconds(path):
    frame = bytes(build_packets(SessionSpec(protocol="udp", reply=False))[0])
    header = struct.pack(">IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
    record = struct.pack(">IIII", 0, 1, len(frame), len(frame)) + frame
    path.write_bytes(header + record)
    report = validate_pcap(path)
    assert report["passed"] and report["packets"][0]["time"] == 1e-9


def test_invalid_capture_never_succeeds_and_atomic_write(path):
    assert (None, "pcap.read") in failures(validate_pcap(path))
    path.write_bytes(b"")
    assert (None, "pcap.size") in failures(validate_pcap(path))
    packets, _ = encode(path)
    raw = path.read_bytes()
    with pytest.raises(ValueError):
        write_pcap(path, [])
    assert path.read_bytes() == raw and not list(path.parent.glob("*.tmp"))
    for location, value, field in [(0, 0, "pcap.magic"), (20, 147, "pcap.linktype"),
                                   (16, 10, "pcap.snaplen"), (28, 1_000_000, "record.timestamp_fraction")]:
        edited = bytearray(raw)
        struct.pack_into("<I", edited, location, value)
        path.write_bytes(edited)
        assert field in {name for _, name in failures(validate_pcap(path))}
    path.write_bytes(raw[:-1])
    assert (9, "record.available_bytes") in failures(validate_pcap(path))
    path.write_bytes(raw[:24])
    assert (None, "pcap.packet_count") in failures(validate_pcap(path))
    edited = bytearray(raw)
    edited[40 + 14 + 8] ^= 1
    edited[40 + 14 + 20 + 16] ^= 1
    path.write_bytes(edited)
    assert {(1, "ip.checksum"), (1, "tcp.checksum")} <= failures(validate_pcap(path))
    write_pcap(path, [*packets, packets[-1]])
    assert (10, "record.duplicate") in {(c["packet"], c["field"]) for c in validate_pcap(path)["checks"]}


def test_real_tshark_when_installed(path):
    if not pcap_validation.tshark_info()["available"]:
        pytest.skip("TShark is optional")
    packets, _ = encode(path)
    report = validate_pcap(path, use_tshark=True)
    result = report["tshark"]
    failures = [(item["packet"], item["field"], item["expected"], item["actual"])
                for item in report["checks"] if item["status"] == "failed"]
    assert report["passed"] and result["exit_code"] == 0, (
        result["version"], result["exit_code"], result.get("stderr"), failures[:6],
    )
    assert result["packet_count"] == len(packets) == 9
    assert {"TCP", "HTTP"} <= set(result["protocols"])
    assert result["args"][1:4] == ["-n", "-r", "-"] and str(path.parent) not in str(result["args"])


def test_tshark_adapter_respects_unavailable_and_parses_output(path, monkeypatch):
    monkeypatch.setattr(pcap_validation, "_tshark_path", lambda: None)
    _, rows = encode(path, protocol="udp")
    report = validate_pcap(path, use_tshark=True)
    assert report["passed"] and not report["tshark"]["available"]
    monkeypatch.setattr(pcap_validation, "_tshark_path", lambda: "test-tshark")

    def run(args, **kwargs):
        assert kwargs["timeout"] > 0 and not kwargs.get("shell")
        if "--version" in args:
            return CompletedProcess(args, 0, "test version\n", "")
        assert args[1:4] == ["-n", "-r", "-"]
        assert kwargs["input"] == path.read_bytes() and str(path) not in args
        output = []
        for row in rows:
            fields = {"frame.number": row["index"], "_ws.col.Protocol": "UDP", "ip.src": row["src"],
                      "ip.id": row["layers"]["IPv4"]["id"], "ip.ttl": row["layers"]["IPv4"]["ttl"],
                      "ip.dst": row["dst"], "udp.srcport": row["sport"], "udp.dstport": row["dport"],
                      "ip.checksum.status": 1, "udp.checksum.status": 1}
            output.append("\t".join(str(fields.get(f, "")) for f in FIELDS))
        return CompletedProcess(args, 0, "\n".join(output).encode(), b"test warning")

    monkeypatch.setattr(pcap_validation.subprocess, "run", run)
    result = validate_pcap(path, use_tshark=True)
    assert result["passed"] and result["tshark"]["version"] == "test version"
    assert result["tshark"]["protocols"] == ["UDP"]
    assert result["tshark"]["stderr"] == "test warning"
