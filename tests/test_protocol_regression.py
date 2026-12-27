"""Offline capture variants seen in normal host and application traffic."""

import gzip

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6, IPv6ExtHdrHopByHop
from scapy.layers.l2 import Ether

from packet_engine import SessionSpec, build_packets, write_pcap
from pcap_validation import validate_pcap


def _read(tmp_path, packets, *, expected=None):
    target = tmp_path / "trace.pcap"
    write_pcap(target, packets)
    report = validate_pcap(target, expected=expected)
    assert len(packets) == report["packet_count"]
    assert all(bytes.fromhex(row["hex"]) == bytes(packet) for row, packet in zip(report["packets"], packets))
    return report


def _issues(report, status="failed"):
    return {(c["packet"], c["field"]) for c in report["checks"] if c["status"] == status}


@pytest.mark.parametrize("offer,answer", [("S", "SA"), ("SEC", "SAE"), ("SEC", "SA")])
def test_handshake_final_ack_with_data_and_ecn(tmp_path, offer, answer):
    packets = build_packets(SessionSpec(seed=1, start_time=100))
    packets[0][TCP].flags = offer
    packets[1][TCP].flags = answer
    del packets[2]  # The GET now carries the third handshake ACK.
    result = _read(tmp_path, packets)
    assert result["status"] == "passed"
    assert result["packets"][2]["flags"] == "PA" and result["packets"][2]["protocol"] == "HTTP"
    assert result["packets"][2]["ack"] == (packets[1][TCP].seq + 1) % 2**32
    packets[2][TCP].ack += 1
    assert (3, "tcp.ack") in _issues(_read(tmp_path, packets))


def test_empty_push_ack_and_generated_ecn_are_still_strict(tmp_path):
    packets = build_packets(SessionSpec(seed=1, start_time=100))
    packets[2][TCP].flags = "PA"
    assert (3, "tcp.handshake") in _issues(_read(tmp_path, packets))
    spec = SessionSpec(seed=1, start_time=100, overrides=[{"index": 1, "flags": "SEC"}])
    assert (1, "tcp.handshake") in _issues(_read(tmp_path, build_packets(spec), expected=spec))


@pytest.mark.parametrize("index", [0, 1])
def test_handshake_retries_keep_raw_frames_and_check_ack(tmp_path, index):
    packets = build_packets(SessionSpec(seed=42, start_time=100))
    retry = packets[index].copy()
    retry[IP].id += 1
    packets.insert(index + 1, retry)
    report = _read(tmp_path, packets)
    assert report["status"] == "warning"
    assert (index + 2, "tcp.retransmission") in _issues(report, "warning")
    assert report["packets"][index + 1]["direction"] == ("s2c" if index else "c2s")
    assert report["packets"][4]["layers"]["HTTP"]["message"] == 1
    if index:
        retry[TCP].ack += 1
        assert (3, "tcp.ack") in _issues(_read(tmp_path, packets))


@pytest.mark.parametrize("original,insert", [(6, 7), (7, 8), (6, 8)])
def test_repeated_fin_does_not_consume_another_sequence_number(tmp_path, original, insert):
    spec = SessionSpec(seed=42, start_time=100, server_isn=0xffffffff - 44)
    packets = build_packets(spec)
    assert packets[7][TCP].seq == 0xffffffff and packets[8][TCP].ack == 0
    repeat = packets[original].copy()
    repeat.time = packets[insert].time
    repeat[IP].id += 1
    packets.insert(insert, repeat)
    result = _read(tmp_path, packets)
    assert result["status"] == "warning" and result["wire_status"] == "passed"
    assert (insert + 1, "tcp.retransmission") in _issues(result, "warning")
    assert result["packets"][-1]["ack"] == 0
    assert not _read(tmp_path, packets, expected=spec)["passed"]
    if original == 6 and insert == 8:
        # A freshly sent copy may also acknowledge the peer's FIN after wrap.
        repeat[TCP].ack = 0
        assert _read(tmp_path, packets)["status"] == "warning"
        repeat[TCP].ack = 1
        assert (9, "tcp.ack") in _issues(_read(tmp_path, packets))


@pytest.mark.parametrize("edit,field", [("early", "tcp.seq"), ("late", "tcp.seq"), ("ack", "tcp.ack"),
                                       ("old_ack", "tcp.ack"), ("missing_ack", "tcp.ack_flag"),
                                       ("extra", "tcp.close")])
def test_repeated_fin_does_not_hide_invalid_segments(tmp_path, edit, field):
    packets = build_packets(SessionSpec(seed=42, start_time=100))
    repeat = packets[6].copy()
    repeat.time = packets[8].time
    tcp = repeat[TCP]
    if edit == "early":
        tcp.seq -= 1
    elif edit == "late":
        tcp.seq += 1
    elif edit == "ack":
        tcp.ack += 2
    elif edit == "old_ack":
        tcp.ack -= 1
    elif edit == "missing_ack":
        tcp.flags = "F"
    elif edit == "extra":
        tcp.flags = "PA"
        tcp.seq += 1
        tcp.ack += 1
        repeat /= b"new data"
    packets.insert(8, repeat)
    result = _read(tmp_path, packets)
    assert not result["passed"] and (9, field) in _issues(result)


def test_fin_with_payload_must_retransmit_identical_bytes(tmp_path):
    packets = build_packets(SessionSpec(seed=42, start_time=100, protocol="tcp", response_body=""))
    packets[-3] /= b"end"
    packets[-2][TCP].ack += 3
    packets[-1][TCP].seq += 3
    repeat = packets[-3].copy()
    packets.insert(-2, repeat)
    result = _read(tmp_path, packets)
    assert result["passed"] and (len(packets) - 2, "tcp.retransmission") in _issues(result, "warning")
    repeat[TCP].payload.load = b"bad"
    assert (len(packets) - 2, "tcp.close") in _issues(_read(tmp_path, packets))


@pytest.mark.parametrize("encoding,adjust", [("gzip", 0), ("gzip", 1), ("identity", 0)])
def test_http_coded_body_checks_wire_length_before_text(tmp_path, encoding, adjust):
    body = gzip.compress("你好".encode(), mtime=0)
    headers = (f"Content-Encoding: {encoding}\r\nContent-Type: text/plain; charset=utf-8\r\n"
               f"Content-Length: {len(body) + adjust}")
    spec = SessionSpec(seed=1, start_time=100, response_headers=headers, auto_content_length=False,
                       response_body="x" * len(body))
    packets = build_packets(spec)
    packets[5][TCP].payload.load = bytes(packets[5][TCP].payload)[:-len(body)] + body
    report = _read(tmp_path, packets)
    assert report["wire_status"] == "passed"
    assert report["packets"][5]["layers"]["HTTP"]["body_bytes"] == len(body)
    if encoding == "identity":
        assert (6, "http.utf8") in _issues(report)
    elif adjust:
        assert (6, "http.content_length") in _issues(report)
    else:
        assert report["passed"] and report["semantic_status"] == "partial"
        assert (6, "http.utf8") in _issues(report, "skipped")
        assert any("内容编码" in message for message in report["scope_warnings"])


@pytest.mark.parametrize("reply", [b"echo", b"oops"])
def test_icmpv6_echo_after_hop_by_hop(tmp_path, reply):
    ether = ["02:00:00:00:00:01", "02:00:00:00:00:02"]
    ips = ["2001:db8::1", "2001:db8::2"]
    packets = []
    for side, kind in enumerate((ICMPv6EchoRequest, ICMPv6EchoReply)):
        packet = (Ether(src=ether[side], dst=ether[1 - side]) / IPv6(src=ips[side], dst=ips[1 - side])
                  / IPv6ExtHdrHopByHop() / kind(id=123, seq=4, data=reply if side else b"echo"))
        packet.time = 100 + side
        packets.append(packet)
    result = _read(tmp_path, packets)
    assert [row["protocol"] for row in result["packets"]] == ["ICMP", "ICMP"]
    for n, row in enumerate(result["packets"]):
        icmp = row["layers"]["ICMP"]
        assert row["layers"]["IPv6"]["next_header"] == 58
        assert (icmp["type"], icmp["code"], icmp["id"], icmp["seq"]) == (128 + n, 0, 123, 4)
        assert row["payload_length"] == 4
    assert (2, "icmp.echo.data") in _issues(result, "passed" if reply == b"echo" else "failed")
    assert result["passed"] == (reply == b"echo")
