"""Round-trip RFC 6455 upgrades and frames through actual offline TCP captures."""

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from packet_engine import write_pcap
from pcap_validation import validate_pcap


# RFC 6455 section 1.3 example, independent of the validator's calculation.
KEY = b"dGhlIHNhbXBsZSBub25jZQ=="
ACCEPT = b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
REQUEST = (
    b"GET /chat HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\n"
    b"Connection: keep-alive, Upgrade\r\nSec-WebSocket-Key: " + KEY + b"\r\nSec-WebSocket-Version: 13\r\n\r\n"
)
RESPONSE = (
    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
    b"Sec-WebSocket-Accept: " + ACCEPT + b"\r\n\r\n"
)


def _capture(tmp_path, *, request=REQUEST, response=RESPONSE, frames=()):
    """Each tuple is one TCP payload (server direction, bytes). Cross 32-bit sequence wrap."""
    packets = []
    seq = [0xffffffc0, 0xffffffb0]
    ips = ["192.0.2.10", "203.0.113.10"]
    macs = ["02:00:00:00:00:01", "02:00:00:00:00:02"]
    ports = [45000, 80]

    def send(server, flags, payload=b""):
        packet = (Ether(src=macs[server], dst=macs[not server])
                  / IP(src=ips[server], dst=ips[not server], id=len(packets))
                  / TCP(sport=ports[server], dport=ports[not server], flags=flags,
                        seq=seq[server], ack=seq[not server] if "A" in flags else 0))
        if payload:
            packet = packet / Raw(payload)
        seq[server] = (seq[server] + len(payload) + int("S" in flags or "F" in flags)) % (2**32)
        packet.time = 100 + 0.01 * len(packets)
        packets.append(packet)

    send(False, "S")
    send(True, "SA")
    send(False, "A")
    send(False, "PA", request)
    send(True, "PA", response)
    for server, payload in frames:
        send(server, "PA", payload)
    send(False, "FA")
    send(True, "FA")
    send(False, "A")
    target = tmp_path / "ws.pcap"
    write_pcap(target, packets)
    report = validate_pcap(target)
    assert report["wire_status"] == "passed", [c for c in report["checks"] if c["status"] == "failed"]
    return report


def _check(report, field, status, number):
    match = [c for c in report["checks"] if c["field"] == "websocket." + field and c["status"] == status]
    assert match and match[0]["packet"] == number, match
    if status == "failed":
        assert not report["passed"] and report["packets"][number - 1]["status"] == "failed"


@pytest.mark.parametrize("actual", [b"", ACCEPT.swapcase(), b"A" * 27 + b"=", ACCEPT + b"\r\nSec-WebSocket-Accept: " + ACCEPT])
def test_accept_requires_exact_match(tmp_path, actual):
    report = _capture(tmp_path, response=RESPONSE.replace(ACCEPT, actual))
    _check(report, "accept", "failed", 5)


@pytest.mark.parametrize("key", [KEY + b"\xff", b"\xff" + KEY[1:], b"\xa0" + KEY, b"aaaa", KEY + b"\r\nSec-WebSocket-Key: " + KEY])
def test_invalid_websocket_key(tmp_path, key):
    report = _capture(tmp_path, request=REQUEST.replace(KEY, key))
    _check(report, "key", "failed", 4)


def test_upgrade_header_case_and_repeated_connection_tokens(tmp_path):
    request = REQUEST.replace(b"Sec-WebSocket-Key", b"sEC-wEbSoCkEt-kEy").replace(
        b"keep-alive, Upgrade", b"uPgRaDe\r\nConnection: keep-alive")
    response = RESPONSE.replace(b"Switching Protocols", b"OK").replace(b"websocket", b"WebSocket")
    report = _capture(tmp_path, request=request, response=response, frames=[(True, b"\x81\x02ok")])
    assert report["passed"] and report["semantic_status"] == "passed"
    _check(report, "accept", "passed", 5)
    assert report["packets"][5]["layers"]["WebSocket"]["opcode"] == 1
    assert "WebSocket" not in report["packets"][4]["layers"]


@pytest.mark.parametrize("server", [False, True])
def test_upgrade_cannot_be_a_substring(tmp_path, server):
    if server:
        report = _capture(tmp_path, response=RESPONSE.replace(b"Connection: Upgrade", b"Connection: Upgraded"))
    else:
        report = _capture(tmp_path, request=REQUEST.replace(b", Upgrade", b", Not-Upgrade"))
    _check(report, "upgrade", "failed", 5 if server else 4)


@pytest.mark.parametrize("frame,rule", [
    (b"\x81", "frame"), (b"\x81\x7e\x01", "length"), (b"\x81\x7f" + b"\0" * 7, "length"),
    (b"\x81\x7e\x00\x01a", "length"), (b"\x81\x03a", "frame"), (b"\xc1\x00", "rsv"),
    (b"\x89\x80abcd", "mask"), (b"\x80\x00", "continuation"), (b"\x09\x00", "control"),
])
def test_frame_error_uses_actual_packet_after_handshake(tmp_path, frame, rule):
    report = _capture(tmp_path, frames=[(True, b"\x82\x01x"), (True, frame)])
    _check(report, rule, "failed", 7)
    assert report["packets"][5]["layers"]["WebSocket"]["frame_index"] == 1


def test_fragmented_text_survives_control_frames_and_tcp_splits(tmp_path):
    frames = [(True, b"\x01\x01\xe4"), (True, b"\x89\x00\x80"), (True, b"\x02\xb8\xad")]
    report = _capture(tmp_path, frames=frames)
    assert report["passed"] and report["semantic_status"] == "passed"
    assert [f["opcode"] for f in report["packets"][6]["layers"]["WebSocket"]["frames"]] == [9, 0]
    bad = _capture(tmp_path, frames=[(True, b"\x01\x01A"), (True, b"\x80\x01\x80")])
    _check(bad, "text_utf8", "failed", 7)


def test_negotiated_extension_is_partial_and_cannot_hide_a_bad_mask(tmp_path):
    extra = b"Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n"
    headers = {"request": REQUEST[:-2] + extra, "response": RESPONSE[:-2] + extra}
    report = _capture(tmp_path, **headers, frames=[(True, b"\xc1\x03\xf2\xc8\x04")])
    assert report["passed"] and report["semantic_status"] == "partial"
    _check(report, "extensions", "skipped", 5)
    bad = _capture(tmp_path, **headers, frames=[(True, b"\xc1\x80abcd")])
    _check(bad, "mask", "failed", 6)


def test_rejected_upgrade_stays_http(tmp_path):
    report = _capture(tmp_path, response=b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
    assert report["passed"] and report["packets"][4]["protocol"] == "HTTP"
    assert not any(c["field"].startswith("websocket.") for c in report["checks"])


def test_extended_length_spanning_segments_and_masked_utf8(tmp_path):
    # The client sends U+4E2D split between two independently masked frames.
    frames = [(False, b"\x01\x81abcd\x85"), (False, b"\x80\x82efgh\xdd\xcb"),
              (True, b"\x82\x7e\x00"), (True, b"\x7e" + b"x" * 126)]
    report = _capture(tmp_path, frames=frames)
    assert report["passed"] and report["semantic_status"] == "passed"
    assert report["packets"][7]["layers"]["WebSocket"]["payload_length"] == 126


def test_handshake_only_does_not_claim_frame_checks(tmp_path):
    report = _capture(tmp_path)
    assert report["passed"] and not any(c["field"] == "websocket.frames" for c in report["checks"])


def test_offer_alone_does_not_enable_extension_or_disable_text_validation(tmp_path):
    request = REQUEST[:-2] + b"Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n"
    report = _capture(tmp_path, request=request, frames=[(True, b"\x81\x01\xff")])
    _check(report, "text_utf8", "failed", 6)


def test_other_versions_and_unfinished_fragment_are_partial(tmp_path):
    legacy = _capture(tmp_path, request=REQUEST.replace(b"Version: 13", b"Version: 8"))
    assert legacy["passed"] and legacy["semantic_status"] == "partial"
    _check(legacy, "version", "skipped", 4)
    partial = _capture(tmp_path, frames=[(True, b"\x01\x01\xe4")])
    assert partial["passed"] and partial["semantic_status"] == "partial"
    _check(partial, "fragmentation", "skipped", 6)
