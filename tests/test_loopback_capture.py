"""Read independent, offline NULL/LOOP fixtures without synthesising Ethernet bytes."""

import struct

import pytest
from scapy.layers.inet import IP, TCP, UDP, fragment
from scapy.layers.inet6 import IPv6, IPv6ExtHdrHopByHop

from packet_engine import SessionSpec
from pcap_validation import validate_pcap


def _classic(path, frames, *, link=0, order="<", nanos=True):
    magic = 0xA1B23C4D if nanos else 0xA1B2C3D4
    with path.open("wb") as target:
        target.write(struct.pack(order + "IHHIIII", magic, 2, 4, 0, 0, 262144, link))
        for index, frame in enumerate(frames):
            target.write(struct.pack(order + "IIII", 1_730_000_000, 43 + index, len(frame), len(frame)))
            target.write(frame)


def _http_frames(family, prefix):
    request = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"
    reply = b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, world!"
    ports = (51047, 51046)
    seqs = [1000, 2000]
    steps = [
        (0, "S", b""), (1, "SA", b""), (0, "A", b""), (0, "PA", request),
        (1, "A", b""), (1, "PA", reply), (0, "A", b""), (0, "FA", b""),
        (1, "A", b""), (1, "FA", b""), (0, "A", b""),
    ]
    for index, (src, flags, data) in enumerate(steps, 1):
        if family == 2:
            ip = IP(src="127.0.0.1", dst="127.0.0.1", ttl=128, id=index, flags="DF")
        else:
            ip = IPv6(src="::1", dst="::1", hlim=128)
        tcp = TCP(sport=ports[src], dport=ports[1 - src], flags=flags,
                  seq=seqs[src], ack=seqs[1 - src] if "A" in flags else 0)
        seqs[src] += len(data) + int("S" in flags or "F" in flags)
        yield prefix + bytes(ip / tcp / data)


@pytest.mark.parametrize("order,link,family_order", [("<", 0, "<"), (">", 0, ">"), ("<", 108, ">"), (">", 108, ">")])
@pytest.mark.parametrize("family", [2, 24, 28, 30])
def test_loopback_http_raw_bytes_direction_and_nanoseconds(tmp_path, order, link, family_order, family):
    path = tmp_path / "sample.pcap"
    frames = list(_http_frames(family, struct.pack(family_order + "I", family)))
    _classic(path, frames, link=link, order=order)
    report = validate_pcap(path)
    assert report["status"] == report["wire_status"] == report["semantic_status"] == "passed"
    assert report["packet_count"] == len(frames) == 11
    assert all(not c["field"].startswith("ether.") for c in report["checks"])
    rows = report["packets"]
    for index, (raw, row) in enumerate(zip(frames, rows)):
        assert row["layers"]["Loopback"] == {
            "linktype": link, "family": family, "header_length": 4,
            "byte_order": "little" if family_order == "<" else "big",
        }
        assert {"Ethernet", "VLAN"}.isdisjoint(row["layers"])
        assert row["src"] == row["dst"] == ("127.0.0.1" if family == 2 else "::1")
        assert row["direction"] == ("c2s" if row["sport"] == 51047 else "s2c")
        assert row["relative_time"] == index / 1e9
        assert row["length"] == len(raw) and bytes.fromhex(row["hex"]) == raw
        assert len(row["ascii"]) == len(raw)
    assert (rows[3]["sport"], rows[3]["dport"], rows[3]["flags"]) == (51047, 51046, "PA")
    assert (rows[3]["seq"], rows[3]["ack"], rows[3]["payload_length"]) == (1001, 2001, 38)
    assert (rows[5]["seq"], rows[5]["ack"], rows[5]["payload_length"]) == (2001, 1039, 52)
    assert rows[3]["layers"]["HTTP"]["host"] == "example.test"
    assert rows[5]["layers"]["HTTP"]["body_bytes"] == 13
    assert rows[5]["layers"]["HTTP"]["status_code"] == 200


@pytest.mark.parametrize("family", [24, 28, 30])
def test_ipv6_extension_chain_starts_after_family(tmp_path, family):
    path = tmp_path / "ipv6.pcap"
    ip = IPv6(src="::1", dst="::1") / IPv6ExtHdrHopByHop() / UDP(sport=13000, dport=9100) / b"hello"
    raw = struct.pack("!I", family) + bytes(ip)
    _classic(path, [raw], link=108)
    report = validate_pcap(path)
    assert report["passed"] and report["semantic_status"] == "passed"
    row = report["packets"][0]
    assert row["layers"]["IPv6"]["header_length"] == 48
    assert row["layers"]["IPv6"]["extensions"][0]["type"] == "Hop-by-Hop"
    assert (row["sport"], row["dport"], row["payload_length"]) == (13000, 9100, 5)
    assert any(c["field"] == "udp.checksum" and c["status"] == "passed" for c in report["checks"])


def test_loopback_fragment_reassembly_keeps_original_frame(tmp_path):
    path = tmp_path / "fragments.pcap"
    ip = IP(src="127.0.0.1", dst="127.0.0.1") / UDP(sport=19000, dport=9000) / (b"hello" * 10)
    frames = [struct.pack("<I", 2) + bytes(p) for p in reversed(fragment(ip, fragsize=16))]
    _classic(path, frames, nanos=False)
    report = validate_pcap(path)
    assert report["passed"] and report["semantic_status"] == "passed"
    row = report["packets"][-1]
    assert row["relative_time"] == (len(frames) - 1) / 1e6
    assert row["payload_length"] == 50 and row["layers"]["Fragment"]["reassembled_bytes"] == 58
    assert bytes.fromhex(row["hex"]) == frames[-1] and "Ethernet" not in row["layers"]
    assert any(c["field"] == "udp.checksum" and c["status"] == "passed" for c in report["checks"])


@pytest.mark.parametrize("link,prefix,mode,field", [
    (0, b"\x02\0\0", "absent", "record.captured_length"),
    (0, b"\x02\0\0\0", "absent", "ip.available"),
    (0, b"\x02\0\0\0", "truncated", "ip.available"),
    (0, b"\x7f\0\0\0", "v4", "record.loopback_family"),
    (0, b"\0\0\0\x02", "v4", "record.loopback_family"),
    (108, b"\x02\0\0\0", "v4", "record.loopback_family"),
    (108, b"\0\0\0\x02", "v6", "record.loopback_version"),
    (0, b"\x18\0\0\0", "v4", "record.loopback_version"),
    (0, b"\x17\0\0\0", "v6", "record.loopback_family"),
    (108, b"\0\0\0\x0a", "v6", "record.loopback_family"),
    (0, b"\x02\0\0\0", "padded", "ip.total_length"),
])
def test_malformed_loopback_is_rejected(tmp_path, link, prefix, mode, field):
    path = tmp_path / "bad.pcap"
    ip = bytes(IP(src="127.0.0.1", dst="127.0.0.1") / UDP(sport=1234, dport=1235) / bytes(12))
    options = {"absent": b"", "truncated": ip[:19], "v4": ip, "padded": ip.ljust(56, b"\0"),
               "v6": bytes(IPv6(src="::1", dst="::1") / UDP(sport=1234, dport=1235))}
    _classic(path, [prefix + options[mode]], link=link)
    report = validate_pcap(path)
    assert not report["passed"] and report["wire_status"] == "failed"
    assert (1, field) in {(c["packet"], c["field"]) for c in report["checks"] if c["status"] == "failed"}


def test_ethernet_generation_expectations_do_not_accept_loopback(tmp_path):
    path = tmp_path / "sample.pcap"
    _classic(path, _http_frames(2, struct.pack("<I", 2)))
    report = validate_pcap(path, expected=SessionSpec(seed=1))
    assert not report["passed"]
    assert any(c["field"] == "scenario.linktype" and c["status"] == "failed" for c in report["checks"])


def test_pcapng_is_still_limited_to_ethernet(tmp_path):
    path = tmp_path / "loop.pcapng"
    section = struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    interface = struct.pack("<IIHHII", 1, 20, 0, 0, 65535, 20)
    frame = next(_http_frames(2, struct.pack("<I", 2)))
    simple = struct.pack("<III", 3, 16 + len(frame), len(frame)) + frame + struct.pack("<I", 16 + len(frame))
    path.write_bytes(section + interface + simple)
    report = validate_pcap(path)
    assert not report["passed"] and report["format"] == "pcapng"
    assert any(c["field"] == "pcapng.block" and "Ethernet" in c["actual"] for c in report["checks"])
