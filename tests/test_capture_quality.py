"""Measure the serialized PCAP instead of comparing only with another generator run."""
import hashlib
import io
import struct
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.utils import checksum, rdpcap

from backend.app.main import create_app
from backend.app.services.batch_input import BatchJob, prepare
from backend.app.store import Store
from capture_formats import classic_bytes
from packet_engine import SessionSpec, build_packets, write_pcap
from pcap_validation import report_markdown, validate_pcap
from txt_2_pcap import main


CSV = Path(__file__).resolve().parents[1] / "examples/http.csv"


def capture(tmp_path, **kwargs):
    spec = SessionSpec(seed=42, start_time=100, **kwargs)
    target = tmp_path / "session.pcap"
    write_pcap(target, build_packets(spec))
    report = validate_pcap(target, expected=spec)
    assert report["passed"], [item for item in report["checks"] if item["status"] == "failed"]
    return rdpcap(str(target)), report, target


def test_cli_profiles_reproducibility_and_non_overlapping_rows(tmp_path):
    out = tmp_path / "result.pcap"
    args = [str(CSV), str(out), "--seed", "42", "--start-time", "1700000000"]
    assert main(args) == 0
    baseline = out.read_bytes()
    assert hashlib.sha256(baseline).hexdigest() == "6c5e2abbc206804bc13e854c4bdd113585b11326add94afd5af182c6b984fdaa"
    args += ["--profile", "lan", "--rtt-ms", "80", "--server-delay-ms", "200", "--interval", "0.0001",
             "--separate-fin-acks"]
    assert main(args) == 0
    data = out.read_bytes()
    packets = rdpcap(io.BytesIO(data))
    stamps = [int(p.time * 1_000_000) for p in packets]
    assert len(stamps) == 22 and stamps == sorted(set(stamps))
    assert stamps[11] - stamps[10] == 100 and stamps[1] - stamps[0] == 80_000
    assert [p[TCP].seq for p in packets if p[TCP].flags.S] == [
        p[TCP].seq for p in rdpcap(io.BytesIO(baseline)) if p[TCP].flags.S
    ]
    assert main(args) == 0 and out.read_bytes() == data
    with pytest.raises(SystemExit):
        main(args + ["--rtt-ms", "0"])
    assert out.read_bytes() == data


def test_profile_conversation_and_measured_summary(tmp_path):
    packets, report, path = capture(tmp_path, capture_profile="lan", separate_fin_acks=True,
                                    host="example.test", response_body="Hello, world!")
    assert [str(p[TCP].flags) for p in packets] == ["S", "SA", "A", "PA", "A", "PA", "A", "FA", "A", "FA", "A"]
    assert bytes(packets[3][TCP].payload) == b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"
    assert bytes(packets[5][TCP].payload) == b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, world!"
    for p in packets[:2]:
        assert dict(p[TCP].options)["MSS"] == 1460 and "SAckOK" in dict(p[TCP].options)
        ids = [q[IP].id for q in packets if q[IP].src == p[IP].src]
        assert all((b - a) % 65536 == 1 for a, b in zip(ids, ids[1:]))
    for p in packets:
        ip = bytes(p[IP])
        assert checksum(ip[:20]) == 0
        assert checksum(ip[12:20] + struct.pack("!BBH", 0, 6, len(ip) - 20) + ip[20:]) == 0
    gaps = [int(1_000_000 * (b.time - a.time)) for a, b in zip(packets, packets[1:])]
    assert gaps[0] == gaps[3] == 2000 and 5000 <= gaps[4] < 5200
    details = report["capture_summary"]
    assert details["ipv4_id_unique"] == 11 and details["tcp_mss"] == [1460]
    assert min(gaps) == details["interval_us"]["min"] < max(gaps) == details["interval_us"]["max"]
    assert details["duration_ms"] == sum(gaps) / 1000 and details["source"] == "synthetic"
    assert "局域网模拟" in report_markdown(report)
    uploaded = validate_pcap(path)["capture_summary"]
    assert uploaded["source"] == "unknown" and uploaded["profile"] is None
    assert uploaded["interval_us"] == details["interval_us"]


@pytest.mark.parametrize("profile", ["lan", "fixed"])
@pytest.mark.parametrize("window", [128, 250, 512])
def test_http_pipeline_never_exceeds_peer_window(tmp_path, profile, window):
    packets, report, _ = capture(tmp_path, capture_profile=profile, window=window, http_pipelining=True,
                                  server_isn=0xFFFFFFF0, response_body="a" * 80,
                                  exchanges=[{"response_body": "b" * 80}, {"response_body": "c" * 80}])
    unacked = 0
    for p in packets:
        if p[TCP].sport == 80:
            unacked += len(bytes(p[TCP].payload))
            assert unacked <= window
        elif p[TCP].flags.A:
            unacked = 0
    assert len(packets) == {128: 17, 250: 16, 512: 15}[window]
    assert sum(p["protocol"] == "HTTP" for p in report["packets"]) == 6


def test_tcp_timestamp_follows_expert_override_and_old_archive_roundtrips(tmp_path):
    options = dict(tcp_timestamp=True, overrides=[{"index": 4, "time": 100.35}])
    packets, report, path = capture(tmp_path, **options)
    assert dict(packets[3][TCP].options)["Timestamp"] == (351, 101)
    assert dict(packets[4][TCP].options)["Timestamp"] == (401, 351)
    assert report["packets"][4]["layers"]["TCP"]["tsecr"] == 351
    old = {**options, "seed": 42, "start_time": 100}
    legacy = SessionSpec.from_snapshot(old)
    assert "tcp_clock" not in old
    write_pcap(path, build_packets(legacy))
    assert validate_pcap(path, expected=legacy)["passed"]
    assert dict(rdpcap(str(path))[3][TCP].options)["Timestamp"] == (301, 101)
    failed = validate_pcap(path, expected=SessionSpec(**old))
    assert any(c["field"] == "scenario.tcp.tsval" and c["status"] == "failed" for c in failed["checks"])
    # The old echo was internally consistent. Corrupt just the echo in a new capture.
    packets[4][TCP].options = [("Timestamp", (401, 301))]
    del packets[4][TCP].chksum
    write_pcap(path, packets)
    failed = validate_pcap(path, expected=SessionSpec(**old))
    assert any(c["field"] == "scenario.tcp.tsecr" and c["status"] == "failed" for c in failed["checks"])


@pytest.mark.parametrize("ipv6,mss", [(False, 1460), (True, 1440)])
def test_lan_mss_and_full_packets_respect_ethernet_mtu(tmp_path, ipv6, mss):
    addresses = {"client_ip": "2001:db8::1", "server_ip": "2001:db8::2"} if ipv6 else {}
    packets, report, _ = capture(tmp_path, **addresses, capture_profile="lan", tcp_timestamp=True,
                                  mss=60000, vlan=78, response_body="x" * 7000)
    assert report["capture_summary"]["tcp_mss"] == [mss]
    assert max(len(bytes(p[IPv6 if ipv6 else IP])) for p in packets) == 1500
    assert max(len(bytes(p[TCP].payload)) for p in packets) == mss - 12
    assert report["capture_summary"]["over_mtu_packets"] == 0


@pytest.mark.parametrize("protocol,expected", [("arp", 3), ("icmp", 3), ("dns", 7), ("udp", 7)])
def test_lan_datagrams_separate_application_delay(tmp_path, protocol, expected):
    _, report, _ = capture(tmp_path, protocol=protocol, capture_profile="lan", rtt_ms=3, server_delay_ms=4)
    assert report["capture_summary"]["duration_ms"] == expected


def test_observations_do_not_change_validation_result(tmp_path):
    _, report, _ = capture(tmp_path, interval=0)
    assert report["capture_summary"]["duration_ms"] == 0
    assert report["capture_summary"]["ipv4_id_unique"] == 1
    assert report["counts"]["warning"] == 0
    _, big, _ = capture(tmp_path, protocol="udp", request_body="x" * 1500, reply=False)
    assert big["capture_summary"]["over_mtu_packets"] == 1
    assert big["capture_summary"]["interval_us"] is None
    assert validate_pcap(tmp_path / "missing")["capture_summary"]["duration_ms"] is None


def test_project_template_and_legacy_interval_precedence(tmp_path):
    with TestClient(create_app(tmp_path)) as api:
        request = {"template_id": "http-get", "scenario": {"seed": 42, "start_time": 100}}
        task = api.post("/api/generate", json=request).json()
        assert task["input_snapshot"]["capture_profile"] == "lan"
        assert api.get(task["downloads"]["report"]).json()["capture_summary"]["source"] == "synthetic"
        data = api.get(task["downloads"]["pcap"]).content
        uploaded = api.post("/api/validate", files={"file": ("copy.pcap", data)}).json()
        assert uploaded["report"]["capture_summary"]["source"] == "unknown"
        assert api.get(uploaded["downloads"]["pcap"]).content == data
        request["scenario"]["interval"] = 0
        preview = api.post("/api/preview", json=request).json()
        assert preview["scenario"]["capture_profile"] == "fixed"
        assert preview["report"]["capture_summary"]["duration_ms"] == 0
        for bad in [{"rtt_ms": 0}, {"server_delay_ms": -1}, {"capture_profile": "bad"}]:
            assert api.post("/api/preview", json={"scenario": bad}).status_code == 422
    rows = prepare(BatchJob(format="csv", template_id="http-get", source="interval,capture_profile\n0,\n,lan"),
                   Store(tmp_path))
    assert [row.scenario.capture_profile for row in rows] == ["fixed", "lan"]
    assert rows[0].scenario.interval == 0


def test_pcapng_ns_gaps_and_conversion_rounding(tmp_path):
    raw = bytes(build_packets(SessionSpec(protocol="udp", reply=False))[0])
    section = struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    interface = struct.pack("<IIHHIHHB3xII", 1, 32, 1, 0, 65535, 9, 1, 9, 0, 32)
    data = raw.ljust((len(raw) + 3) & ~3, b"\0")
    size = 32 + len(data)

    def block(nanoseconds):
        ticks = 1_700_000_000 * 10**9 + nanoseconds
        return struct.pack("<7I", 6, size, 0, ticks >> 32, ticks & 0xFFFFFFFF, len(raw), len(raw)) + data + struct.pack("<I", size)

    file = tmp_path / "nano.pcapng"
    file.write_bytes(section + interface + block(499) + block(501))
    result = validate_pcap(file)
    assert result["passed"] and result["capture_summary"]["duration_ms"] == 0.000002
    assert result["packets"][1]["relative_time"] == 2e-9
    assert result["packets"][1]["timestamp_ns"] == "1700000000000000501"
    converted = rdpcap(io.BytesIO(classic_bytes(file)))
    assert int((converted[1].time - converted[0].time) * 1_000_000) == 1
    file.write_bytes(section + interface + block(501) + block(499))
    result = validate_pcap(file)
    assert not result["passed"] and result["capture_summary"]["duration_ms"] is None
