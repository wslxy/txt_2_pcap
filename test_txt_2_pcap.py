import csv
import random

import pytest

scapy = pytest.importorskip("scapy.all")
from scapy.all import IP, TCP, rdpcap

from txt_2_pcap import (
    NetworkConfig,
    build_http_layer,
    csv_to_pcap,
    generate_tcp_stream,
    parse_host,
)


def test_build_http_layer_preserves_body_whitespace():
    assert build_http_layer("HTTP/1.1 200 OK\r\nX-Test: yes", "  body\n") == b"HTTP/1.1 200 OK\r\nX-Test: yes\r\n\r\n  body\n"


@pytest.mark.parametrize(
    ("value", "expected"),
    [("example.test", ("example.test", 80)), ("example.test:8443", ("example.test", 8443)), ("[2001:db8::10]:443", ("2001:db8::10", 443))],
)
def test_parse_host(value, expected):
    assert parse_host(f"GET / HTTP/1.1\nHost: {value}") == expected


def test_generate_tcp_stream_has_consistent_sequence_numbers():
    packets = generate_tcp_stream("GET / HTTP/1.1\nHost: 203.0.113.10", "", "HTTP/1.1 200 OK", "ok", rng=random.Random(1), timestamp=100.0)
    assert len(packets) == 9
    assert packets[3][TCP].seq + len(bytes(packets[3][TCP].payload)) == packets[4][TCP].ack
    assert packets[5][TCP].seq + len(bytes(packets[5][TCP].payload)) == packets[6][TCP].ack
    assert packets[0][IP].src == "192.168.1.100"
    assert [float(packet.time) for packet in packets] == [100.0 + i * 0.1 for i in range(9)]


def test_csv_to_pcap_reports_and_skips_bad_rows(tmp_path, capsys):
    source = tmp_path / "input.csv"
    output = tmp_path / "nested" / "output.pcap"
    with source.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["request", "request body", "response", "response body"])
        writer.writerow(["GET / HTTP/1.1\nHost: 203.0.113.10", "", "HTTP/1.1 200 OK", "ok"])
        writer.writerow(["malformed"])
    assert csv_to_pcap(source, output, seed=3, start_time=10, skip_errors=True) == 1
    assert len(rdpcap(str(output))) == 9
    assert "CSV line 3" in capsys.readouterr().err


def test_network_config_rejects_invalid_values():
    with pytest.raises(ValueError, match="ttl"):
        NetworkConfig(ttl=0).validate()


def test_cli_skip_wire_errors_and_keep_existing_output_on_failure(tmp_path, capsys):
    source = tmp_path / "records.csv"
    output = tmp_path / "result.pcap"
    output.write_bytes(b"previous result")
    with source.open("w", encoding="gb18030", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["请求头", "请求体", "响应头", "响应体"])
        for length in (3, 6):
            writer.writerow(["GET / HTTP/1.1\nHost: example.test:8080", "",
                             f"HTTP/1.1 200 OK\nContent-Length: {length}", "你好"])
    network = NetworkConfig(server_ip="203.0.113.19")
    with pytest.raises(ValueError, match="http.content_length"):
        csv_to_pcap(source, output, config=network)
    assert output.read_bytes() == b"previous result"
    assert csv_to_pcap(source, output, config=network, skip_errors=True) == 1
    assert "CSV line 2" in capsys.readouterr().err
    packets = rdpcap(str(output))
    assert len(packets) == 9 and packets[0][IP].dst == "203.0.113.19"
    assert packets[0][TCP].dport == 8080 and b"Host: example.test:8080" in bytes(packets[3])
    assert bytes(packets[5][TCP].payload).endswith("你好".encode())
    assert not list(tmp_path.glob(".txt2pcap-*"))


def test_empty_csv_and_same_path_are_safe(tmp_path):
    source = tmp_path / "empty.csv"
    source.write_bytes(b"a,b,c,d\n")
    target = tmp_path / "capture.pcap"
    with pytest.raises(ValueError, match="no valid"):
        csv_to_pcap(source, target)
    assert not target.exists()
    with pytest.raises(ValueError, match="different files"):
        csv_to_pcap(source, source)
    assert source.read_bytes() == b"a,b,c,d\n"
