"""Bounded HTTP/1.1 pipelining and local concurrency regression tests."""

from concurrent.futures import ThreadPoolExecutor

from scapy.layers.inet import TCP

from packet_engine import HttpExchange, SessionSpec, build_packets, write_pcap
from pcap_validation import validate_pcap


def test_http_pipelining_sends_requests_before_response_payloads(tmp_path):
    spec = SessionSpec(
        seed=91,
        start_time=100,
        mss=96,
        http_pipelining=True,
        exchanges=[
            HttpExchange(url="/two", response_status=201, response_body="second"),
            HttpExchange(url="/three", response_status=404, response_body="third"),
        ],
    )
    packets = build_packets(spec)
    payloads = [
        ("request" if packet[TCP].sport != 80 else "response", bytes(packet[TCP].payload))
        for packet in packets
        if TCP in packet and bytes(packet[TCP].payload)
    ]
    first_response = next(index for index, (direction, _) in enumerate(payloads) if direction == "response")
    assert [data.split(b" ", 2)[1] for direction, data in payloads[:first_response]] == [
        b"/", b"/two", b"/three"
    ]
    assert [data.split(b" ", 2)[1] for direction, data in payloads[first_response:]] == [] or all(
        data.startswith(b"HTTP/1.1 ") for direction, data in payloads[first_response:]
    )
    capture = tmp_path / "pipeline.pcap"
    write_pcap(capture, packets)
    report = validate_pcap(capture, expected=spec)
    assert report["passed"], [item for item in report["checks"] if item["status"] == "failed"]
    assert report["semantic_status"] == "passed"


def test_http_long_connection_bounded_local_concurrency(tmp_path):
    def run(index: int) -> tuple[int, bool, int]:
        spec = SessionSpec(
            seed=1000 + index,
            start_time=200 + index,
            mss=256,
            response_body="x" * 1200,
            exchanges=[
                HttpExchange(url=f"/round-{round_index}", response_body="y" * 300)
                for round_index in range(1, 8)
            ],
        )
        packets = build_packets(spec)
        capture = tmp_path / f"stress-{index}.pcap"
        write_pcap(capture, packets)
        report = validate_pcap(capture, expected=spec)
        return index, report["passed"], report["packet_count"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(run, range(8)))
    assert all(passed for _, passed, _ in results)
    assert all(packet_count > 40 for _, _, packet_count in results)
