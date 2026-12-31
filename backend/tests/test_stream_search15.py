"""Whole-stream searches are literal, bounded and pinned to the reviewed capture."""
from __future__ import annotations

import hashlib
import io

import pytest
from fastapi.testclient import TestClient
from scapy.layers.inet import IP, TCP, UDP, fragment
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import rdpcap

from backend.app.main import create_app
from backend.app.services.analysis import PAGE_SIZE, SEARCH_LIMIT
from packet_engine import SessionSpec, build_packets, write_pcap


@pytest.fixture
def api(tmp_path):
    with TestClient(create_app(tmp_path / "studio")) as client:
        yield client


def generate(api, **spec):
    response = api.post("/api/generate", json={"scenario": {
        "protocol": "tcp", "seed": 7, "start_time": 100, **spec,
    }})
    assert response.status_code == 200
    task = response.json()
    assert task["status"] == "success"
    return task["id"]


def upload(api, path, packets):
    write_pcap(path, packets)
    return api.post("/api/validate", files={"file": (path.name, path.read_bytes())}).json()["id"]


def select(api, key):
    capture = api.get("/api/analysis", params={"left": key}).json()["left"]
    return {"task_id": key, "flow": 1, "sha256": capture["sha256"]}


def search(api, source, query, **settings):
    response = api.post("/api/analysis/search", json={**source, "query": query, **settings})
    assert response.status_code == 200, response.text[:180]
    assert "no-store" in response.headers["cache-control"]
    return response.json()


def test_utf8_spans_pages_and_tcp_segments_with_sequence_wrap(api):
    marker = "跨页🌻"
    body = "a" * (PAGE_SIZE - 1) + marker + "abc" + marker
    task = generate(api, request_body=body, response_body=marker, mss=1024, client_isn=2**32 - 46)
    source = select(api, task)
    before = api.get("/api/tasks").json()
    result = search(api, source, marker)
    assert result["stream_bytes"] == len((body + marker).encode())
    first, second, third = result["matches"]
    assert [item["direction"] for item in (first, second, third)] == ["c2s", "c2s", "s2c"]
    assert (first["page"], first["end_page"], first["offset"]) == (1, 2, PAGE_SIZE - 1)
    assert first["end"] - first["offset"] == len(marker.encode())
    assert first["packet"] < first["end_packet"]
    assert (second["page"], second["end_page"]) == (2, 2)
    assert third["offset"] == 0
    assert search(api, source, marker.encode().hex(" "), mode="hex", direction="s2c")["matches"] == [third]
    assert search(api, source, marker.encode().hex(), mode="hex", direction="c2s")["matches"] == [first, second]
    start = api.get(f"/api/tasks/{task}/packets/{first['packet']}").json()
    end = api.get(f"/api/tasks/{task}/packets/{first['end_packet']}").json()
    assert bytes.fromhex(start["hex"]).endswith(marker.encode()[:1])
    assert bytes.fromhex(end["hex"]).endswith(body.encode()[PAGE_SIZE:])
    assert before == api.get("/api/tasks").json() and not api.app.state.store.downloads


def test_udp_does_not_join_match_across_datagrams(api, tmp_path):
    spec = SessionSpec(seed=42, start_time=100, protocol="udp", request_body="before", response_body="xyz")
    packets = build_packets(spec) + build_packets(spec.model_copy(update={"start_time": 101, "request_body": "after"}))
    source = select(api, upload(api, tmp_path / "udp.pcap", packets))
    assert not search(api, source, "beforeafter")["matches"]
    assert not search(api, source, "zx")["matches"]
    after, = search(api, source, "after")["matches"]
    assert after["packet"] == after["end_packet"] == 3
    assert after["offset"] == 6


def test_gaps_are_unavailable_and_exact_retransmissions_not_counted_twice(api, tmp_path):
    spec = SessionSpec(protocol="tcp", seed=2, start_time=100, mss=64,
                       request_body="A" * 64 + "B" * 64 + "C" * 64, response_body="ok")
    packets = build_packets(spec)
    a, b, c = [i for i, p in enumerate(packets) if len(bytes(p[TCP].payload)) == 64]
    duplicate = packets[:a + 1] + [packets[a].copy()] + packets[a + 1:]
    whole = select(api, upload(api, tmp_path / "repeat.pcap", duplicate))
    hit, = search(api, whole, "A" * 64)["matches"]
    assert (hit["packet"], hit["end_packet"]) == (a + 1, a + 1)
    assert not search(api, whole, "AC")["matches"]
    gap = select(api, upload(api, tmp_path / "gap.pcap", packets[:b] + packets[b + 1:]))
    response = search(api, gap, "AC")
    assert not response["matches"] and response["unavailable"] == ["c2s"]
    assert any("缺口" in value for value in response["warnings"])
    assert search(api, gap, "ok", direction="s2c")["matches"][0]["packet"] > c


def test_exact_overlapping_matches_are_bounded_per_direction(api):
    task = generate(api, request_body="a" * 300 + "{VALUE}", response_body="aaa")
    source = select(api, task)
    result = search(api, source, "aa")
    assert result["truncated"] == ["c2s"]
    assert len(result["matches"]) == SEARCH_LIMIT + 2
    assert [hit["offset"] for hit in result["matches"][-2:]] == [0, 1]
    assert not search(api, source, "{value}")["matches"]
    assert not search(api, source, ".*")["matches"]
    assert search(api, source, "{VALUE}")["matches"][0]["offset"] == 300
    assert search(api, source, "a" * 256)["matches"][0]["end"] == 256


def test_input_errors_do_not_echo_text_and_reject_unpinned_queries(api):
    source = select(api, generate(api, request_body="private-text"))
    for bad in [{"mode": "hex", "query": "private-text"}, {"mode": "hex", "query": "   "},
                {"mode": "hex", "query": "3"}, {"query": "中" * 86}, {"query": ""},
                {"task_id": "../path"}, {"direction": "invalid"}, {"flow": True},
                {"sha256": None}, {"mode": "regex"}, {"query": "private-text" * 100}]:
        resp = api.post("/api/analysis/search", json={**source, "query": "private-text", **bad})
        assert resp.status_code == 422 and "private-text" not in resp.text
    assert "private-text" not in str(search(api, source, "private-text"))
    request = {**source, "query": "private-text"}
    for key, value, code in [("sha256", "0" * 64, "CAPTURE_CHANGED"), ("flow", 2, "FLOW_NOT_FOUND"),
                             ("project_id", "other", "NOT_FOUND")]:
        resp = api.post("/api/analysis/search", json={**request, key: value})
        assert resp.status_code in (404, 409) and resp.json()["code"] == code
    # With the built frontend present the static-file route owns unknown GETs.
    assert api.get("/api/analysis/search").status_code in (404, 405)
    unsupported = select(api, generate(api, protocol="arp"))
    resp = api.post("/api/analysis/search", json={**unsupported, "query": "foo"})
    assert resp.status_code == 422 and resp.json()["code"] == "UNSUPPORTED_STREAM"
    assert not api.app.state.store.downloads


@pytest.mark.parametrize("kind", ["generate", "validate"])
def test_digest_is_rechecked_even_if_client_supplies_modified_hash(api, tmp_path, kind):
    key = generate(api) if kind == "generate" else upload(api, tmp_path / "demo.pcap", build_packets(SessionSpec()))
    source = select(api, key)
    store = api.app.state.store
    path = store.download_path(store.get_task(key), "pcap")
    raw = path.read_bytes()
    damaged = raw[:-1] + bytes([raw[-1] ^ 1])
    path.write_bytes(damaged)
    response = api.post("/api/analysis/search", json={**source, "query": "GET", "sha256": hashlib.sha256(damaged).hexdigest()})
    assert response.status_code == 409 and response.json()["code"] == "SOURCE_CORRUPT"
    assert not store.downloads


def _udp(body=b"START123" + b"0123456789ABCDEF" * 2 + b"last", identifier=7):
    packet = IP(src="192.0.2.10", dst="203.0.113.9", id=identifier) / UDP(sport=19000, dport=9000) / Raw(body)
    ether = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    parts = [ether / f for f in fragment(packet, fragsize=16)]
    for part in parts:
        part.time = 101
    return parts


@pytest.mark.parametrize("order", [(0, 1, 2, 3), (3, 0, 2, 1), (3, 2, 1, 0), (0, 1, 1, 2, 3)])
def test_fragmented_udp_preserves_original_positions_and_export(api, tmp_path, order):
    parts = _udp()
    captured = [parts[i] for i in order]
    key = upload(api, tmp_path / "udp.pcap", captured)
    source = select(api, key)
    capture = api.get("/api/analysis", params={"left": key}).json()["left"]
    assert capture["subset_ready"]
    flow = capture["selected"]
    assert flow["streams"][0]["packet"] == order.index(0) + 1
    assert flow["packet_count"] == len(captured)
    assert [p["fragment_offset"] for p in flow["frames"]] == [i * 16 for i in order]
    assert [p["length"] for p in flow["frames"]] == [[8, 16, 16, 4][i] for i in order]
    assert [p["fragment_payload_start"] for p in flow["frames"]] == [[0, 8, 24, 40][i] for i in order]
    head, = search(api, source, "START")["matches"]
    assert head["packet"] == head["end_packet"] == order.index(0) + 1
    spans, = search(api, source, "123" + "0123456789ABCDEF" * 2 + "last")["matches"]
    assert spans["packet"] == order.index(0) + 1 and spans["end_packet"] == order.index(3) + 1
    assert spans["packets"] == [order.index(i) + 1 for i in range(4)]
    indices = [p["index"] for p in flow["frames"]]
    assert indices == list(range(1, len(captured) + 1))
    subset = api.post(f"/api/tasks/{key}/subset", json={"project_id": "default", "packets": indices})
    assert subset.status_code == 200
    assert [bytes(p) for p in rdpcap(io.BytesIO(subset.content))] == [bytes(p) for p in captured]
    assert b"START" in subset.content


def test_udp_fragmentation_not_a_datagram_boundary_and_interleaving_keeps_order(api, tmp_path):
    parts = _udp()
    extra = _udp(b"second-datagram-42", 8)
    task = upload(api, tmp_path / "udp.pcap", [parts[0], *extra, *parts[1:]])
    source = select(api, task)
    assert not search(api, source, "lastsecond")["matches"]
    assert search(api, source, "second")["matches"][0]["offset"] == 44
    assert search(api, source, "123012")["matches"][0]["packets"] == [1, 4]
    unfragmented = []
    for body in [b"START123" + b"0123456789ABCDEF" * 2 + b"last", b"second-datagram-42"]:
        frame = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP() / UDP(sport=19000, dport=9000) / Raw(body)
        frame[IP].src, frame[IP].dst = "192.0.2.10", "203.0.113.9"
        frame.time = 101
        unfragmented.append(frame)
    other = upload(api, tmp_path / "whole.pcap", unfragmented)
    compare = api.get("/api/analysis", params={"left": task, "right": other}).json()["comparison"]
    assert compare["stream_equal"], compare


@pytest.mark.parametrize("order", [(0, 1, 2), (2, 0, 1), (1, 2)])
def test_fragmented_tcp_with_handshake_and_fin(api, tmp_path, order):
    spec = SessionSpec(protocol="tcp", seed=8, start_time=101, request_body="START" + "a" * 57 + "end",
                       response_body="reply")
    packets = build_packets(spec)
    data = packets[3]
    assert b"START" in bytes(data)
    ether = Ether(src=data.src, dst=data.dst)
    parts = [ether / piece for piece in fragment(data[IP], fragsize=32)]
    assert len(parts) == 3
    for part in parts:
        part.time = data.time
    multiple = packets[:3] + [parts[i] for i in order] + packets[4:]
    key = upload(api, tmp_path / "tcp.pcap", multiple)
    source = select(api, key)
    capture = api.get("/api/analysis", params={"left": key}).json()["left"]
    flow = capture["selected"]
    assert flow["close"] == "FIN × 2"
    if len(order) < 3:
        assert not capture["subset_ready"]
        assert not search(api, source, "START")["matches"]
        assert any("停用会话预选" in msg for msg in capture["warnings"])
        return
    assert capture["subset_ready"] and flow["packet_count"] == len(multiple)
    assert [p["seq"] for p in flow["frames"][3:6]] == [1 if n == 0 else None for n in order]
    assert [p["length"] for p in flow["frames"][3:6]] == [[12, 32, 21][i] for i in order]
    hit, = search(api, source, spec.request_body)["matches"]
    assert hit["packets"] == [order.index(i) + 4 for i in range(3)]
    assert hit["packet"] == order.index(0) + 4 and hit["end_packet"] == order.index(2) + 4
    assert search(api, source, "reply")["matches"][0]["packet"] == 8


def test_ambiguous_fragment_provenance_never_selects_a_completion_frame(api, tmp_path):
    parts = _udp()
    conflict = parts[1].copy()
    conflict[IP].frag = 1
    conflict.time = 101
    ambiguous = [parts[0], conflict, *parts[1:]]
    key = upload(api, tmp_path / "ambiguous.pcap", ambiguous)
    response = api.get("/api/analysis", params={"left": key})
    assert response.status_code == 422 and response.json()["code"] == "UNMAPPED_FRAGMENTS"
    key = upload(api, tmp_path / "mixed.pcap", [*ambiguous, *_udp(b"other-contents", 8)])
    capture = api.get("/api/analysis", params={"left": key}).json()["left"]
    assert not capture["subset_ready"]
    assert not search(api, select(api, key), "START")["matches"]
