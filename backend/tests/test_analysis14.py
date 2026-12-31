"""Session review and comparison of real, serialized captures."""
import hashlib
import struct

import pytest
from fastapi.testclient import TestClient
from scapy.layers.inet import IP, TCP
from scapy.utils import PcapNgWriter

from backend.app.main import create_app
from backend.app.services.analysis import PAGE_SIZE
from packet_engine import SessionSpec, build_packets, write_pcap


@pytest.fixture
def api(tmp_path):
    with TestClient(create_app(tmp_path / "studio")) as client:
        yield client


def generate(api, **params):
    spec = {"seed": 42, "start_time": 100, "host": "example.test", **params}
    task = api.post("/api/generate", json={"scenario": spec}).json()
    assert task["status"] == "success", task.get("error_message")
    return task["id"]


def upload(api, path, packets):
    write_pcap(path, packets)
    return api.post("/api/validate", files={"file": (path.name, path.read_bytes())}).json()["id"]


def inspect(api, left, **params):
    resp = api.get("/api/analysis", params={"left": left, **params})
    assert resp.status_code == 200, resp.text[:200]
    assert "no-store" in resp.headers["cache-control"]
    return resp.json()


def test_compare_same_data_across_different_acks_and_timing(api):
    a = generate(api, response_body="Hello, world!")
    b = generate(api, separate_fin_acks=True, capture_profile="lan", response_body="Hello, world!")
    before = api.get("/api/tasks").json()
    pair = inspect(api, a, right=b)
    assert not pair["comparison"]["file_equal"] and pair["comparison"]["stream_equal"]
    assert not pair["comparison"]["messages"]
    for side, count in [("left", 9), ("right", 11)]:
        flow = pair[side]["selected"]
        assert flow["packet_count"] == count and flow["transport"] == "TCP"
        assert [s["length"] for s in flow["streams"]] == [38, 52]
        assert flow["frames"][3]["seq"] == flow["frames"][3]["ack"] == 1
        assert bytes.fromhex(flow["streams"][0]["hex"]) == b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"
        assert bytes.fromhex(flow["streams"][1]["hex"]).endswith(b"\r\n\r\nHello, world!")
    assert pair["left"]["selected"]["ending_flags"] != pair["right"]["selected"]["ending_flags"]
    assert before == api.get("/api/tasks").json() and not api.app.state.store.downloads


@pytest.mark.parametrize("pipeline", [False, True])
def test_segmented_multiround_comparison_and_location(api, pipeline):
    body = "第一行\n" * 26
    extra = [{"url": "/two", "response_body": body}, {"url": "/three", "response_body": "tail"}]
    args = dict(exchanges=extra, http_pipelining=pipeline, server_isn=2**32 - 48)
    a = generate(api, mss=31, **args)
    b = generate(api, mss=96, **args)
    pair = inspect(api, a, right=b)
    assert pair["comparison"]["stream_equal"]
    assert len(pair["left"]["selected"]["messages"]) == 6
    extra[0].update(response_body=body + "changed")
    updated = generate(api, mss=64, **args)
    comparison = inspect(api, a, right=updated)["comparison"]
    assert not comparison["stream_equal"] and len(comparison["messages"]) == 1
    diff = comparison["messages"][0]
    assert diff["round"] == 2 and diff["direction"] == "s2c" and "正文" in diff["changed"]
    for task, key in [(a, "left_packet"), (updated, "right_packet")]:
        packet = api.get(f"/api/tasks/{task}/packets/{diff[key]}").json()
        assert packet["layers"]["HTTP"]["message"] == 2
    extra[0].update(response_body=body, response_status=404)
    changed_status = inspect(api, a, right=generate(api, **args))["comparison"]
    assert len(changed_status["messages"]) == 1 and changed_status["messages"][0]["changed"] == "起始行"


def test_multiple_connections_and_vlan_are_not_paired_by_four_tuple(api, tmp_path):
    spec = SessionSpec(seed=0, start_time=100, client_port=4098, vlan=32)
    packets = build_packets(spec)
    packets += build_packets(spec.model_copy(update={"start_time": 102, "response_body": "other"}))
    packets += build_packets(spec.model_copy(update={"start_time": 104, "vlan": 80}))
    task = upload(api, tmp_path / "many.pcap", packets)
    single = inspect(api, task)
    assert single["left"]["selected"] is None and single["right"] is None
    assert [flow["vlan"] for flow in single["left"]["flows"]] == [32, 32, 80]
    assert inspect(api, task, right=task)["comparison"]["stream_equal"] is None
    manual = inspect(api, task, left_flow=1, right=task, right_flow=2)
    assert manual["comparison"]["file_equal"] and manual["comparison"]["stream_equal"] is False
    assert manual["right"]["selected"]["first"] == 10
    invalid = api.get("/api/analysis", params={"left": task, "left_flow": 4})
    assert invalid.status_code == 404 and invalid.json()["code"] == "FLOW_NOT_FOUND"


@pytest.mark.parametrize("link", [0, 108])
def test_loopback_compared_to_ethernet_preserves_payload_and_linktype(api, link):
    spec = SessionSpec(seed=42, start_time=100, client_ip="127.0.0.1", server_ip="127.0.0.1",
                       client_port=40000, host="example.test")
    raw = struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, link)
    for i, p in enumerate(build_packets(spec)):
        ip = struct.pack(">I" if link else "<I", 2) + bytes(p[IP])
        raw += struct.pack("<IIII", 1700000000, i * 1579, len(ip), len(ip)) + ip
    key = api.post("/api/validate", files={"file": ("test.pcap", raw)}).json()["id"]
    result = inspect(api, key, right=generate(api))
    assert result["left"]["link_type"] == ("LOOP" if link else "NULL")
    assert result["left"]["selected"]["duration_ms"] == 0.012632
    assert result["left"]["selected"]["frames"][1]["direction"] == "s2c"
    assert result["comparison"]["stream_equal"] and not result["comparison"]["file_equal"]


def test_read_ipv6_udp_in_pcapng(api, tmp_path):
    path = tmp_path / "udp.pcapng"
    spec = SessionSpec(protocol="udp", seed=9, start_time=100, client_ip="2001:db8::1", server_ip="2001:db8::2",
                       request_body="ping", response_body="pong")
    with PcapNgWriter(str(path)) as writer:
        writer.write(build_packets(spec))
    raw = path.read_bytes()
    key = api.post("/api/validate", files={"file": ("udp.pcapng", raw)}).json()["id"]
    result = inspect(api, key)
    assert result["left"]["format"] == "pcapng"
    assert result["left"]["sha256"] == hashlib.sha256(raw).hexdigest()
    flow = result["left"]["selected"]
    assert flow["interface"] == 0 and flow["transport"] == "UDP"
    assert [bytes.fromhex(s["hex"]) for s in flow["streams"]] == [b"ping", b"pong"]


def test_merge_duplicate_bytes_and_reject_gaps(api, tmp_path):
    original = generate(api, mss=64, response_body="hello" * 100)
    packets = build_packets(SessionSpec(seed=42, host="example.test", start_time=100, mss=64, response_body="hello" * 100))
    payload = packets[5].copy()
    assert payload[TCP].sport == 80
    repeated = upload(api, tmp_path / "dup.pcap", packets[:6] + [payload] + packets[6:])
    assert inspect(api, original, right=repeated)["comparison"]["stream_equal"]
    missing = upload(api, tmp_path / "gap.pcap", packets[:6] + packets[7:])
    result = inspect(api, original, right=missing)
    assert result["comparison"]["stream_equal"] is None
    assert any("缺口" in note for note in result["right"]["warnings"])


def test_page_limits_do_not_hide_differences(api):
    data = "x" * (PAGE_SIZE + 10)
    a = generate(api, response_body=data)
    b = generate(api, response_body=data[:-1] + "y")
    result = inspect(api, a, right=b)
    assert result["comparison"]["directions"][1]["offset"] > PAGE_SIZE
    assert result["comparison"]["stream_equal"] is False
    streams = result["left"]["selected"]["streams"]
    assert len(streams[1]["hex"]) == 2 * PAGE_SIZE
    tail = inspect(api, a, left_page=2)["left"]["selected"]["streams"][1]
    full = bytes.fromhex(streams[1]["hex"] + tail["hex"])
    assert full.endswith(data.encode()) and hashlib.sha256(full).hexdigest() == tail["sha256"]


@pytest.mark.parametrize("body", ["中文测试", "🌻画面"])
def test_utf8_character_can_cross_a_page_without_corrupting_hex(api, body):
    payload = "a" * (PAGE_SIZE - 1) + body
    key = generate(api, protocol="tcp", request_body=payload, response_body="ok")
    pages = [inspect(api, key, left_page=n)["left"]["selected"]["streams"][0] for n in (1, 2)]
    assert bytes.fromhex("".join(p["hex"] for p in pages)) == payload.encode()
    assert "".join(bytes.fromhex(p["hex"][p["utf8_skip"] * 2:] + p["utf8_tail"]).decode() for p in pages) == payload


def test_interim_http_response_does_not_shift_subsequent_rounds(api):
    get = "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"
    ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
    interim = "HTTP/1.1 103 Early Hints\r\n\r\n"
    a = generate(api, protocol="tcp", request_body=get * 2, response_body=ok * 2)
    b = generate(api, protocol="tcp", request_body=get * 2, response_body=interim + ok * 2)
    diff = inspect(api, a, right=b)["comparison"]
    assert diff["stream_equal"] is False and len(diff["messages"]) == 1
    assert diff["messages"][0]["round"] == 1 and diff["messages"][0]["changed"] == "临时响应缺失"


def test_no_data_is_not_a_successful_content_match(api):
    task = generate(api, protocol="tcp", tcp_mode="handshake")
    assert inspect(api, task, right=task)["comparison"]["stream_equal"] is None
    arp = generate(api, protocol="arp")
    assert inspect(api, arp, right=arp)["comparison"]["stream_equal"] is None
    assert inspect(api, task, right=arp)["comparison"]["stream_equal"] is None


def test_isolation_and_corruption(api, tmp_path):
    task = generate(api)
    project = api.post("/api/projects", json={"name": "separate"}).json()
    denied = api.get("/api/analysis", params={"left": task, "project_id": project["id"]})
    assert denied.status_code == 404
    assert api.get("/api/analysis", params={"left": "../local"}).status_code == 422
    bad = api.post("/api/validate", files={"file": ("broken.pcap", b"bad")}).json()["id"]
    assert api.get("/api/analysis", params={"left": bad}).json()["code"] == "NO_SESSIONS"
    upload_id = upload(api, tmp_path / "capture.pcap", build_packets(SessionSpec(seed=42)))
    store = api.app.state.store
    path = store.download_path(store.get_task(upload_id), "pcap")
    path.write_bytes(b"damaged")
    changed = api.get("/api/analysis", params={"left": upload_id})
    assert changed.status_code == 409 and changed.json()["code"] == "SOURCE_CORRUPT"
    assert not store.downloads
