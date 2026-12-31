"""Read the bytes returned by the subset API, including exact capture clocks and lengths."""
from __future__ import annotations

import hashlib
import io
import struct

import pytest
from fastapi.testclient import TestClient
from scapy.layers.inet import IP, TCP
from scapy.utils import rdpcap

from backend.app.main import create_app
from backend.app.services import subsets
from capture_formats import ng_records
from packet_engine import MAX_PACKETS, SessionSpec, build_packets


@pytest.fixture
def api(tmp_path):
    with TestClient(create_app(tmp_path / "studio")) as client:
        yield client


def generate(api):
    scenario = {"seed": 42, "start_time": 1_700_000_000, "tcp_timestamp": True, "capture_profile": "lan"}
    result = api.post("/api/generate", json={"scenario": scenario}).json()
    assert result["status"] == "success"
    return result


def upload(api, data):
    response = api.post("/api/validate", files={"file": ("私密资料.pcap", data)})
    assert response.status_code == 200
    return response.json()


def select(api, task, numbers, project_id="default"):
    return api.post(f"/api/tasks/{task['id']}/subset", json={"project_id": project_id, "packets": numbers})


def test_original_packet_numbers_order_and_deduplication(api):
    task = generate(api)
    source = api.get(task["downloads"]["pcap"]).content
    tasks = api.get("/api/tasks").json()
    result = select(api, task, [6, 4, 1, 4])
    assert result.status_code == 200
    assert result.headers["content-type"] == "application/vnd.tcpdump.pcap"
    assert result.headers["content-disposition"] == f'attachment; filename="subset-{task["id"][:8]}-3.pcap"'
    assert result.headers["cache-control"] == "no-store"
    assert result.headers["x-packet-count"] == "3"
    assert result.headers["x-source-sha256"] == hashlib.sha256(source).hexdigest()
    assert result.headers["x-capture-sha256"] == hashlib.sha256(result.content).hexdigest()
    original = rdpcap(io.BytesIO(source))
    subset = rdpcap(io.BytesIO(result.content))
    assert len(subset) == 3
    for before, after in zip([original[0], original[3], original[5]], subset, strict=True):
        assert bytes(before) == bytes(after) and before.time == after.time
    assert str(subset[0][TCP].flags) == "S"
    assert bytes(subset[1][TCP].payload).startswith(b"GET ")
    assert bytes(subset[2][TCP].payload).startswith(b"HTTP/1.1 200 ")
    assert api.get("/api/tasks").json() == tasks and not api.app.state.store.downloads
    assert api.get(task["downloads"]["pcap"]).content == source
    assert select(api, task, list(range(1, len(original) + 1))).content == source


@pytest.mark.parametrize(("order", "link", "magic"), [
    ("<", 0, 0xA1B23C4D), (">", 108, 0xA1B23C4D), (">", 1, 0xA1B2C3D4), ("<", 1, 0xA1B23C4D),
])
def test_classic_endian_link_and_truncated_length(api, order, link, magic):
    packets = build_packets(SessionSpec(seed=1, start_time=10, protocol="udp", response_body="test-response"))
    header = struct.pack(order + "IHHIIII", magic, 2, 4, 0, 0, 65535, link)
    parts = []
    for index, packet in enumerate(packets):
        address = struct.pack((">" if link == 108 else order) + "I", 2)
        raw = bytes(packet) if link == 1 else address + bytes(packet[IP])
        stamp = 999_999 if magic == 0xA1B2C3D4 else 999_999_999
        # The timestamp goes backwards. The second packet was truncated by the capture host.
        length = len(raw) - index
        parts.append(struct.pack(order + "IIII", 1_700_000_000, stamp - index, length, len(raw)) + raw[:length])
    task = upload(api, header + b"".join(parts))
    assert task["status"] == "failed" and task["packet_count"] == 2
    assert select(api, task, [2]).content == header + parts[1]
    assert select(api, task, [2, 1]).content == header + b"".join(parts)


def pcapng(order, *, extra_interface=False):
    def block(kind, body):
        size = len(body) + 12
        return struct.pack(order + "II", kind, size) + body + struct.pack(order + "I", size)

    def option(key, data):
        return struct.pack(order + "HH", key, len(data)) + data + b"$" * (-len(data) % 4)

    comment = option(1, b"private-comment") + bytes(4)
    shb = block(0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1) + comment)
    timing = option(9, b"\x09") + option(14, struct.pack(order + "q", -12))
    iface = block(1, struct.pack(order + "HHI", 1, 0, 65535) + option(2, b"private-iface") + timing + comment)
    capture = shb + iface * (2 if extra_interface else 1) + block(10, b"private-data")
    frames = [bytes(p) for p in build_packets(SessionSpec(seed=33, start_time=100))]
    for index, kind in enumerate((6, 6, 2, 3)):
        raw = frames[index]
        payload = raw + b"$" * (-len(raw) % 4)
        if kind == 3:
            capture += block(3, struct.pack(order + "I", len(raw)) + payload)
        else:
            ticks = 1_700_000_000_000_000_000 + 99 + index
            interface = struct.pack(order + "HH", 0, 11) if kind == 2 else bytes(4)
            metadata = struct.pack(order + "4I", ticks >> 32, ticks & 0xFFFFFFFF, len(raw), len(raw))
            capture += block(kind, interface + metadata + payload + comment)
    return capture, frames


@pytest.mark.parametrize("order", ["<", ">"])
def test_pcapng_clocks_metadata_and_exact_frames(api, order):
    data, frames = pcapng(order)
    task = upload(api, data)
    result = select(api, task, [4, 3, 1])
    assert result.status_code == 200
    assert result.headers["content-type"] == "application/x-pcapng"
    assert result.headers["content-disposition"].endswith('-3.pcapng"')
    assert b"private-" not in result.content and frames[1] not in result.content
    records = list(ng_records(result.content))
    assert [item[2] for item in records] == [frames[0], frames[2], frames[3]]
    assert [item[3].get("timestamp_ns") for item in records] == [
        "1699999988000000099", "1699999988000000101", None,
    ]
    assert all(not item[3]["name"] and not item[3]["comment"] for item in records)
    assert result.content[8:12] == data[8:12]
    assert api.get(task["downloads"]["pcap"]).content == data


def test_unsupported_interfaces_and_ambiguous_sections(api):
    single = pcapng("<")[0]
    for data in (single + pcapng(">")[0], pcapng("<", extra_interface=True)[0]):
        error = select(api, upload(api, data), [1])
        assert error.status_code == 422 and error.json()["code"] == "UNSUPPORTED_CAPTURE"


def test_strict_selection_and_scope(api):
    task = generate(api)
    for numbers in ([], [0], [-1], [True], [1.0], ["1"], [MAX_PACKETS + 1], [1] * (MAX_PACKETS + 1)):
        error = select(api, task, numbers)
        assert error.status_code == 422 and error.json()["code"] == "INVALID_INPUT"
    beyond = select(api, task, [task["packet_count"] + 1])
    assert beyond.status_code == 422 and beyond.json()["code"] == "PACKET_OUT_OF_RANGE"
    hidden = select(api, task, [1], "other")
    assert hidden.status_code == 404 and hidden.json()["code"] == "NOT_FOUND"
    assert select(api, {"id": "0" * 32}, [1]).status_code == 404
    assert not api.app.state.store.downloads


def test_corrupt_source_refused_even_when_damage_is_outside_selection(api):
    generated = generate(api)
    uploaded = upload(api, api.get(generated["downloads"]["pcap"]).content)
    store = api.app.state.store
    for task in (uploaded, generated):
        stored = store.get_task(task["id"], include_report=False)
        path = store.download_path(stored, "pcap")
        data = path.read_bytes()
        path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        refused = select(api, task, [1])
        assert refused.status_code == 409 and refused.json()["code"] == "SOURCE_CORRUPT"
        assert not store.downloads


def test_legacy_integrity_and_missing_metadata(api):
    task = generate(api)
    source = api.get(task["downloads"]["pcap"]).content
    stored = api.app.state.store.update_task(task["id"], capture_sha256=None)
    assert select(api, task, [4]).status_code == 200
    path = api.app.state.store.download_path(stored, "pcap")
    path.write_bytes(source[:-1] + bytes([source[-1] ^ 1]))
    assert select(api, task, [4]).json()["code"] == "SOURCE_CORRUPT"
    old_upload = upload(api, source)
    api.app.state.store.update_task(old_upload["id"], input_snapshot={"size": len(source)}, capture_sha256=None)
    assert select(api, old_upload, [1]).json()["code"] == "SOURCE_UNAVAILABLE"


def test_damaged_tail_not_silently_lost(api):
    data = api.get(generate(api)["downloads"]["pcap"]).content
    for raw in (data[:-1], data + b"bad", pcapng("<")[0][:-1]):
        result = select(api, upload(api, raw), [1])
        assert result.status_code == 422 and result.json()["code"] == "INVALID_CAPTURE"


def test_round_trip_guard_prevents_publication_and_holds_source(api, monkeypatch):
    task = generate(api)
    original = subsets._classic
    store = api.app.state.store

    def different_packet(data, wanted):
        assert task["id"] in store.downloads
        assert task["id"] not in store.cleanup("default", 0)["task_ids"]
        return original(data, {2})

    monkeypatch.setattr(subsets, "_classic", different_packet)
    result = select(api, task, [1])
    assert result.status_code == 500 and result.json()["code"] == "SUBSET_MISMATCH"
    assert not store.downloads
