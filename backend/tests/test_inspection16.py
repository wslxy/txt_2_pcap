"""Temporary inspection parity and privacy."""
from __future__ import annotations

import base64
import io
from threading import Event
from concurrent.futures import ThreadPoolExecutor
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient
from scapy.utils import PcapNgWriter, rdpcap

from backend.app.main import create_app
from backend.app.services import inspection
from capture_formats import MAX_CAPTURE_SIZE
from packet_engine import SessionSpec, build_packets, write_pcap
from pcap_validation import validate_pcap


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(tmp_path / 'work')) as api:
        yield api


def sample(tmp_path, *, ng=False):
    spec = SessionSpec(seed=61, start_time=10, request_headers='Cookie: user=TEST-PRIVATE-321',
                       host='internal.example.test', response_body='敏感数据-PRIVATE-BODY',
                       client_ip='192.0.2.222')
    path = tmp_path / ('sample.pcapng' if ng else 'sample.pcap')
    packets = build_packets(spec)
    if ng:
        with PcapNgWriter(str(path)) as writer:
            writer.write(packets)
    else:
        write_pcap(path, packets)
    return path.read_bytes()


def inspect(client, raw, params=None, multipart=False):
    options = ({'files': {'file': ('PRIVATE-NAME.pcap', raw)}} if multipart else
               {'content': raw, 'headers': {'Content-Type': 'application/octet-stream'}})
    return client.post('/api/inspect', params=params or {}, **options)


@pytest.mark.parametrize('ng', [True, False])
@pytest.mark.parametrize('multipart', [True, False])
def test_private_upload_wire_parity_and_no_history(client, tmp_path, ng, multipart):
    raw = sample(tmp_path, ng=ng)
    store = client.app.state.store
    before = client.get('/api/tasks').json()
    paths = set(store.artifacts.rglob('*'))
    response = inspect(client, raw, multipart=multipart)
    assert response.status_code == 200 and response.headers['cache-control'] == 'no-store'
    light = response.json()
    assert light['status'] == 'success' and light['packet_count'] == 9
    assert not light['retained'] and set(light).isdisjoint({'report', 'packets', 'id', 'filename', 'logs'})
    assert light['summary']['sensitive_categories']
    for marker in ('PRIVATE', '192.0.2.222', 'internal.example.test', '敏感数据'):
        assert marker not in response.text, marker
        assert marker.encode().hex() not in response.text
    detailed = inspect(client, raw, {'summary_only': False}, multipart=multipart).json()
    assert detailed['summary'] == light['summary']
    assert detailed['validation_status'] == 'passed'
    assert detailed['report']['counts'] == validate_pcap(raw)['counts']
    frames = rdpcap(io.BytesIO(raw))
    assert all('hex' not in p and 'ascii' not in p for p in detailed['packets'])
    for frame, record in zip(frames, detailed['packets'], strict=True):
        assert bytes(frame) == base64.b64decode(record['wire_b64'])
    assert set(store.artifacts.rglob('*')) == paths
    assert not client.app.state.previews._entries
    assert client.get('/api/tasks').json() == before
    with ZipFile(io.BytesIO(client.get('/api/projects/default/export').content)) as z:
        assert not any('PRIVATE' in str(z.read(name)) for name in z.namelist())


@pytest.mark.parametrize('raw', [b'', b'truncated', bytes(22)])
def test_private_failures_do_not_persist(client, raw):
    result = inspect(client, raw).json()
    assert result['status'] == 'failed' and result['summary']['checks']['failed']
    assert not result['retained'] and 'report' not in result
    assert not client.get('/api/tasks').json()


def test_upload_limits_and_unknown_content(client):
    result = inspect(client, bytes(MAX_CAPTURE_SIZE + 1))
    assert result.status_code == 413 and result.json()['code'] == 'FILE_TOO_LARGE'
    assert client.post('/api/inspect', json={'data': 'not-a-file'}).status_code == 415
    assert client.post('/api/inspect', files={'wrong': ('capture', b'text')}).status_code == 422
    assert client.post('/api/inspect', files={'file': ('a', b'raw'), 'more': ('b', b'raw')}).status_code == 422
    assert not client.get('/api/tasks').json()


def test_inspection_packet_limit_and_rescan_without_project(client, tmp_path):
    raw = sample(tmp_path)
    extra_records = raw[:24] + raw[24:] * 556
    result = inspect(client, extra_records).json()
    assert result['status'] == 'failed' and result['packet_count'] == 5000
    assert not result['retained'] and not client.get('/api/tasks').json()
    assert not list(client.app.state.store.artifacts.iterdir())


def test_private_slots_released_after_failure(client, tmp_path, monkeypatch):
    raw = sample(tmp_path)
    active1, active2, resume = Event(), Event(), Event()
    original = inspection.validate_pcap

    def block(data, **options):
        assert type(data) is bytes
        (active2 if active1.is_set() else active1).set()
        assert resume.wait(8)
        raise ValueError('PRIVATE-ERROR')

    monkeypatch.setattr(inspection, 'validate_pcap', block)
    with ThreadPoolExecutor(max_workers=2) as workers:
        try:
            one = workers.submit(inspect, client, raw)
            assert active1.wait(4)
            two = workers.submit(inspect, client, raw)
            assert active2.wait(4)
            busy = inspect(client, raw)
            assert busy.status_code == 429 and busy.json()['code'] == 'INSPECTION_BUSY'
        finally:
            resume.set()
        for job in [one, two]:
            result = job.result()
            assert result.status_code == 422 and 'PRIVATE-ERROR' not in result.text
    monkeypatch.setattr(inspection, 'validate_pcap', original)
    assert inspect(client, raw).json()['status'] == 'success'
    assert client.get('/api/tasks').json() == []
