"""Studio 1.6 single-sided HTTP and byte-preserving input regression."""
from __future__ import annotations

import hashlib
import io
import json
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.utils import PcapNgWriter, rdpcap

from backend.app.main import create_app
from packet_engine import SessionSpec, build_packets, write_pcap
from pcap_validation import report_markdown, validate_pcap


@pytest.fixture
def api(tmp_path):
    with TestClient(create_app(tmp_path / 'data')) as client:
        yield client


@pytest.mark.parametrize('mode,reverse', [('request', False), ('response', True)])
@pytest.mark.parametrize('version', [4, 6])
def test_single_http_preserves_direction_and_semantic_scope(api, mode, reverse, version):
    addresses = ('192.0.2.70', '203.0.113.19') if version == 4 else ('2001:db8::1', '2001:db8::2')
    body = '  开头保留  \n第二行\r\n尾行  ' * 9
    spec = {
        'http_mode': mode, 'client_ip': addresses[0], 'server_ip': addresses[1],
        'seed': 0, 'start_time': 1700000000, 'tcp_timestamp': True, 'vlan': 5, 'mss': 65,
        'client_isn': 2**32 - 38, 'server_isn': 2**32 - 21, 'capture_profile': 'lan',
        'method': 'POST', 'url': '/example', 'host': 'example.test:8080', 'server_port': 8080,
        'request_body': 'request-should-not-appear' if reverse else body,
        'response_status': 201, 'response_body': body if reverse else 'response-should-not-appear',
    }
    generated = api.post('/api/generate', json={'scenario': spec}).json()
    assert generated['status'] == 'success' and generated['semantic_status'] == 'partial'
    assert generated['wire_status'] == 'passed' and generated['input_snapshot']['http_mode'] == mode
    assert 'should-not-appear' not in json.dumps(generated['input_snapshot'])
    raw = api.get(generated['downloads']['pcap']).content
    assert hashlib.sha256(raw).hexdigest() == generated['capture_sha256']
    assert b'should-not-appear' not in raw
    packets = rdpcap(io.BytesIO(raw))
    assert [str(p[TCP].flags) for p in packets[:3]] == ['S', 'SA', 'A']
    assert [str(p[TCP].flags) for p in packets[-3:]] == ['FA', 'FA', 'A']
    payload = bytearray()
    next_seq = [spec['client_isn'], spec['server_isn']]
    for i, packet in enumerate(packets):
        network = packet[IP if version == 4 else IPv6]
        tcp = packet[TCP]
        side = network.src == addresses[1]
        assert network.dst == addresses[not side]
        assert tcp.seq == next_seq[side] and tcp.ack == (next_seq[not side] if i else 0)
        data = bytes(tcp.payload)
        next_seq[side] = (next_seq[side] + len(data) + int(tcp.flags.S) + int(tcp.flags.F)) % (1 << 32)
        if data:
            assert side == reverse and len(data) <= 65
            assert (tcp.sport if side else tcp.dport) == 8080
            assert generated['packets'][i]['protocol'] == 'HTTP'
            payload.extend(data)
    prefix = b'HTTP/1.1 201 Created' if reverse else b'POST /example HTTP/1.1\r\nHost: example.test:8080'
    assert payload == prefix + b'\r\nContent-Length: ' + str(len(body.encode())).encode() + b'\r\n\r\n' + body.encode()
    for report in (api.get(generated['downloads']['report']).json(), validate_pcap(raw)):
        assert report['passed'] and report['semantic_status'] == 'partial'
        assert any(item['status'] == 'skipped' and item['field'] == 'http.pairing' for item in report['checks'])
        assert '单向 HTTP' in report_markdown(report)
    uploaded = api.post('/api/validate', files={'file': ('single.pcap', raw)}).json()
    assert uploaded['status'] == 'success' and uploaded['semantic_status'] == 'partial'
    assert api.get(uploaded['downloads']['pcap']).content == raw


def test_one_sided_privacy_and_expert_payload_checks(tmp_path):
    target = tmp_path / 'one-side.pcap'
    spec = SessionSpec(seed=7, start_time=23, http_mode='request', request_headers='Authorization: Test-Only',
                       overrides=[{'index': 5, 'payload_hex': '61'}])
    write_pcap(target, build_packets(spec))
    report = validate_pcap(target, expected=spec)
    assert not report['passed']
    assert any(i['field'] == 'http.unexpected_payload' for i in report['checks'])
    assert '身份凭据' in report['sensitive_categories']


def test_generated_pair_is_compatible_and_missing_side_never_passes(tmp_path):
    source = tmp_path / 'default.pcap'
    pair = SessionSpec(seed=123, start_time=49)
    write_pcap(source, build_packets(pair))
    previous = source.read_bytes()
    write_pcap(source, build_packets(pair.model_copy(update={'http_mode': 'pair'})))
    assert previous == source.read_bytes()
    assert validate_pcap(previous, expected=pair)['semantic_status'] == 'passed'
    write_pcap(source, build_packets(pair.model_copy(update={'http_mode': 'response'})))
    failed = validate_pcap(source.read_bytes(), expected=pair)
    assert not failed['passed']
    assert any(c['field'] == 'http.payload' and c['status'] == 'failed' for c in failed['checks'])


@pytest.mark.parametrize('protocol', ['tcp', 'udp'])
def test_exact_binary_bytes_and_project_roundtrip(api, protocol):
    request = bytes(range(256)) * 3
    response = b'\x00\xff\x81\x0a\x00'
    spec = {'protocol': protocol, 'request_hex': request.hex(' '), 'response_hex': response.hex(),
            'request_body': 'must-not-be-on-wire', 'response_body': 'unused', 'mss': 95, 'seed': 2, 'start_time': 4}
    task = api.post('/api/generate', json={'scenario': spec}).json()
    assert task['status'] == 'success'
    raw = api.get(task['downloads']['pcap']).content
    kind = TCP if protocol == 'tcp' else UDP
    packets = rdpcap(io.BytesIO(raw))
    for reverse, expected in enumerate((request, response)):
        addr = ('192.168.1.100', '203.0.113.10')[reverse]
        assert b''.join(bytes(p[kind].payload) for p in packets if p[IP].src == addr) == expected
    archive = api.get('/api/projects/default/export').content
    with ZipFile(io.BytesIO(archive)) as zipped:
        snap = json.loads(zipped.read('scenarios/' + task['id'] + '.json'))['input_snapshot']
        assert snap['request_hex'] == request.hex(' ')
    project = api.post('/api/projects/import', files={'file': ('project.zip', archive)}).json()
    new, = api.get('/api/tasks?project_id=' + project['id']).json()
    assert api.get(new['downloads']['pcap']).content == raw


@pytest.mark.parametrize('protocol', ['tcp', 'udp'])
def test_binary_only_request_does_not_create_sample_reply(api, protocol):
    task = api.post('/api/generate', json={'scenario': {'protocol': protocol, 'request_hex': '00 01 ff'}}).json()
    assert task['status'] == 'success'
    assert not task['input_snapshot']['response_body']
    raw = api.get(task['downloads']['pcap']).content
    packets = rdpcap(io.BytesIO(raw))
    layer = UDP if protocol == 'udp' else TCP
    assert len(packets) == (1 if layer == UDP else 8)
    assert b''.join(bytes(p[layer].payload) for p in packets) == b'\x00\x01\xff'


@pytest.mark.parametrize('spec', [
    {'http_mode': 'fake'}, {'http_mode': 'request', 'exchanges': [{}]},
    {'http_mode': 'response', 'http_pipelining': True}, {'protocol': 'udp', 'http_mode': 'request'},
    {'request_hex': 'aa'}, {'protocol': 'tcp', 'request_hex': 'ff0'},
    {'protocol': 'tcp', 'response_hex': 'not-hex'}, {'protocol': 'tcp', 'request_hex': 'ff' * 262145},
    {'protocol': 'udp', 'request_hex': 'aa' * 65001},
], ids=['mode', 'multi', 'pipeline', 'udp-mode', 'http-hex', 'odd', 'invalid', 'oversize', 'udp-length'])
def test_reject_ambiguous_or_unsupported_settings(spec):
    with pytest.raises(ValidationError):
        SessionSpec.model_validate(spec)


def test_in_memory_reader_matches_file_and_tshark_input(tmp_path, monkeypatch):
    import pcap_validation as module

    path = tmp_path / 'capture.pcapng'
    with PcapNgWriter(str(path)) as writer:
        writer.write(build_packets(SessionSpec(seed=123, start_time=15)))
    raw = path.read_bytes()
    assert validate_pcap(raw) == validate_pcap(path)
    assert not validate_pcap(b'bad')['passed']
    captured = []
    monkeypatch.setattr(module, 'tshark_info', lambda: {'available': True, 'version': 'test'})
    monkeypatch.setattr(module, '_tshark_path', lambda: 'internal-test')

    def invoke(arguments, **kwargs):
        assert arguments[1:4] == ['-n', '-r', '-']
        captured.append(kwargs['input'])
        return module.subprocess.CompletedProcess(arguments, 1, stdout=b'', stderr=b'exit due to test')

    monkeypatch.setattr(module.subprocess, 'run', invoke)
    result = validate_pcap(raw, use_tshark=True)
    assert not result['passed'] and result['tshark']['exit_code'] == 1
    assert captured == [raw]
