"""Integration checks for persistent drafts, editing copies and bounded project downloads."""
from __future__ import annotations

import hashlib
import io
import json
import sqlite3
from contextlib import closing
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient
from scapy.layers.inet import TCP, UDP
from scapy.utils import rdpcap

from backend.app.main import create_app
from backend.app.migrations import _baseline, _lifecycle, version
from backend.app.services.rebuild import _body
from capture_privacy import sensitive_categories, snapshot_categories


@pytest.fixture
def api(tmp_path):
    with TestClient(create_app(tmp_path / 'studio')) as client:
        yield client


BASE = '/api/projects/default/drafts'


def test_metadata_digits_are_not_phone_numbers_but_content_still_is(api):
    digest = 'a' * 20 + '13800000000' + 'f' * 33
    assert '手机号码' in sensitive_categories(digest.encode())
    assert not snapshot_categories('validate', {'filename': 'test.pcap', 'source_sha256': digest})
    assert snapshot_categories('validate', {'filename': '13800000000.pcap'}) == ['手机号码']
    assert not snapshot_categories('generate', {'request_hex':digest,'seed':13800000000})
    task, _ = _original(api, protocol='udp', request_hex='13800000000'.encode().hex())
    assert '手机号码' in task['sensitive_categories'] and '手机号码' in task['report']['sensitive_categories']
    store = api.app.state.store
    sample = store.new_task('validate', 'default', 'test', {'source_sha256':digest}, None)
    assert sample['sensitive_categories'] == []


@pytest.mark.parametrize('value', ['{"token":"t","passphrase":"PRIVATE16"}',
    '{"token":"t","message":"Authorization: Bearer PRIVATE16"}', 'password=PRIVATE16 [removed]'])
def test_placeholder_does_not_suppress_credential_checks(value):
    assert 'PRIVATE16' not in _body(value, 'text/plain', set())


@pytest.mark.parametrize('scenario', [{'method':'HEAD', 'response_body':'hello'},
    {'response_status':304,'response_body':'','response_headers':'Content-Length: 50','auto_content_length':False}])
def test_head_and_304_do_not_require_wire_body(api,scenario):
    task,_ = _original(api,**scenario)
    result = _edit(api,task)
    assert result.status_code == 200 and result.json()['scenario']['response_body'] == ''
    assert 'HEAD' in ' '.join(result.json()['changes'])


def test_v2_upgrade_drafts_and_rollback_copy(tmp_path):
    with closing(sqlite3.connect(tmp_path / 'studio.sqlite3')) as db, db:
        _baseline(db)
        _lifecycle(db)
        db.execute('INSERT INTO projects VALUES (?,?)', ('old', '{"name":"saved"}'))
    with TestClient(create_app(tmp_path)) as client:
        assert client.get('/api/ready').json()['schema_version'] == 3
        assert client.get('/api/projects/old').json()['name'] == 'saved'
        ref = client.post(BASE, json={'name': '持久草稿', 'scenario': {'ttl': 37}}).json()
    with TestClient(create_app(tmp_path)) as client:
        assert client.get(BASE + '/' + ref['id']).json()['scenario']['ttl'] == 37
    backup, = tmp_path.glob('studio-v2-*.bak')
    with closing(sqlite3.connect(backup)) as db:
        assert version(db) == 2
        assert db.execute('PRAGMA quick_check').fetchone() == ('ok',)
        assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='draft_versions'").fetchone()


def test_versioned_drafts_are_private_project_bound_and_conflict_checked(api):
    other = api.post('/api/projects', json={'name': '与默认项目隔离'}).json()['id']
    base = f'/api/projects/{other}/drafts'
    body = {'name': '副本', 'scenario': {'request_headers': 'Cookie: on-device-only'}}
    result = api.post(base, json=body)
    assert result.status_code == 201
    info = result.json()
    url = base + '/' + info['id']
    assert 'on-device-only' not in result.text and 'on-device-only' not in api.get(base).text
    assert api.get(BASE + '/' + info['id']).status_code == 404
    assert api.put(BASE + '/' + info['id'], json=body).status_code == 404
    assert api.get('/api/tasks').json() == []
    for revision in range(1, 12):
        value = {**body, 'revision': revision, 'scenario': {'ttl': revision}}
        assert api.put(url, json=value).json()['revision'] == revision + 1
        assert api.put(url, json=value).status_code == 409
    assert api.get(url + '?revision=2').status_code == 404
    assert api.get(url + '?revision=3').json()['scenario']['ttl'] == 2
    assert len(api.get(url).json()['versions']) == 10
    assert api.delete(url + '?revision=1').status_code == 409
    assert api.delete(url + '?revision=12').status_code == 200
    assert api.get(base).json() == []
    assert api.post(base, json=body).status_code == 201
    assert api.delete('/api/projects/' + other).status_code == 200
    with api.app.state.store.connect() as db:
        assert db.execute('SELECT COUNT(*) FROM draft_versions').fetchone() == (0,)


def _original(api, **spec):
    created = api.post('/api/generate', json={'scenario': {'seed': 42, 'start_time': 123, **spec}}).json()
    assert created['status'] == 'success', created.get('error_message')
    raw = api.get(created['downloads']['pcap']).content
    task = api.post('/api/validate', files={'file': ('sample.pcap', raw)}).json()
    assert task['capture_sha256'] == hashlib.sha256(raw).hexdigest()
    return task, raw


def _edit(api, task, **data):
    return api.post('/api/tasks/' + task['id'] + '/rebuild', json={'sha256': task['capture_sha256'], **data})


def test_rebuild_http_as_sanitized_copy_without_changing_original(api):
    body = '{"password":"my-secret","n":1}'
    task, source = _original(api, method='POST', host='local.example.test', url='/orders?token=ABC',
                             request_headers='Cookie: inspector\nAuthorization: abc\nContent-Type: application/json',
                             request_body=body, response_headers='Set-Cookie: inspector', response_body='收到')
    response = _edit(api, task)
    assert response.status_code == 200
    scenario = response.json()['scenario']
    assert not any(s in response.text for s in ['my-secret', 'inspector', 'token=ABC', 'Authorization'])
    assert json.loads(scenario['request_body']) == {'password': '[removed]', 'n': 1}
    assert scenario['url'] == '/orders' and scenario['response_body'] == '收到'
    assert len(api.get('/api/tasks').json()) == 2
    assert api.get(BASE).json() == []
    copy = api.post('/api/generate', json={'scenario': {**scenario, 'url': '/changed', 'server_ip': '203.0.113.34'}}).json()
    assert copy['status'] == 'success' and copy['id'] != task['id']
    frames = rdpcap(io.BytesIO(api.get(copy['downloads']['pcap']).content))
    assert frames[3]['IP'].dst == '203.0.113.34' and b'POST /changed ' in bytes(frames[3][TCP].payload)
    assert '收到'.encode() in bytes(frames[5][TCP].payload)
    assert api.get(task['downloads']['pcap']).content == source
    raw_copy = _edit(api, task, sanitize=False).json()['scenario']
    assert 'inspector' in raw_copy['request_headers'] and raw_copy['request_body'] == body
    masked = _edit(api, task, anonymize=True).json()['scenario']
    assert masked['client_ip'] == '192.0.2.1' and masked['host'] == 'example.test'
    assert masked['url'] == '/sample' and masked['request_body'] == masked['response_body'] == ''
    assert _edit(api, task, sha256='0' * 64).status_code == 409
    assert _edit(api, task, project_id='other').status_code == 404
    assert _edit(api, task, flow=50).status_code == 404


@pytest.mark.parametrize('protocol,version', [('tcp',4),('udp',4),('tcp',6),('udp',6)])
def test_binary_rebuild(api, protocol, version):
    ipv6 = {'server_ip':'2001:db8::2','client_ip':'2001:db8::1'} if version == 6 else {}
    task, original = _original(api, protocol=protocol, request_hex='00ff3456', response_body='ok',
                               vlan=13, client_port=50011, server_port=9003, **ipv6)
    result = _edit(api, task, sanitize=False)
    assert result.status_code == 200, result.text[:180]
    spec = result.json()['scenario']
    assert spec['request_hex'] == '00ff3456' and spec['vlan'] == 13
    assert spec['client_port'] == 50011 and spec['server_port'] == 9003
    assert spec['server_ip'] == (ipv6.get('server_ip') or '203.0.113.10')
    copy = api.post('/api/generate', json={'scenario':spec}).json()
    layer = TCP if protocol == 'tcp' else UDP
    def payload(blob):
        return [bytes(p[layer].payload) for p in rdpcap(io.BytesIO(blob)) if p[layer].payload]
    assert payload(api.get(copy['downloads']['pcap']).content) == payload(original)


@pytest.mark.parametrize('options', [dict(protocol='icmp'),dict(protocol='tcp', tcp_mode='handshake'),
                                     dict(exchanges=[{'method':'GET','url':'/b'}]),
                                     dict(response_headers='Content-Encoding: gzip')])
def test_unsupported_capture_has_explicit_reason(api, options):
    task, _ = _original(api, **options)
    result = _edit(api, task)
    assert result.status_code == 422 and result.json()['code'] == 'UNSUPPORTED_EDIT'


def test_independent_export_plans_and_filtering(api):
    task, source = _original(api)
    api.post(BASE, json={'name': 'draft', 'scenario': {'request_body':'only-for-drafts'}})
    base = '/api/projects/default/export'
    plan = api.get(base + '/plan').json()
    assert len(plan['tasks']) == 2
    choice = next(r for r in plan['tasks'] if r['id'] == task['id'])
    raw = api.post(base,json={'task_ids':[task['id']]})
    assert raw.status_code == 200
    with ZipFile(io.BytesIO(raw.content)) as z:
        assert sum(x.file_size for x in z.infolist()) == plan['base_bytes']+choice['bytes']
        assert len(z.namelist()) == plan['base_entries'] + choice['entries']
        assert not any(b'only-for-drafts' in z.read(n) for n in z.namelist())
    imported=api.post('/api/projects/import',files={'file':('one.zip',raw.content)}).json()
    one,=api.get('/api/tasks',params={'project_id':imported['id']}).json()
    assert api.get(one['downloads']['pcap']).content == source
    assert api.post(base,json={'task_ids':[one['id']]}).status_code == 409
    assert api.post(base,json={'task_ids':[]}).status_code == 422
