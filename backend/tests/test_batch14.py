"""Exercise preview/production parity, selective retries and immutable batch archives."""
import hashlib
import io
import json
import time
from threading import Event
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient
from scapy.layers.inet import IP, TCP
from scapy.utils import rdpcap

from backend import batches
from backend.app.main import create_app
from backend.app.services import batch_preflight


@pytest.fixture
def api(tmp_path):
    with TestClient(create_app(tmp_path / "data")) as client:
        yield client


def finish(api, response, preflight=False):
    assert response.status_code == 202, response.text[:200]
    root = "/api/batches/" + ("preflight/" if preflight else "")
    key = response.json()["id"]
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        current = api.get(root + key).json()
        if current["status"] not in {"queued", "running", "cancelling"}:
            return current
        time.sleep(0.02)
    pytest.fail("batch timeout")


def sample():
    return dict(format="jsonl", source='{"ttl":64}\n{"overrides":[{"index":5,"ack":17}]}\n{"ttl":500}',
                seed=42, start_time=1700000000)


def test_preflight_selected_rows_and_production_independent_readback(api, monkeypatch):
    job = sample()
    preview = api.post('/api/batches/preview', json=job).json()
    assert preview['valid'] == 2 and preview['items'][1]['wire_status'] is None
    token = '?fingerprint=' + preview['fingerprint']
    url = '/api/batches/preflight' + token
    selected = finish(api, api.post(url, json={**job, 'indices': [2]}), True)
    assert selected['status'] == 'completed' and selected['total'] == 1 and selected['valid'] == 0
    item, = selected['items']
    assert item['issue']['packet'] == 5 and item['issue']['field'] == 'tcp.ack'
    assert item['wire_status'] == 'failed' and item['semantic_status'] == 'failed'
    all_rows = finish(api, api.post(url, json=job), True)
    assert all_rows['status'] == 'completed' and all_rows['completed'] == 3 and all_rows['valid'] == 1
    assert all_rows['items'][2]['error'].startswith('ttl')
    assert not api.get('/api/tasks').json()
    assert not list(api.app.state.store.root.glob('preflight-*'))
    original = batches.validate_pcap
    reads = []

    def observe(path, **kwargs):
        reads.append(path.name)
        return original(path, **kwargs)

    monkeypatch.setattr(batches, 'validate_pcap', observe)
    done = finish(api, api.post('/api/batches' + token, json=job))
    assert len(reads) == 2 and done['status'] == 'partial'
    assert done['items'][1]['issue'] == item['issue']
    assert [i['wire_status'] for i in done['items']] == ['passed', 'failed', None]
    assert done['wire_status'] == done['semantic_status'] == 'failed'
    assert api.get(done['downloads']['manifest']).json()['semantic_status'] == 'failed'
    with ZipFile(io.BytesIO(api.get(done['downloads']['zip']).content)) as archive:
        assert json.loads(archive.read('failed/00002.json'))['issue']['packet'] == 5
        assert not any('00002.pcap' in name for name in archive.namelist())


def test_preflight_freezes_time_and_rejects_changed_defaults(api):
    job = {'format': 'jsonl', 'source': '{"template_id":"http-get"}'}
    preview = api.post('/api/batches/preview', json=job).json()
    frozen = {**job, 'seed': preview['seed'], 'start_time': preview['start_time']}
    token = '?fingerprint=' + preview['fingerprint']
    checked = finish(api, api.post('/api/batches/preflight' + token, json=frozen), True)
    assert checked['fingerprint'] == preview['fingerprint'] and checked['valid'] == 1
    saved = api.put('/api/projects/default', json={'name': 'project', 'defaults': {'interval': 0}})
    assert saved.status_code == 200
    failed = finish(api, api.post('/api/batches/preflight' + token, json=frozen), True)
    assert failed['code'] == 'STALE_PREVIEW'
    result = api.post('/api/batches' + token, json=frozen)
    assert result.status_code == 409 and result.json()['code'] == 'STALE_PREVIEW'
    assert not api.get('/api/tasks').json()


def test_preflight_cancel_stops_between_records_no_artifacts(api, monkeypatch):
    entered, resume = Event(), Event()
    calls = []
    check = batch_preflight.validate_pcap

    def wait(path, **kwargs):
        calls.append(path)
        entered.set()
        assert resume.wait(8)
        return check(path, **kwargs)

    monkeypatch.setattr(batch_preflight, 'validate_pcap', wait)
    response = api.post('/api/batches/preflight', json=sample())
    try:
        assert entered.wait(5)
        cancel = api.post('/api/batches/preflight/' + response.json()['id'] + '/cancel')
        assert cancel.json()['status'] == 'cancelling'
    finally:
        resume.set()
    done = finish(api, response, True)
    assert done['status'] == 'cancelled' and len(calls) == 1 and not calls[0].exists()
    assert not api.get('/api/tasks').json()


@pytest.mark.parametrize('indices', [[3, 3], [4]])
def test_invalid_preflight_index(api, indices):
    done = finish(api, api.post('/api/batches/preflight', json={**sample(), 'indices': indices}), True)
    assert done['status'] == 'failed' and done['code'] == 'PREFLIGHT_INDEX'


@pytest.mark.parametrize('fmt,source,lines', [
    ('csv', 'request_body,ttl\n"first\nline",50\nsecond,500\nthird,60', [2, 4, 5]),
    ('jsonl', '{"ttl":50}\n\n{bad}\n{"ttl":60}', [1, 3, 4]),
    ('matrix', '{"ttl":[50,500,60]}', [1, 2, 3]),
])
def test_correct_preview_keeps_source_line_and_seed(api, fmt, source, lines):
    job = dict(format=fmt, source=source, seed=42, start_time=100)
    quick = api.post('/api/batches/preview', json=job).json()
    assert quick['valid'] == 2
    job['edits'] = {'2': {'ttl': 55}}
    fixed = api.post('/api/batches/preview', json=job).json()
    assert fixed['valid'] == 3 and fixed['fingerprint'] != quick['fingerprint']
    done = finish(api, api.post('/api/batches?fingerprint=' + fixed['fingerprint'], json=job))
    assert done['status'] == 'success' and done['input_snapshot']['request']['source'] == source
    assert [item['line'] for item in done['items']] == lines
    assert [item['seed'] for item in done['items']] == [42, 43, 44]
    packet = rdpcap(io.BytesIO(api.get('/api/batches/' + done['id'] + '/items/2/pcap').content))[0]
    assert packet[IP].ttl == 55 and packet.time == 100


def test_repair_only_runs_errors_and_restored_child_retains_frozen_configuration(api, monkeypatch):
    job = {**sample(), 'template_id': 'http-get'}
    first = finish(api, api.post('/api/batches', json=job))
    assert first['failed_count'] == 2
    assert api.put('/api/projects/default', json={'name': 'new', 'defaults': {'ttl': 1}}).status_code == 200
    source = '/api/batches/' + first['id']
    assert api.post(source + '/repair', json={'edits': {'1': {'ttl': 42}}}).status_code == 422
    calls = []
    original = batches._run_item

    def record(folder, job, index, row):
        calls.append(index)
        return original(folder, job, index, row)

    monkeypatch.setattr(batches, '_run_item', record)
    fixed = finish(api, api.post(source + '/repair', json={'edits': {'2': {'overrides': []}, '3': {'ttl': 55}}}))
    assert sorted(calls) == [2, 3] and fixed['status'] == 'success'
    assert fixed['items'][0]['reused'] and fixed['items'][0]['sha256'] == first['items'][0]['sha256']
    assert [i['seed'] for i in fixed['items']] == [42, 43, 44]
    assert [i['template_version'] for i in fixed['items']] == ['1.1'] * 3
    assert api.get(source).json()['items'] == first['items']
    assert fixed['input_snapshot']['revision']['parent_task_id'] == first['id']
    assert api.get(fixed['downloads']['manifest']).json()['revision'] == fixed['input_snapshot']['revision']
    data = api.get('/api/batches/' + fixed['id'] + '/items/2/pcap').content
    packets = rdpcap(io.BytesIO(data))
    assert packets[0][IP].ttl == 64 and packets[0].time == 1700000000
    assert packets[4][TCP].ack == packets[3][TCP].seq + len(bytes(packets[3][TCP].payload))
    exported = api.get('/api/projects/default/export')
    imported = api.post('/api/projects/import', files={'file': ('project.zip', exported.content)})
    assert imported.status_code == 200, imported.text[:120]
    tasks = api.get('/api/tasks?project_id=' + imported.json()['id']).json()
    child = next(t for t in tasks if t['status'] == 'success')
    assert api.get('/api/batches/' + child['id'] + '/items/2/pcap').content == data
    parent = next(t for t in tasks if t['status'] == 'partial')
    restored = finish(api, api.post('/api/batches/' + parent['id'] + '/repair', json={'edits': {'3': {'ttl': 55}}}))
    assert restored['items'][0]['reused'] and restored['failed_count'] == 1
    completed = finish(api, api.post('/api/batches/' + restored['id'] + '/repair', json={'edits': {'2': {'overrides': []}}}))
    assert completed['status'] == 'success' and completed['items'][2]['reused']
    assert api.get('/api/batches/' + completed['id'] + '/items/2/pcap').content == data


def test_repair_skipped_option_and_digest_guard(api):
    job = dict(format='jsonl', source='{"ttl":20}\n{"ttl":500,"seed":17,"start_time":50}\n{"ttl":60}',
               seed=7, start_time=0, fail_fast=True)
    task = finish(api, api.post('/api/batches', json=job))
    path = '/api/batches/' + task['id'] + '/repair'
    body = {'edits': {'2': {'ttl': 30}}}
    repaired = finish(api, api.post(path, json=body))
    assert repaired['status'] == 'partial' and repaired['items'][2]['status'] == 'skipped'
    assert repaired['semantic_status'] == 'partial'
    assert repaired['items'][1]['seed'] == 17
    assert repaired['input_snapshot']['rows'][1]['scenario']['start_time'] == 50
    completed = finish(api, api.post('/api/batches/' + repaired['id'] + '/repair', json={'include_skipped': True}))
    assert completed['status'] == 'success' and completed['succeeded'] == 3
    assert completed['items'][0]['reused'] and completed['items'][1]['reused']
    store = api.app.state.store
    source = store.download_path(store.get_task(task['id']), 'zip')
    source.write_bytes(b'broken')
    broken = finish(api, api.post(path, json=body))
    assert broken['items'][0]['status'] == 'failed' and not broken['items'][0].get('reused')
    assert '原成功文件' in broken['items'][0]['error']
    assert api.get('/api/batches/' + broken['id'] + '/items/1/pcap').status_code == 404
    data = api.get('/api/batches/' + broken['id'] + '/items/2/pcap').content
    assert hashlib.sha256(data).hexdigest() == broken['items'][1]['sha256']


def test_invalid_template_is_not_silently_dropped_by_repair(api):
    original = finish(api, api.post('/api/batches', json={
        'format': 'jsonl', 'source': '{"template_id":"missing","seed":123}', 'start_time': 50,
    }))
    url = '/api/batches/' + original['id'] + '/repair'
    assert original['items'][0]['seed'] == 123
    assert api.post(url, json={'edits': {'1': {'ttl': 55}}}).status_code == 422
    fixed = finish(api, api.post(url, json={'edits': {'1': {'template_id': None, 'protocol': 'dns'}}}))
    assert fixed['status'] == 'success' and fixed['items'][0]['protocol'] == 'dns'
    assert fixed['items'][0]['seed'] == 123 and fixed['input_snapshot']['rows'][0]['scenario']['start_time'] == 50


def test_repair_lineage_is_validated_on_next_retry(api):
    task = finish(api, api.post('/api/batches', json=sample()))
    saved = finish(api, api.post('/api/batches/' + task['id'] + '/repair', json={}))
    snapshot = saved['input_snapshot']
    snapshot['revision']['retry_indices'] = [1, 900]
    api.app.state.store.update_task(saved['id'], input_snapshot=snapshot)
    assert api.post('/api/batches/' + saved['id'] + '/retry').status_code == 422


def test_encoded_text_keeps_partial_coverage_visible_in_batch(api):
    record = {'response_headers': 'Content-Type: text/plain; charset=UTF-8\nContent-Encoding: gzip'}
    job = {'format': 'jsonl', 'source': json.dumps(record)}
    check = finish(api, api.post('/api/batches/preflight', json=job), True)
    assert check['wire_status'] == 'passed' and check['semantic_status'] == 'partial'
    assert check['items'][0]['issue']['field'] == 'http.utf8'
    assert check['items'][0]['issue']['packet'] == 6
    task = finish(api, api.post('/api/batches', json=job))
    assert task['status'] == 'success'
    for data in [task, api.get(task['downloads']['manifest']).json(), api.get(task['downloads']['report']).json()]:
        assert data['wire_status'] == 'passed' and data['semantic_status'] == 'partial'
        assert data['items'][0]['semantic_status'] == 'partial'
