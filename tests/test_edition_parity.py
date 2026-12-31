"""The same versioned byte fixtures run in Studio, portable source and the unpacked binary."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from scapy.utils import rdpcap

from backend.app import VERSION
from backend.app.main import create_app


ROOT = Path(__file__).resolve().parents[1]
CONTRACT = json.loads((ROOT / 'examples/edition-parity.json').read_bytes())


@pytest.fixture(scope="module")
def api(tmp_path_factory):
    with TestClient(create_app(tmp_path_factory.mktemp("edition"))) as client:
        yield client


def test_version_and_matrix_cover_each_builtin(api):
    ids = {item['id'] for item in api.get('/api/templates').json()}
    assert CONTRACT['version'] == VERSION == json.loads((ROOT / 'frontend/package.json').read_bytes())['version']
    assert {(case['template_id'], case['family']) for case in CONTRACT['cases']} == {
        (key, family) for key in ids for family in (4, 6) if key != 'arp' or family == 4
    }


@pytest.mark.parametrize('case', CONTRACT['cases'], ids=lambda case: f"{case['template_id']}-v{case['family']}")
def test_edition_capture_contract(case, api):
    spec = {**CONTRACT['defaults'], **CONTRACT['networks'][str(case['family'])]}
    result = api.post('/api/generate', json={'template_id': case['template_id'], 'scenario': spec})
    assert result.status_code == 200
    task = result.json()
    assert task['status'] == 'success' and task['wire_status'] == task['semantic_status'] == 'passed'
    data = api.get(task['downloads']['pcap']).content
    packets = rdpcap(io.BytesIO(data))
    assert len(packets) == case['frames'] == task['packet_count']
    assert hashlib.sha256(data).hexdigest() == case['sha256']
    assert [bytes(p) for p in packets] == [bytes.fromhex(p['hex']) for p in task['packets']]
