import io
from unittest.mock import Mock

import pytest

from backend import app as module


def test_capabilities_publish_configured_limits(client, isolated_app):
    isolated_app.config['SCREENING_LIMITS']['max_parse_bytes'] = 12345
    limits = client.get('/api/forensics/capabilities').json['limits']
    assert limits['max_parse_bytes'] == 12345
    assert limits['max_upload_bytes'] == isolated_app.config['MAX_CONTENT_LENGTH']


@pytest.mark.parametrize('signature,name', [(b'ElfFile\x00', 'log.evtx'), (b'regf', 'SYSTEM.hive')])
def test_native_limit_rejects_before_worker_without_success(client, isolated_app, monkeypatch, signature, name):
    isolated_app.config['SCREENING_LIMITS']['max_parse_bytes'] = 64
    worker = Mock(side_effect=AssertionError('Oversized evidence must not be parsed'))
    monkeypatch.setattr(module.screening, 'parse_export', worker)
    response = client.post('/api/forensics/ingest', data={'file': (io.BytesIO(signature + bytes(100)), name)})
    assert response.status_code == 413
    assert response.json['error']['code'] == 'PARSER_BYTE_LIMIT'
    assert '64 bytes' in response.json['error']['message']
    assert 'HTTP upload limit' in response.json['error']['message']
    assert response.json['overall_scan_status'] == 'SKIPPED_LIMIT'
    assert not response.json.get('persisted')
    worker.assert_not_called()
