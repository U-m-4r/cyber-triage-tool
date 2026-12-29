import io

import pytest

from forensics import disk_image, yara_scanner

pytestmark = [pytest.mark.integration, pytest.mark.skipif(not yara_scanner.AVAILABLE, reason='Requires YARA')]
URL = '/api/forensics/rules'
MARKER = 'rule LabMarker { strings: $a = "LabReceipt" condition: $a }'


def update(client, state, text, name=None, enabled=True, status=200):
    response = client.post(URL, json={
        'revision': state['revision'], 'base_id': state['base_id'],
        'name': name, 'enabled': enabled, 'text': text,
    })
    assert response.status_code == status, response.json
    return response.json.get('yara')


def test_manage_defaults_and_custom_rules(mongo_app):
    client = mongo_app.test_client()
    initial = client.get(URL).json['yara']
    assert initial['compiled_rules'] == 5
    assert all(rule['text'] for rule in initial['rules'])
    rule = initial['rules'][0]
    disabled = update(client, initial, rule['text'], rule['name'], False)
    assert disabled['compiled_rules'] == 4
    update(client, initial, MARKER, status=409)
    restored = update(client, disabled, rule['original'], rule['name'])
    assert restored['ruleset_id'] == initial['ruleset_id']
    state = update(client, restored, MARKER)
    assert state['compiled_rules'] == 6
    for invalid in (MARKER, 'rule Broken {', MARKER + ' rule Extra { condition: true }',
                    'rule Example { condition: true } include "other.yar"', 'private rule Hidden {condition:true}'):
        update(client, state, invalid, status=400)
    assert mongo_app.test_client().get(URL).json['yara'] == state
    case_id = client.post('/api/cases', json={'title': 'YARA edits'}).json['id']

    def upload():
        response = client.post('/api/ingest', data={'caseId': case_id, 'kind': 'file',
            'file': (io.BytesIO(b'FilePath,FileSizeBytes\n/LabReceipt.txt,22\n'), 'inventory.csv')})
        assert response.status_code == 200, response.json
        return response.json

    positive = upload()
    assert positive['iocs'][0]['rule'] == 'LabMarker'
    assert positive['screening']['yara']['identifier'] == state['ruleset_id']
    edited = update(client, state, MARKER.replace('LabReceipt', 'OtherText'), 'LabMarker')
    negative = upload()
    assert negative['intake_id'] != positive['intake_id']
    assert not negative['iocs']
    assert edited['ruleset_id'] == negative['screening']['yara']['identifier']
    assert client.get('/api/cases/' + case_id).json['counts']['iocs'] == 1
    assert yara_scanner.inventory()['compiled_rules'] == 5


def test_disk_worker_receives_custom_rules(mongo_app, tmp_path):
    if not disk_image.AVAILABLE:
        pytest.skip('Requires disk parser')
    from scripts.verify_file_yara import make_fixture, MARKER as disk_marker
    image, _ = make_fixture(tmp_path)
    client = mongo_app.test_client()
    text = MARKER.replace('LabReceipt', disk_marker.decode())
    state = update(client, client.get(URL).json['yara'], text)
    for expected in (1, 0):
        with image.open('rb') as stream:
            response = client.post('/api/forensics/ingest', data={'file': (stream, image.name)})
        response.request.environ['wsgi.input'].close()
        response.close()
        assert response.status_code == 200, response.json
        scan = response.json['disk_scan']
        assert scan['ruleset_id'] == state['ruleset_id']
        assert scan['files_with_yara_matches'] == expected
        if expected:
            state = update(client, state, text, 'LabMarker', False)


def test_default_override_and_empty_ruleset(mongo_app):
    client = mongo_app.test_client()
    state = client.get(URL).json['yara']
    original = state['rules'][0]
    replacement = MARKER.replace('LabMarker', original['name'])
    state = update(client, state, replacement, original['name'])
    assert state['rules'][0]['original'] == original['text']
    assert state['rules'][0]['text'] == replacement
    for remaining, rule in zip(range(4, -1, -1), state['rules']):
        state = update(client, state, rule['text'], rule['name'], False)
        assert state['compiled_rules'] == remaining
    response = client.post('/api/ingest', data={'kind': 'file',
        'file': (io.BytesIO(b'FilePath,FileSizeBytes\n/LabReceipt.txt,22\n'), 'inventory.csv')})
    assert response.json['screening']['yara']['status'] == 'UNAVAILABLE'
