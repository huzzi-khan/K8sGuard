from contextlib import contextmanager
from copy import deepcopy

import pytest
from fastapi.testclient import TestClient
from kubernetes.client.exceptions import ApiException

from app import lab_policy_actions as actions
from app.evidence_store import put, transaction
from app.main import app


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    path = str(tmp_path / 'evidence.db')
    monkeypatch.setenv('K8SGUARD_STATE_DB', path)
    monkeypatch.setenv('K8SGUARD_LAB_CONTROL_TOKEN', 'test-token')
    monkeypatch.setenv('K8SGUARD_LAB_REVIEWER', 'test-reviewer')
    monkeypatch.setenv('K8SGUARD_ENABLE_LAB_WRITES', '1')
    monkeypatch.setattr(actions, 'fresh', lambda *_: None)
    monkeypatch.setattr(actions, 'checked_binding', lambda *_: None)
    monkeypatch.setattr(actions, 'probe', lambda expected: expected)

    @contextmanager
    def credentials(_):
        yield object()

    monkeypatch.setattr(actions, 'credentials', credentials)
    state = {'live': {'metadata': {'uid': 'uid', 'resourceVersion': '1'}, 'rules': ['before']},
             'writes': 0, 'mode': 'normal'}

    def read(_):
        return deepcopy(state['live'])

    def replace(_, body, dry_run):
        if dry_run:
            if state['mode'] == 'rejected':
                raise ApiException(status=422)
            if state['mode'] == 'concurrent':
                state['live']['metadata']['resourceVersion'] = '2'
            return deepcopy(body)
        if state['live']['metadata']['resourceVersion'] != body['metadata']['resourceVersion']:
            raise ApiException(status=409)
        state['writes'] += 1
        state['live'] = deepcopy(body)
        state['live']['metadata']['resourceVersion'] = str(int(body['metadata']['resourceVersion']) + 1)
        if state['mode'] == 'lost_reply':
            raise OSError('connection closed')
        return deepcopy(state['live'])

    monkeypatch.setattr(actions, 'read_role', read)
    monkeypatch.setattr(actions, 'replace', replace)
    with transaction(path) as db:
        put(db, 'approval', 'one', {'prior': state['live'], 'review_id': 'review',
                                   'approved_at': actions.now().isoformat(),
                                   'proposal': {'proposed_role': {'rules': ['after']}, 'reviewed_binding': {}}})
    with TestClient(app, headers={'X-Lab-Control-Token': 'test-token'}) as api:
        yield api, '/api/lab-policy-actions/approvals/one', state


@pytest.mark.parametrize('mode,http', [('rejected', '422'), ('concurrent', '409')])
def test_rejection_and_concurrent_version_never_overwrite(fixture, mode, http):
    api, route, state = fixture
    state['mode'] = mode
    result = api.post(route + '/apply')
    assert result.status_code == 409
    assert http in result.json()['detail']
    assert state['live']['rules'] == ['before']
    assert state['writes'] == 0
    history = api.get(route).json()
    assert history['apply'] is None and history['failures'][0]['status'] == 409


def test_retry_recovers_committed_write_without_repeating_it(fixture):
    api, route, state = fixture
    state['mode'] = 'lost_reply'
    assert api.post(route + '/apply').status_code == 503
    assert state['writes'] == 1
    state['mode'] = 'normal'
    applied = api.post(route + '/apply')
    assert applied.status_code == 200
    assert applied.json()['role']['rules'] == ['after']
    assert state['writes'] == 1
    rollback = api.post(route + '/rollback')
    assert rollback.status_code == 200
    assert rollback.json()['role']['rules'] == ['before']
    assert api.post(route + '/rollback').json() == rollback.json()
    assert state['writes'] == 2


def test_default_write_endpoints_are_disabled(monkeypatch):
    monkeypatch.delenv('K8SGUARD_ENABLE_LAB_WRITES', raising=False)
    assert TestClient(app).post('/api/lab-policy-actions/approvals/one/apply').status_code == 503
