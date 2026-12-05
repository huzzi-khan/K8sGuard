import json
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.main import app
from app.runtime_baseline import router

FIXTURE = Path(__file__).resolve().parents[2] / 'fixtures' / 'runtime_baseline_synthetic.json'


@pytest.fixture
def client():
    instance = FastAPI()
    instance.include_router(router)
    return TestClient(instance)


def post(client, data):
    return client.post('/api/baselines', files={'file': ('baseline.json', data, 'application/json')})


def test_runtime_endpoints_are_mounted():
    assert TestClient(app).get('/api/baselines/current').status_code == 200


def test_no_report_is_an_empty_state(client):
    response = client.get('/api/baselines/current')
    assert response.status_code == 200
    assert response.json() is None


def test_import_preserves_distinct_workload_evidence_and_unknowns(client):
    response = post(client, FIXTURE.read_bytes())
    assert response.status_code == 200, response.text
    report = response.json()
    assert report == client.get('/api/baselines/current').json()
    assert report['schema_version'] == 1
    assert report['audit_source'] == 'synthetic/audit'
    assert report['falco_source'] == 'synthetic/falco'
    assert report['observed_permission_uses'] == 2
    workload, = report['workloads']
    assert workload['workload']['uid'] == 'cron'
    assert workload['api_permission_uses'] == 1
    assert workload['audit'][0]['attribution']['status'] == 'verified'
    assert any(slot['run_observed'] for slot in workload['scheduling']['configuration']['scheduled_opportunities'])
    assert workload['scheduling']['observed_runs'][0]['job']['name'] == 'nightly-1'
    assert workload['process'][0]['process_name'] == 'cat'
    assert workload['tcp'][0]['destination_port'] == 8080
    assert report['unattributed_audit'][0]['attribution']['reason'] == 'pod_uid_unavailable'
    assert report['unattributed_falco'][0]['attribution']['reason'] == 'insufficient_identity_metadata'


def test_invalid_import_preserves_the_previous_report(client):
    assert post(client, b'broken').status_code == 422
    saved = post(client, FIXTURE.read_bytes()).json()
    wrong = json.loads(FIXTURE.read_bytes())
    wrong['workloads'][0]['tcp_connect_observations'] = 2
    response = post(client, json.dumps(wrong))
    assert response.status_code == 422
    assert response.json()['detail'] == 'Workload counts do not match the evidence'
    assert client.get('/api/baselines/current').json() == saved


def test_empty_workload_report_can_still_carry_coverage(client):
    empty = json.loads(FIXTURE.read_bytes())
    empty['workloads'] = []
    empty['audit'].update(events=[], observed_permission_uses=0)
    empty['audit']['schedule_context']['event_attribution'] = []
    empty['falco']['events'] = []
    result = post(client, json.dumps(empty))
    assert result.status_code == 200
    assert result.json()['workloads'] == []
    assert result.json()['coverage_limits']
