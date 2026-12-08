"""HTTP-level smoke tests for the complete offline scan workflow."""
from datetime import datetime
from pathlib import Path
from fastapi.testclient import TestClient
from app.main import app, scans

client = TestClient(app)
FIXTURE = Path(__file__).resolve().parents[2] / 'fixtures' / 'operator_and_paths.yaml'

def test_upload_and_retrieve_scan():
    response = client.post('/api/scans/manifests', files={'file': ('fixture.yaml', FIXTURE.read_bytes(), 'application/yaml')})
    assert response.status_code == 200, response.text
    result = response.json()
    assert result['scan_id'] in scans
    assert result['resources'] > 0
    assert isinstance(result['nodes'], list)
    assert isinstance(result['attack_transitions'], list)
    assert isinstance(result['cis_checks'], list)
    sid = result['scan_id']
    assert client.get(f'/api/scans/{sid}').json()['scan_id'] == sid
    assert client.get(f'/api/scans/{sid}/graph').json()['nodes'] == result['nodes']
    assert client.get(f'/api/scans/{sid}/findings').json() == result['findings']

def test_invalid_yaml_rejected():
    response = client.post('/api/scans/manifests', files={'file': ('bad.yaml', b'not: [valid', 'application/yaml')})
    assert response.status_code == 422

def test_missing_scan_is_404():
    assert client.get('/api/scans/missing-id').status_code == 404

def test_saved_graph_keeps_native_workload_uids_when_collected():
    manifest = """apiVersion: v1
kind: Pod
metadata: {name: reader, namespace: demo, uid: reader-uid}
---
apiVersion: batch/v1
kind: Job
metadata: {name: uploaded-job, namespace: demo}
---
apiVersion: example.test/v1
kind: Pod
metadata: {name: custom, namespace: demo, uid: custom-uid}
"""
    response = client.post('/api/scans/manifests', files={'file': ('workloads.yaml', manifest)})
    assert response.status_code == 200, response.text
    graph = client.get(f"/api/scans/{response.json()['scan_id']}/graph").json()
    nodes = {node['id']: node for node in graph['nodes']}
    assert nodes['Pod/demo/reader']['uid'] == 'reader-uid'
    assert 'uid' not in nodes['Job/demo/uploaded-job']
    assert 'uid' not in nodes['Pod.example.test/demo/custom']

def test_frontend_origins_allowed():
    for origin in ('http://localhost:5173', 'http://127.0.0.1:5173'):
        response = client.options('/api/scans/manifests', headers={
            'Origin':origin,
            'Access-Control-Request-Method':'POST',
            'Access-Control-Request-Headers':'content-type'})
        assert response.status_code == 200
        assert response.headers.get('access-control-allow-origin') == origin


def test_upload_coverage_reports_input_scope_and_omits_secret_values():
    manifest = """apiVersion: v1
kind: Secret
metadata:
  name: example
  namespace: demo
data:
  token: cHJpdmF0ZS10b2tlbg==
stringData:
  password: private-password
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: example
  namespace: demo
"""
    response = client.post('/api/scans/manifests', files={'file': ('fixture.yaml', manifest)})
    assert response.status_code == 200
    result = response.json()
    coverage = result['coverage']
    assert coverage['source'] == 'manifest_upload'
    assert coverage['scope'] == 'submitted_manifests'
    assert 'context' not in coverage
    assert datetime.fromisoformat(coverage['scanned_at']).utcoffset().total_seconds() == 0
    assert coverage['resource_types'] == [
        {'api_version': 'apps/v1', 'kind': 'Deployment', 'status': 'provided', 'count': 1},
        {'api_version': 'v1', 'kind': 'Secret', 'status': 'provided', 'count': 1},
    ]
    saved = client.get('/api/scans/' + result['scan_id'])
    assert saved.json() == result
    assert 'private-password' not in saved.text
    assert 'cHJpdmF0ZS10b2tlbg==' not in saved.text
