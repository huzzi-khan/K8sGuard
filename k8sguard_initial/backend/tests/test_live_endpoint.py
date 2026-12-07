from contextlib import nullcontext
from datetime import datetime

from fastapi.testclient import TestClient
from kubernetes import client as kube_client, config
from kubernetes.client.exceptions import ApiException
from app import main

client = TestClient(main.app, base_url='http://127.0.0.1')

def test_live_requires_token(monkeypatch):
    monkeypatch.setenv('K8SGUARD_LOCAL_SCAN_TOKEN', 'test-token')
    monkeypatch.setenv('K8SGUARD_CONTEXT', 'kind-example')
    assert client.post('/api/scans/live').status_code == 403
    assert client.post('/api/scans/live', headers={'X-Local-Scan-Token': 'wrong'}).status_code == 403

def stub_lists(monkeypatch, responses, default):
    class API:
        def __getattr__(self, name):
            def list_resources(*, _request_timeout):
                response = responses.get(name, default)
                if isinstance(response, Exception):
                    raise response
                return response
            return list_resources

    monkeypatch.setattr(config, 'new_client_from_config', lambda context: nullcontext(kube_client.ApiClient()))
    for api_type in ('CoreV1Api', 'AppsV1Api', 'BatchV1Api', 'NetworkingV1Api', 'RbacAuthorizationV1Api'):
        monkeypatch.setattr(kube_client, api_type, lambda api: API())


def live_scan(monkeypatch):
    monkeypatch.setenv('K8SGUARD_LOCAL_SCAN_TOKEN', 'test-token')
    monkeypatch.setenv('K8SGUARD_CONTEXT', 'kind-example')
    monkeypatch.setenv('K8SGUARD_INCLUDE_OPERATORS', '0')
    return client.post('/api/scans/live', headers={'X-Local-Scan-Token': 'test-token'})


def test_live_successful_empty_lists(monkeypatch):
    stub_lists(monkeypatch, {}, {'items': []})
    response = live_scan(monkeypatch)
    assert response.status_code == 200
    result = response.json()
    assert result['collection_partial'] is False
    assert result['collection_errors'] == []
    assert result['resources'] == 0
    assert result['nodes'] == []
    rows = result['coverage']['resource_types']
    assert sum(row['status'] == 'read' for row in rows) == 13
    assert sum(row['status'] == 'not_requested' for row in rows) == 6
    assert all(row['count'] == 0 for row in rows)


def test_live_unusable_denied_lists_report_coverage(monkeypatch):
    denied = ApiException(status=403, reason='private credential detail')
    stub_lists(monkeypatch, {}, denied)
    response = live_scan(monkeypatch)
    assert response.status_code == 503
    assert 'private credential detail' not in response.text
    result = response.json()
    assert result['detail'] == 'No resources collected; check kubeconfig/API access'
    assert result['collection_partial'] is True
    rows = result['coverage']['resource_types']
    assert sum(row['status'] == 'denied' for row in rows) == 13
    assert all(row['count'] == 0 for row in rows)


def test_live_partial_snapshot_keeps_graph_and_reports_gaps(monkeypatch):
    pod = {'metadata': {'namespace': 'demo', 'name': 'sample'}, 'spec': {
        'containers': [{'name': 'sample', 'env': [{'name': 'TOKEN', 'value': 'private-workload-token'}]}],
    }}
    stub_lists(monkeypatch, {
        'list_pod_for_all_namespaces': {'items': [pod], 'metadata': {'continue': 'private-cursor'}},
        'list_namespace': {},
        'list_job_for_all_namespaces': {'items': [{'metadata': {}}, None]},
        'list_network_policy_for_all_namespaces': ApiException(status=403, reason='private-denial'),
        'list_cluster_role': ApiException(status=503, reason='private-server-detail'),
    }, {'items': []})
    response = live_scan(monkeypatch)
    assert response.status_code == 200, response.text
    assert 'private-' not in response.text
    result = response.json()
    coverage = result['coverage']
    assert result['source'] == coverage['source'] == 'live_cluster'
    assert result['cluster_context'] == coverage['context'] == 'kind-example'
    assert coverage['scope'] == 'cluster'
    assert datetime.fromisoformat(coverage['scanned_at']).utcoffset().total_seconds() == 0
    assert result['collection_partial'] is True
    assert 'networkpolicies: Kubernetes API HTTP 403' in result['collection_errors']
    rows = {row['resource']: row for row in coverage['resource_types']}
    assert rows['pods'] == {
        'resource': 'pods', 'kind': 'Pod', 'api_version': 'v1', 'scope': 'all_namespaces',
        'status': 'incomplete', 'count': 1,
    }
    assert rows['namespaces']['status'] == 'incomplete'
    assert rows['jobs']['status'] == 'incomplete'
    assert rows['jobs']['count'] == 0
    assert rows['cronjobs']['status'] == 'read'
    assert rows['cronjobs']['count'] == 0
    assert rows['networkpolicies']['status'] == 'denied'
    assert rows['clusterroles']['status'] == 'unavailable'
    assert rows['clusterroles']['scope'] == 'cluster'
    assert result['resources'] == 1
    assert any(node['id'] == 'Pod/demo/sample' for node in result['nodes'])
    path = '/api/scans/' + result['scan_id']
    assert client.get(path).json() == result
    assert client.get(path + '/graph').json() == {'nodes': result['nodes'], 'edges': result['edges']}
    assert client.get(path + '/findings').json() == result['findings']


def test_live_requires_explicit_context(monkeypatch):
    monkeypatch.setenv('K8SGUARD_LOCAL_SCAN_TOKEN', 'test-token')
    monkeypatch.delenv('K8SGUARD_CONTEXT', raising=False)
    response = client.post('/api/scans/live', headers={'X-Local-Scan-Token': 'test-token'})
    assert response.status_code == 503
