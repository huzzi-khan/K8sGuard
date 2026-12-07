from contextlib import nullcontext
from datetime import datetime

import pytest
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


@pytest.mark.parametrize('role_status', ['denied', 'incomplete'])
def test_role_coverage_and_observed_evidence_are_independent(monkeypatch, role_status):
    binding = {
        'metadata': {'namespace': 'demo', 'name': 'binding'},
        'roleRef': {'apiGroup': 'rbac.authorization.k8s.io', 'kind': 'Role', 'name': 'unknown'},
        'subjects': [{'kind': 'ServiceAccount', 'namespace': 'demo', 'name': 'scanner'}],
    }
    role_list = ApiException(status=403) if role_status == 'denied' else {
        'metadata': {'continue': 'another-page'}, 'items': [{
            'metadata': {'namespace': 'demo', 'name': 'unknown'},
            'rules': [{'apiGroups': [''], 'resources': ['secrets'], 'verbs': ['get']}],
        }],
    }
    stub_lists(monkeypatch, {
        'list_service_account_for_all_namespaces': {'items': [{'metadata': {'namespace': 'demo', 'name': 'scanner'}}]},
        'list_role_binding_for_all_namespaces': {'items': [binding]},
        'list_role_for_all_namespaces': role_list,
    }, {'items': []})
    response = live_scan(monkeypatch)
    assert response.status_code == 200
    result = response.json()
    role = next(row for row in result['coverage']['resource_types'] if row['resource'] == 'roles')
    assert role['status'] == role_status
    findings = [finding for finding in result['findings'] if finding['rule'] == 'EFFECTIVE_SECRET_READ']
    edge = next(edge for edge in result['edges'] if edge['relation'] == 'grants_role')
    if role_status == 'denied':
        assert any(item['reference'] == 'Role/demo/unknown' for item in result['unresolved_references'])
        assert findings == []
        assert edge['security_state'] == 'unassessed'
        assert 'highest_severity' not in edge
    else:
        assert len(findings) == 1
        assert findings[0]['explanation']['confidence'] == 'configuration_evidence'
        assert edge['security_state'] == 'risk'
        assert edge['highest_severity'] == 'high'


def test_operator_reference_reports_target_list_denied(monkeypatch):
    class OperatorAPI:
        def list_cluster_custom_object(self, group, version, resource, *, _request_timeout):
            if resource == 'clusterissuers':
                raise ApiException(status=403, reason='private API detail')
            if resource == 'certificates':
                return {'items': [{
                    'metadata': {'name': 'source', 'namespace': 'demo'},
                    'spec': {'issuerRef': {'name': 'shared', 'kind': 'ClusterIssuer'}},
                }]}
            return {'items': []}

    stub_lists(monkeypatch, {}, {'items': []})
    monkeypatch.setattr(kube_client, 'CustomObjectsApi', lambda api: OperatorAPI())
    monkeypatch.setenv('K8SGUARD_LOCAL_SCAN_TOKEN', 'test-token')
    monkeypatch.setenv('K8SGUARD_CONTEXT', 'kind-example')
    monkeypatch.setenv('K8SGUARD_INCLUDE_OPERATORS', '1')
    response = client.post('/api/scans/live', headers={'X-Local-Scan-Token': 'test-token'})
    assert response.status_code == 200
    result = response.json()
    reference = result['operator_references'][0]
    assert reference['target_visibility'] == 'denied'
    assert reference['expected_target'] == 'ClusterIssuer/cluster/shared'
    assert reference['outcome'] == 'unresolved'
    assert reference['target'] is None
    assert 'private API detail' not in response.text
    assert not any(edge['relation'] == 'operator_reference' for edge in result['edges'])
