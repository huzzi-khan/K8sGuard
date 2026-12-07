"""Verify collector resource identity without requiring a live Kubernetes cluster."""
import pytest
from app.cluster_collect import RESOURCE_TYPES, Snapshot, collect_operator_resources, normalize_resource

@pytest.mark.parametrize('collection,kind,api_version', [
    (key, *value) for key, value in RESOURCE_TYPES.items()
])
def test_resource_api_identity(collection, kind, api_version):
    item = {'metadata': {'name': 'sample'}}
    result = normalize_resource(item, collection)
    assert result['kind'] == kind
    assert result['apiVersion'] == api_version
    assert 'kind' not in item  # no mutation of input


def test_existing_resource_type_is_preserved():
    item = {'kind': 'Custom', 'apiVersion': 'example.io/v1', 'metadata': {'name': 'sample'}}
    result = normalize_resource(item, 'pods')
    assert result['kind'] == 'Custom'
    assert result['apiVersion'] == 'example.io/v1'


def test_operator_collection_is_allowlisted_and_reports_visibility():
    from kubernetes.client.exceptions import ApiException

    class CustomAPI:
        def __init__(self):
            self.calls = []

        def list_cluster_custom_object(self, group, version, plural, *, _request_timeout):
            self.calls.append((group, version, plural))
            if plural == 'certificates':
                raise ApiException(status=404)
            if plural == 'clusterissuers':
                raise ApiException(status=403, reason='internal detail')
            if version == 'v1' and group == 'external-secrets.io':
                raise ApiException(status=404)
            if plural == 'externalsecrets':
                return {'items': [{
                    'metadata': {'name': 'demo', 'namespace': 'lab', 'annotations': {'private': 'ignored'}},
                    'spec': {'secretStoreRef': {'name': 'store', 'kind': 'ClusterSecretStore'},
                             'data': [{'remoteRef': {'key': 'ignored'}}]},
                }]}
            return {'items': []}

    api = CustomAPI()
    snapshot = Snapshot('kind-example')
    collect_operator_resources(snapshot, api)
    assert {plural for _, _, plural in api.calls} == {
        'certificates', 'issuers', 'clusterissuers', 'externalsecrets', 'secretstores', 'clustersecretstores',
    }
    assert snapshot.errors == [
        'certificates.cert-manager.io: API unavailable in supported versions (v1)',
        'clusterissuers.cert-manager.io: Kubernetes API HTTP 403',
    ]
    rows = {row['resource']: row for row in snapshot.resource_types}
    assert rows['certificates']['status'] == 'unavailable'
    assert rows['clusterissuers']['status'] == 'denied'
    assert rows['clusterissuers']['scope'] == 'cluster'
    assert rows['issuers']['status'] == 'read'
    assert rows['issuers']['count'] == 0
    assert rows['externalsecrets']['api_version'] == 'external-secrets.io/v1beta1'
    assert snapshot.resources == [{
        'apiVersion': 'external-secrets.io/v1beta1',
        'kind': 'ExternalSecret',
        'metadata': {'name': 'demo', 'namespace': 'lab'},
        'spec': {'secretStoreRef': {'name': 'store', 'kind': 'ClusterSecretStore'}},
    }]


def test_cli_exports_snapshot_coverage(monkeypatch, tmp_path):
    import json
    import sys

    from app import cluster_collect

    snapshot = Snapshot('kind-example')
    snapshot.record('pods', 'Pod', 'v1', 'read')
    monkeypatch.setattr(cluster_collect, 'collect_snapshot', lambda context, include_operators: snapshot)
    report = tmp_path / 'scan.json'
    monkeypatch.setattr(sys, 'argv', ['cluster_collect', '--context', 'kind-example', '--output', str(report)])
    cluster_collect.main()
    result = json.loads(report.read_text())
    assert result['source'] == 'live_cluster_snapshot'
    assert result['resources'] == 0
    assert result['collection_partial'] is False
    assert result['coverage'] == snapshot.coverage()


def test_store_projection_preserves_only_explicit_namespace_conditions():
    from app.cluster_collect import project_operator

    raw = {'metadata': {'name': 'shared', 'annotations': {'hidden': 'discard'}}, 'spec': {
        'conditions': [{'namespaces': ['team-a']}],
        'provider': {'raw': 'discard'}, 'credentials': 'discard',
    }, 'status': {'raw': 'discard'}}
    result = project_operator(raw, 'ClusterSecretStore', 'external-secrets.io/v1', None)
    assert result == {
        'apiVersion': 'external-secrets.io/v1', 'kind': 'ClusterSecretStore',
        'metadata': {'name': 'shared'}, 'spec': {'conditions': [{'namespaces': ['team-a']}]},
    }
    raw['spec']['conditions'].append({'namespaceSelector': {'matchLabels': {'fixture': 'enabled'}}})
    assert project_operator(raw, 'ClusterSecretStore', 'external-secrets.io/v1', None)['spec'] == {}
