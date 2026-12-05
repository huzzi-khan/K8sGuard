"""Verify collector resource identity without requiring a live Kubernetes cluster."""
import pytest
from app.cluster_collect import RESOURCE_TYPES, normalize_resource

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
    from app.cluster_collect import collect_operator_resources

    class CustomAPI:
        def __init__(self):
            self.calls = []

        def list_cluster_custom_object(self, group, version, plural, *, _request_timeout):
            self.calls.append((group, version, plural))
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
    objects, errors = collect_operator_resources(api)
    assert {plural for _, _, plural in api.calls} == {
        'certificates', 'issuers', 'clusterissuers', 'externalsecrets', 'secretstores', 'clustersecretstores',
    }
    assert errors == ['clusterissuers.cert-manager.io: Kubernetes API HTTP 403']
    assert objects == [{
        'apiVersion': 'external-secrets.io/v1beta1',
        'kind': 'ExternalSecret',
        'metadata': {'name': 'demo', 'namespace': 'lab'},
        'spec': {'secretStoreRef': {'name': 'store', 'kind': 'ClusterSecretStore'}},
    }]
