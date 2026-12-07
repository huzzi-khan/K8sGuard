from pathlib import Path

import pytest

from app.scanner import analyze, parse_manifests


FIXTURE = Path(__file__).resolve().parents[2] / 'fixtures' / 'operator_reference_evidence.yaml'


def objects():
    return parse_manifests(FIXTURE.read_bytes())


def test_two_namespaces_can_legitimately_reference_a_shared_issuer():
    data = analyze(objects())
    edges = [edge for edge in data['edges'] if edge['target'] == 'ClusterIssuer/cluster/shared-issuer']
    assert {edge['source'] for edge in edges} == {
        'Certificate/team-a/shared-certificate', 'Certificate/team-b/shared-certificate',
    }
    assert all(edge['reference_outcome'] == 'expected' and edge['security_state'] == 'unassessed' for edge in edges)
    assert not any(finding['rule'] == 'CROSS_SCOPE_OPERATOR_REFERENCE' for finding in data['findings'])


@pytest.mark.parametrize('status, visibility', [
    ('read', 'not_in_list'), ('denied', 'denied'), ('unavailable', 'unavailable'),
    ('incomplete', 'incomplete'), ('not_requested', 'not_requested'),
])
def test_missing_namespaced_issuer_respects_target_visibility(status, visibility):
    docs = objects()
    docs.append({
        'apiVersion': 'cert-manager.io/v1', 'kind': 'Issuer',
        'metadata': {'name': 'missing-issuer', 'namespace': 'team-b'},
    })
    coverage = {'source': 'live_cluster', 'resource_types': [{'resource': 'issuers', 'status': status}]}
    data = analyze(docs, coverage=coverage)
    reference = next(ref for ref in data['operator_references'] if ref['name'] == 'missing-issuer')
    assert reference['expected_target'] == 'Issuer/team-a/missing-issuer'
    assert reference['target'] is None
    assert reference['target_visibility'] == visibility
    assert reference['outcome'] == 'unresolved'
    assert ('cannot determine' in reference['reason']) == (status != 'read')
    assert not any(edge['source'] == reference['source'] for edge in data['edges'])


def test_manifest_absence_does_not_establish_cluster_absence():
    reference = next(ref for ref in analyze(objects())['operator_references'] if ref['name'] == 'missing-issuer')
    assert reference['target_visibility'] == 'not_in_snapshot'
    assert reference['target_namespace'] == 'team-a'
    assert reference['reason'].endswith('existence in the cluster is unknown.')


@pytest.mark.parametrize('conditions, outcome', [
    ([{'namespaces': ['team-b']}, {'namespaces': ['team-c']}], 'configuration_concern'),
    ([{'namespaces': ['team-b']}, {'namespaces': ['team-a']}], 'expected'),
    ([{'namespaces': ['team-b']}, {'namespaceSelector': {}}], 'expected'),
    ([{'namespaces': ['team-b'], 'namespaceRegexes': ['.*']}], 'expected'),
    ([{'namespaces': ['team-b']}, {}], 'expected'),
    ([], 'expected'),
])
def test_store_concern_requires_every_namespace_condition_to_exclude_the_source(conditions, outcome):
    docs = objects()
    store = next(obj for obj in docs if obj['kind'] == 'ClusterSecretStore')
    store['spec']['conditions'] = conditions
    data = analyze(docs)
    reference = next(ref for ref in data['operator_references'] if ref['kind'] == 'ClusterSecretStore')
    assert reference['target'] == 'ClusterSecretStore/cluster/team-b-store'
    assert reference['outcome'] == outcome
    edge = next(edge for edge in data['edges'] if edge['target'] == reference['target'])
    assert edge['security_state'] == ('review' if outcome == 'configuration_concern' else 'unassessed')
    if outcome == 'configuration_concern':
        assert reference['condition_evidence']['allowed_namespaces'] == ['team-b', 'team-c']


def test_beta_external_secret_resolves_a_local_store_v1_with_the_documented_default():
    docs = [
        {'apiVersion': 'external-secrets.io/v1beta1', 'kind': 'ExternalSecret', 'metadata': {'name': 'app', 'namespace': 'lab'},
         'spec': {'secretStoreRef': {'name': 'shared'}, 'dataFrom': [{'sourceRef': {'storeRef': {'name': 'ignored'}}}]}},
        {'apiVersion': 'external-secrets.io/v1', 'kind': 'SecretStore', 'metadata': {'name': 'shared', 'namespace': 'lab'}},
    ]
    records = analyze(docs)['operator_references']
    assert len(records) == 1
    assert records[0]['target'] == 'SecretStore/lab/shared'
    assert records[0]['target_api_version'] == 'external-secrets.io/v1'
    assert records[0]['source_api_version'] == 'external-secrets.io/v1beta1'


def test_lookalike_fields_and_external_issuer_groups_do_not_create_guessed_edges():
    docs = objects()
    docs[0]['spec']['issuerRef']['group'] = 'example.test'
    docs.append({
        'apiVersion': 'example.test/v1', 'kind': 'Example', 'metadata': {'name': 'lookalike'},
        'spec': {'issuerRef': {'kind': 'ClusterIssuer', 'name': 'shared-issuer'}},
    })
    result = analyze(docs)
    row = next(ref for ref in result['operator_references'] if ref['source'] == 'Certificate/team-a/shared-certificate')
    assert row['target_visibility'] == 'unsupported'
    assert row['target'] is None
    assert not any(ref['source'].endswith('/lookalike') for ref in result['operator_references'])
