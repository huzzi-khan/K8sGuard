from pathlib import Path

import pytest

from app import frameworks
from app.scanner import analyze, parse_manifests


BASE = Path(__file__).resolve().parents[2] / 'fixtures'


def scan(name):
    return analyze(parse_manifests((BASE / name).read_bytes()))


def finding(result, rule):
    return next(item for item in result['findings'] if item['rule'] == rule)


def test_privileged_workload_is_a_relevant_condition_and_keeps_semantic_annotations():
    result = scan('insecure.yaml')
    mapping, = finding(result, 'PRIVILEGED_CONTAINER')['mitre_attack']
    assert mapping['technique_id'] == 'T1611'
    assert mapping['relationship'] == 'relevant_condition'
    assert mapping['url'] == 'https://attack.mitre.org/techniques/T1611/'
    assert 'privileged' in mapping['rationale']
    assert 'host access remain unobserved' in mapping['limits']
    edges = [edge for edge in result['edges'] if edge['relation'] == 'potential_attack_technique']
    assert edges and all(edge['semantic_only'] and edge['security_state'] == 'unassessed' for edge in edges)


def test_explicit_core_exec_grant_is_a_potential_behavior():
    result = scan('framework_reference_evidence.yaml')
    mapping, = finding(result, 'EFFECTIVE_POD_EXEC')['mitre_attack']
    assert mapping['technique_id'] == 'T1609'
    assert mapping['relationship'] == 'potential_behavior'
    assert mapping['url'] == 'https://attack.mitre.org/techniques/T1609/'
    assert 'pods/exec' in mapping['rationale']
    assert 'unobserved' in mapping['limits']


@pytest.mark.parametrize(('groups', 'resources', 'verbs'), [
    ([''], ['pods/attach'], ['create']),
    (['*'], ['pods/exec'], ['create']),
    ([''], ['*'], ['create']),
    ([''], ['pods/exec'], ['*']),
])
def test_broader_permissions_do_not_inherit_the_specific_exec_reference(groups, resources, verbs):
    assert frameworks.tag('EFFECTIVE_POD_EXEC', {
        'apiGroups': groups, 'resources': resources, 'verbs': verbs,
    })['mitre_attack'] == []


def test_grants_and_transitions_stop_short_of_attributing_valid_account_use():
    result = scan('insecure.yaml')
    assert result['attack_paths'] and result['attack_transitions']
    assert finding(result, 'EFFECTIVE_SECRET_READ')['mitre_attack'] == []
    assert all(path['classification'] == 'capability_path' for path in result['attack_paths'])
    assert all(transition['mitre_technique'] is None for transition in result['attack_transitions'])
    assert 'T1078' not in str(result)


def test_findings_remain_actionable_without_a_framework_mapping():
    result = scan('framework_reference_evidence.yaml')
    item = finding(result, 'EFFECTIVE_RBAC_IMPERSONATE')
    assert item['mitre_attack'] == item['cis_kubernetes'] == []
    assert item['severity'] == 'critical'
    assert item['evidence']['binding'] == 'ClusterRoleBinding/cluster/identity-review-binding'
    assert item['evidence']['verbs'] == ['impersonate']
    assessment = next(a for a in result['graph_assessments'] if a['finding_id'] == item['id'])
    assert assessment['confidence'] == 'configuration_evidence'
    edge = next(edge for edge in result['edges'] if assessment['id'] in edge['assessment_ids'])
    assert edge['security_state'] == 'risk'


def test_graph_severity_and_evidence_do_not_depend_on_framework_labels(monkeypatch):
    result = scan('framework_reference_evidence.yaml')
    monkeypatch.setattr(frameworks, 'tag', lambda *_: {'mitre_attack': [], 'cis_kubernetes': []})
    without_frameworks = scan('framework_reference_evidence.yaml')
    assert [node for node in result['nodes'] if node['kind'] != 'MitreTechnique'] == without_frameworks['nodes']
    assert [edge for edge in result['edges'] if not edge.get('semantic_only')] == without_frameworks['edges']
    for left, right in zip(result['graph_assessments'], without_frameworks['graph_assessments'], strict=True):
        assert {key: val for key, val in left.items() if key not in {'mitre_attack', 'cis_kubernetes'}} == {
            key: val for key, val in right.items() if key not in {'mitre_attack', 'cis_kubernetes'}
        }
