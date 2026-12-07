from app.security_assessment import assess_graph
from app.scanner import analyze, parse_manifests
from pathlib import Path

BASE = Path(__file__).resolve().parents[2] / 'fixtures'


def test_effective_rbac_finding_attaches_to_authorization_edge():
    data = analyze(parse_manifests((BASE / 'insecure.yaml').read_bytes()))
    related = [a for a in data['graph_assessments'] if a['rule'].startswith('EFFECTIVE_')]
    assert related
    for assessment in related:
        assert assessment['target_type'] == 'edge'
        assert assessment['target']['source'].split('/')[0] in ('RoleBinding', 'ClusterRoleBinding')
        assert assessment['evidence'].get('scope') is not None
    assert any(e['security_state'] == 'risk' for e in data['edges'])


def test_risk_is_not_automatically_assigned_to_ordinary_relationships():
    docs = [{'apiVersion':'v1', 'kind':'Pod', 'metadata':{'name':'ordinary','namespace':'demo'},
             'spec':{'containers':[{'name':'web','image':'nginx'}]}}]
    data = analyze(docs)
    use_edges = [e for e in data['edges'] if e.get('relation') == 'uses_service_account']
    assert use_edges and all(e['security_state'] == 'unassessed' for e in use_edges)


def test_store_namespace_exclusion_is_a_conditional_assessment():
    data = analyze(parse_manifests((BASE / 'operator_reference_evidence.yaml').read_bytes()))
    assessments = [a for a in data['graph_assessments'] if a['rule'] == 'CLUSTER_SECRET_STORE_NAMESPACE_EXCLUDED']
    assert len(assessments) == 1
    assert assessments[0]['classification'] == 'conditional_review'
    assert assessments[0]['target_type'] == 'edge'
    assert assessments[0]['interpretation'] == 'The store’s explicit namespace conditions exclude team-a.'


def test_assessments_include_no_fabricated_cis_control_ids():
    data = analyze(parse_manifests((BASE / 'insecure.yaml').read_bytes()))
    for a in data['graph_assessments']:
        assert all(mapping.get('benchmark_version') is None for mapping in a['cis_kubernetes'])
        assert all(mapping.get('mapping_status', '').endswith('pending_v2.1_primary_review') or mapping.get('control_id') is None for mapping in a['cis_kubernetes'])


def test_secret_read_evidence_identifies_the_observed_binding_subject_and_rule():
    data = analyze(parse_manifests((BASE / 'operator_and_paths.yaml').read_bytes()))
    finding = next(f for f in data['findings'] if f['rule'] == 'EFFECTIVE_SECRET_READ')
    explanation = finding['explanation']
    assert finding['severity'] == 'high'
    assert explanation['confidence'] == 'configuration_evidence'
    assert explanation['scope'] == 'app-ns'
    assert 'sensitive material' in explanation['severity_reason']
    sources = {source['field']: source for source in explanation['sources']}
    assert sources['roleRef']['object'] == 'RoleBinding/app-ns/secret-access'
    assert sources['roleRef']['value']['name'] == 'secrets-reader'
    assert sources['subjects[0]']['value'] == {
        'kind': 'ServiceAccount', 'namespace': 'app-ns', 'name': 'scanning-bot',
    }
    assert sources['metadata.name']['observed'] is True
    assert sources['rules[0]'] == {
        'object': 'Role/app-ns/secrets-reader', 'field': 'rules[0]', 'observed': True,
        'value': {'apiGroups': [''], 'resources': ['secrets'], 'verbs': ['get', 'list'], 'resourceNames': []},
    }
    grant = next(edge for edge in data['edges'] if edge['relation'] == 'grants_role')
    assert grant['security_state'] == 'risk'
    account_ref = next(edge for edge in data['edges'] if edge['relation'] == 'uses_service_account')
    assert account_ref['security_state'] == 'unassessed'
    assert account_ref['assessment_ids'] == []


def test_visible_secret_read_rule_is_conditional_when_the_subject_is_unresolved():
    docs = parse_manifests((BASE / 'operator_and_paths.yaml').read_bytes())
    data = analyze([obj for obj in docs if obj['kind'] != 'ServiceAccount'])
    finding = next(f for f in data['findings'] if f['rule'] == 'EFFECTIVE_SECRET_READ')
    assert finding['severity'] == 'high'
    assert finding['explanation']['confidence'] == 'conditional'
    assert finding['explanation']['sources'][-1]['observed'] is False
    assessment = next(a for a in data['graph_assessments'] if a['finding_id'] == finding['id'])
    assert assessment['classification'] == 'conditional_review'
    assert any(edge['security_state'] == 'review' and assessment['id'] in edge['assessment_ids']
               for edge in data['edges'])


def test_unresolved_role_has_no_secret_read_finding():
    docs = parse_manifests((BASE / 'operator_and_paths.yaml').read_bytes())
    data = analyze([obj for obj in docs if obj['kind'] != 'Role'])
    assert not any(f['rule'] == 'EFFECTIVE_SECRET_READ' for f in data['findings'])
    assert any(entry['reference'] == 'Role/app-ns/secrets-reader' for entry in data['unresolved_references'])
    edge = next(edge for edge in data['edges'] if edge['relation'] == 'grants_role')
    assert edge['security_state'] == 'unassessed'
    assert 'highest_severity' not in edge


def test_privileged_container_explanation_records_exact_template_field():
    docs = parse_manifests(b"""
apiVersion: batch/v1
kind: CronJob
metadata: {name: scheduled, namespace: demo}
spec:
  jobTemplate:
    spec:
      template:
        spec:
          initContainers:
            - name: ordinary
              securityContext: {privileged: false}
            - name: setup
              securityContext: {privileged: true}
          containers:
            - name: main
              env: [{name: PRIVATE_SETTING, value: omit-me}]
""")
    result = analyze(docs)
    findings = [f for f in result['findings'] if f['rule'] == 'PRIVILEGED_CONTAINER']
    assert findings
    for finding in findings:
        assert finding['severity'] == 'critical'
        assert finding['explanation']['confidence'] == 'configuration_evidence'
        assert finding['explanation']['sources'] == [{
            'object': 'CronJob/demo/scheduled', 'container': 'setup',
            'field': 'spec.jobTemplate.spec.template.spec.initContainers[1].securityContext.privileged',
            'observed': True, 'value': True,
        }]
        assert 'omit-me' not in str(finding)
