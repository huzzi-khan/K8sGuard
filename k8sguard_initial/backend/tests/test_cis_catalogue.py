from app.cis_catalogue import local_indicator, reference_scope
from app.scanner import analyze


def test_kind_reference_edition_and_distribution_are_separate_from_the_audit_status():
    scope = reference_scope()
    assert scope['reference_edition'] == '2.0.1'
    assert scope['reference_distribution'] == 'Upstream Kubernetes'
    assert scope['reference_versions'] == ['1.34', '1.35']
    assert scope['reference_scope_url'].startswith('https://www.cisecurity.org/insights/')
    assert scope['benchmark_version'] is None
    assert scope['assessment_status'] == 'unassessed'


def test_secret_access_indicator_has_rationale_and_limits_and_no_control_number():
    docs = [{'apiVersion': 'rbac.authorization.k8s.io/v1', 'kind': 'Role',
             'metadata': {'name': 'secrets', 'namespace': 'demo'},
             'rules': [{'apiGroups': [''], 'resources': ['secrets'], 'verbs': ['get']}]}]
    data = analyze(docs)
    mapping = next(f['cis_kubernetes'][0] for f in data['findings'] if f['rule'] == 'RBAC_SECRET_READ')
    assert mapping == local_indicator('secrets_access')
    assert mapping['control_id'] is None
    assert mapping['mapping_status'] == 'local_static_indicator'
    assert 'Secret reads' in mapping['rationale']
    assert 'complete RBAC visibility' in mapping['limits']


def test_privileged_local_indicator_and_missing_fields_leave_cis_unassessed():
    docs = [{'apiVersion': 'v1', 'kind': 'Pod', 'metadata': {'name': 'p', 'namespace': 'demo'},
             'spec': {'containers': [{'name': 'c', 'image': 'nginx', 'securityContext': {'privileged': True}}]}}]
    result = analyze(docs)
    checks = {check['rule_id']: check for check in result['cis_checks']}
    assert checks['K8SG-CIS-PRIVILEGED']['status'] == 'fail'
    assert checks['K8SG-CIS-PRIVILEGED']['local_result'] == 'indicator_present'
    assert checks['K8SG-CIS-HOSTPID']['local_result'] == 'unassessed'
    assert all(c['cis_control_id'] is None and c['assessment_status'] == 'unassessed' for c in checks.values())
    assert result['frameworks']['cis_kubernetes']['status'] == 'local_indicators_only'
