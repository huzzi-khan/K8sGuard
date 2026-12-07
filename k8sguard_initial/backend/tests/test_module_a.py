from pathlib import Path
from app.scanner import analyze, parse_manifests

FIXTURE = Path(__file__).resolve().parents[2] / 'fixtures' / 'operator_and_paths.yaml'

def result():
    return analyze(parse_manifests(FIXTURE.read_bytes()))

def test_effective_capability_path_exists():
    r=result()
    p=next(p for p in r['attack_paths'] if p['rule']=='SECRET_READ_CAPABILITY')
    assert p['nodes'][0]=='Deployment/app-ns/data-service'
    assert p['nodes'][-1]=='Role/app-ns/secrets-reader'
    assert p['classification']=='capability_path'

def test_operator_cross_scope_reference_is_expected_for_a_cluster_issuer():
    data = result()
    reference = data['operator_references'][0]
    assert reference['status'] == 'resolved'
    assert reference['cross_scope'] is True
    assert reference['outcome'] == 'expected'
    assert not any(f['rule'] == 'CROSS_SCOPE_OPERATOR_REFERENCE' for f in data['findings'])

def test_missing_target_is_unresolved_not_confirmed():
    docs=parse_manifests(FIXTURE.read_bytes())
    docs=[d for d in docs if d['kind']!='ClusterIssuer']
    r=analyze(docs)
    assert any(x['status']=='unresolved' for x in r['operator_references'])
    assert not any(f['rule']=='CROSS_SCOPE_OPERATOR_REFERENCE' for f in r['findings'])

def test_workload_and_networkpolicy_inventory():
    r=result()
    assert any(f['rule']=='PRIVILEGE_ESCALATION_ALLOWED' for f in r['findings'])
    assert any(p['policy_types']==['Ingress'] for p in r['network_policies'])

def test_no_fabricated_exploit_path_when_no_binding():
    docs=parse_manifests(FIXTURE.read_bytes())
    docs=[d for d in docs if d['kind']!='RoleBinding']
    assert analyze(docs)['attack_paths']==[]


def test_resource_identity_qualifies_group_and_preserves_reference_target():
    docs = parse_manifests(FIXTURE.read_bytes())
    issuer = next(obj for obj in docs if obj['kind'] == 'ClusterIssuer')
    other_group = {**issuer, 'apiVersion': 'example.test/v1'}
    result = analyze([other_group, *docs])
    issuer_nodes = [node for node in result['nodes'] if node['kind'] == 'ClusterIssuer']
    assert {(node['id'], node['api_group']) for node in issuer_nodes} == {
        ('ClusterIssuer/cluster/org-issuer', 'cert-manager.io'),
        ('ClusterIssuer.example.test/default/org-issuer', 'example.test'),
    }
    assert result['operator_references'][0]['target'] == 'ClusterIssuer/cluster/org-issuer'
    assert any(edge['target'] == 'ClusterIssuer/cluster/org-issuer'
               and edge['relation'] == 'operator_reference' for edge in result['edges'])
    without_issuer = analyze([other_group, *(obj for obj in docs if obj is not issuer)])
    assert without_issuer['operator_references'][0]['status'] == 'unresolved'


def test_builtin_kind_in_another_group_has_distinct_node_and_no_native_workload_edges():
    pod = {'kind': 'Pod', 'apiVersion': 'v1', 'metadata': {'name': 'demo', 'namespace': 'lab'}}
    other = {**pod, 'apiVersion': 'example.test/v1'}
    result = analyze([pod, other])
    assert {'Pod/lab/demo', 'Pod.example.test/lab/demo'} <= {node['id'] for node in result['nodes']}
    assert [edge['source'] for edge in result['edges'] if edge['relation'] == 'uses_service_account'] == [
        'Pod/lab/demo'
    ]
