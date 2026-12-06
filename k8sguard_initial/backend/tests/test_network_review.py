import json
from pathlib import Path

from app.network_review import IngressCoverage, review_ingress
from app.runtime_baseline import ReplayReport, inspect_replay

FIXTURE = Path(__file__).resolve().parents[2] / 'fixtures' / 'runtime_baseline_synthetic.json'


def inputs():
    report = json.loads(FIXTURE.read_text())
    flow = next(row for row in report['falco']['events'] if row['type'] == 'tcp_connect')
    flow.update(protocol='tcp', result='SUCCESS')
    report['falco']['events'] = [row for row in report['falco']['events']
                                 if row['attribution']['status'] == 'verified']
    report['falco']['coverage'].update(uncertain_attribution=0, incomplete_events=0)
    baseline = inspect_replay(ReplayReport.model_validate(report))
    peer = flow['attribution']['pod']
    namespace = peer['namespace']

    def pod(uid, name, ip):
        return {'apiVersion': 'v1', 'kind': 'Pod', 'metadata': {
            'uid': uid, 'name': name, 'namespace': namespace, 'labels': {'pod': name},
            'creationTimestamp': '2026-12-04T00:00:00Z',
        }, 'status': {'podIP': ip}}

    docs = [pod(peer['uid'], peer['name'], '10.1.0.7'), pod('target', 'target', flow['destination_ip']),
            pod('other', 'other', '10.1.0.8')]
    coverage = IngressCoverage(source=baseline.falco_source, observation_window=baseline.observation_window,
                               namespace=namespace, destination_uid='target', required_peer_uids=[peer['uid']],
                               unnecessary_peer_uids=['other'], basis='Declared isolated lab fixture.')
    return docs, baseline, coverage


def test_verified_identity_and_protocol_required_for_ingress():
    docs, baseline, coverage = inputs()
    result = review_ingress(docs, baseline, coverage)
    assert result['decision'] == 'propose', result['reasons']
    assert {row['required']: row['after']['policy_result'] for row in result['modeled_reachability']} == {
        True: 'allowed', False: 'denied',
    }
    assert result['admission'] == 'unchecked' and result['live_connectivity'] == 'unverified'
    baseline.workloads[0].tcp[0].protocol = None
    assert review_ingress(docs, baseline, coverage)['reasons'] == ['required_connections_lack_verified_tcp_evidence']


def test_existing_policy_union_and_missing_capture_defer():
    docs, baseline, coverage = inputs()
    docs.append({'apiVersion': 'networking.k8s.io/v1', 'kind': 'NetworkPolicy',
                 'metadata': {'name': 'existing', 'namespace': coverage.namespace},
                 'spec': {'podSelector': {'matchLabels': {'pod': 'target'}}, 'policyTypes': ['Ingress'],
                          'ingress': [{}]}})
    result = review_ingress(docs, baseline, coverage)
    assert result['decision'] == 'defer'
    assert result['reasons'] == ['existing_policy_union_or_egress_does_not_support_the_intended_change']
    baseline.falco_coverage['capture_gaps'] = 1
    assert review_ingress(docs, baseline, coverage)['reasons'] == ['flow_capture_has_visible_gaps']
