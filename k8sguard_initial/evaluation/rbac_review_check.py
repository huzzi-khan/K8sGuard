"""Run the controlled RBAC review and compare it with its frozen expected decisions."""
import argparse
import json
from pathlib import Path

from app.audit_replay import timestamp
from app.falco_baseline import build_baseline
from app.rbac_review import AuditCoverage, review
from app.runtime_baseline import ReplayReport, inspect_replay
from app.scanner import parse_manifests

FIXTURES = Path(__file__).resolve().parent / 'fixtures' / 'rbac-review'
SOURCE = 'synthetic/rbac-review'
NAMESPACE = 'review-lab'


def synthetic_replay(docs, subject, name, hour, minute, namespace=NAMESPACE):
    scheduled = f'2026-12-05T{hour:02}:{minute:02}:00Z'
    capture = f'2026-12-05T{hour:02}:{minute + 1:02}:00Z'
    cronjobs = []
    for obj in docs:
        if obj['kind'] == 'CronJob':
            cronjobs.append({**obj, 'metadata': {
                **obj['metadata'], 'uid': obj['metadata']['name'],
                'creationTimestamp': '2026-12-04T00:00:00Z',
            }})
    job = {
        'kind': 'Job', 'apiVersion': 'batch/v1',
        'metadata': {'name': subject + '-job', 'uid': subject + '-job', 'namespace': namespace,
                     'creationTimestamp': scheduled,
                     'annotations': {'batch.kubernetes.io/cronjob-scheduled-timestamp': scheduled},
                     'ownerReferences': [{'kind': 'CronJob', 'apiVersion': 'batch/v1', 'name': subject,
                                          'uid': subject, 'controller': True}]},
        'status': {'startTime': scheduled},
    }
    pod_uid = subject + '-pod'
    pod = {
        'kind': 'Pod', 'apiVersion': 'v1',
        'metadata': {'name': pod_uid, 'uid': pod_uid, 'namespace': namespace, 'creationTimestamp': scheduled,
                     'ownerReferences': [{'kind': 'Job', 'apiVersion': 'batch/v1', 'name': subject + '-job',
                                          'uid': subject + '-job', 'controller': True}]},
        'spec': {'serviceAccountName': subject},
    }
    event = json.dumps({
        'kind': 'Event', 'apiVersion': 'audit.k8s.io/v1', 'level': 'Metadata',
        'auditID': subject + '-get', 'stage': 'ResponseComplete',
        'stageTimestamp': f'2026-12-05T{hour:02}:{minute:02}:15Z',
        'user': {'username': f'system:serviceaccount:{namespace}:{subject}',
                 'extra': {'authentication.kubernetes.io/pod-uid': [pod_uid]}},
        'verb': 'get', 'objectRef': {'apiGroup': '', 'resource': 'configmaps', 'namespace': namespace, 'name': name},
        'responseStatus': {'code': 200},
    })
    return build_baseline([event], [], {'source': SOURCE, 'captured_at': capture, 'items': [*cronjobs, job, pod]},
                            source=SOURCE, falco_source='synthetic/no-falco',
                            start=timestamp(scheduled), end=timestamp(capture))



def synthetic_baseline(docs, subject, name, hour, minute, namespace=NAMESPACE):
    return inspect_replay(ReplayReport.model_validate(synthetic_replay(docs, subject, name, hour, minute, namespace)))


def scenario(namespace=NAMESPACE):
    manifests = (FIXTURES / 'manifests.yaml').read_text().replace('namespace: review-lab', f'namespace: {namespace}')
    docs = parse_manifests(manifests.encode())
    baseline = synthetic_baseline(docs, 'routine', 'routine-settings', 12, 1, namespace)
    # These are controlled input scopes fixed by the fixture design. The replay
    # itself has no claim about whether a live collector captured all requests.
    coverage = AuditCoverage.model_validate({
        'source': SOURCE, 'observation_window': baseline.observation_window,
        'basis': 'Synthetic fixture supplies the complete read stream for the three declared names in this window.',
        'complete_named_reads': [
            dict(service_account=f'system:serviceaccount:{namespace}:{account}', namespace=namespace,
                 api_group='', resource='configmaps', verb='get', name=name)
            for account, name in [('routine', 'routine-settings'), ('routine', 'legacy-settings'),
                                  ('maintenance', 'maintenance-settings')]
        ],
    })
    return docs, baseline, coverage


def by_name(result):
    return {row['grant']['resource_names'][0]: row for row in result['recommendations']}


def evaluate():
    docs, baseline, coverage = scenario()
    expected = json.loads((FIXTURES / 'expected.json').read_text())
    result = review(docs, baseline, coverage)
    rows = by_name(result)
    assert rows.keys() == expected.keys()
    for name, decision in expected.items():
        assert rows[name]['decision'] == decision['review'], rows[name]
        assert rows[name]['audit_only_decision'] == decision['audit_only'], rows[name]
    # Keep the separately replayed 03:00 maintenance run out of the 12:01 decision.
    holdout = synthetic_baseline(docs, 'maintenance', 'maintenance-settings', 3, 0)
    holdout_row = by_name(review(docs, holdout))['maintenance-settings']
    assert holdout_row['decision'] == 'retain'
    assert holdout_row['evidence']['observed_use_ids'] == ['maintenance-get']

    def false_removals(method):
        return sum(meta['required'] and rows[name][method] == 'propose_removal' for name, meta in expected.items())

    result['controlled_comparison'] = {
        'fixture_grants': len(rows), 'review_false_removals': false_removals('decision'),
        'audit_only_false_removals': false_removals('audit_only_decision'),
        'holdout_observed_use_ids': holdout_row['evidence']['observed_use_ids'],
    }
    return result


def compare_windows():
    docs, ordinary, coverage = scenario()
    expected = json.loads((FIXTURES / 'expected.json').read_text())
    maintenance = synthetic_baseline(docs, 'maintenance', 'maintenance-settings', 3, 0)
    gap = ordinary.model_copy(deep=True)
    gap.audit_coverage.update(ingestion_status='reading', capture_gaps=1)
    cases = [
        ('routine_window', ordinary, {'routine-settings': 'retain', 'legacy-settings': 'propose_removal',
                                     'maintenance-settings': 'defer'}),
        ('maintenance_window', maintenance, {'routine-settings': 'defer', 'legacy-settings': 'defer',
                                             'maintenance-settings': 'retain'}),
        ('routine_window_with_ingestion_gap', gap, {'routine-settings': 'retain', 'legacy-settings': 'defer',
                                                    'maintenance-settings': 'defer'}),
    ]

    def scores(rows, field):
        return {
            'required_wrongly_proposed': sum(meta['required'] and rows[name][field] == 'propose_removal'
                                             for name, meta in expected.items()),
            'unnecessary_identified': sum(not meta['required'] and rows[name][field] == 'propose_removal'
                                          for name, meta in expected.items()),
            'unnecessary_missed': sum(not meta['required'] and rows[name][field] != 'propose_removal'
                                      for name, meta in expected.items()),
            'deferred': sum(row[field] == 'defer' for row in rows.values()),
        }

    results = []
    for name, baseline, decisions in cases:
        declared = coverage.model_copy(update={'observation_window': baseline.observation_window})
        rows = by_name(review(docs, baseline, declared))
        assert {name: row['decision'] for name, row in rows.items()} == decisions
        results.append({'case': name, 'window': baseline.observation_window.model_dump(mode='json'),
                        'review': scores(rows, 'decision'), 'audit_only': scores(rows, 'audit_only_decision')})
    return {'truth': {name: {'required': meta['required']} for name, meta in expected.items()}, 'cases': results}


def export_lab_inputs(directory):
    namespace = 'k8sguard-m0'
    docs, _, coverage = scenario(namespace)
    raw = synthetic_replay(docs, 'routine', 'routine-settings', 12, 1, namespace)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    manifests = (FIXTURES / 'manifests.yaml').read_text().replace('namespace: review-lab', f'namespace: {namespace}')
    (directory / 'manifests.yaml').write_text(manifests)
    (directory / 'baseline.json').write_text(json.dumps(raw, indent=2))
    (directory / 'coverage.json').write_text(coverage.model_dump_json(indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab-inputs', type=Path, help='Export the synthetic UI inputs scoped to the kind lab namespace')
    parser.add_argument('--compare-windows', action='store_true', help='Score predefined fixture cases against audit-only')
    args = parser.parse_args()
    if args.lab_inputs:
        export_lab_inputs(args.lab_inputs)
    elif args.compare_windows:
        print(json.dumps(compare_windows(), indent=2))
    else:
        print(json.dumps(evaluate(), indent=2))
