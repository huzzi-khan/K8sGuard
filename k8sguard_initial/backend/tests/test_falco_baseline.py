import json
from copy import deepcopy

from app.audit_replay import replay, timestamp
from app.falco_baseline import build_baseline

START = timestamp('2026-12-05T12:00:00Z')
END = timestamp('2026-12-05T12:01:00Z')
SHORT_ID = '123456abcdef'
FULL_ID = SHORT_ID + '0' * 52
PROCESS = 'K8sGuard benign process probe'
CONNECT = 'K8sGuard benign HTTP connect'


def snapshot():
    return {
        'source': 'test', 'captured_at': END.isoformat(), 'items': [{
            'apiVersion': 'v1', 'kind': 'Pod',
            'metadata': {'name': 'probe', 'namespace': 'lab', 'uid': 'pod-uid',
                         'creationTimestamp': '2026-12-05T11:58:00Z'},
            'spec': {'serviceAccountName': 'probe-sa'},
            'status': {'containerStatuses': [{'name': 'worker', 'containerID': 'containerd://' + FULL_ID}]},
        }],
    }


def audit_event():
    return json.dumps({
        'kind': 'Event', 'apiVersion': 'audit.k8s.io/v1', 'level': 'Metadata',
        'auditID': 'probe-get', 'stage': 'ResponseComplete', 'stageTimestamp': '2026-12-05T12:00:05Z',
        'user': {'username': 'system:serviceaccount:lab:probe-sa',
                 'extra': {'authentication.kubernetes.io/pod-uid': ['pod-uid']}},
        'verb': 'get', 'objectRef': {'apiGroup': '', 'resource': 'configmaps', 'namespace': 'lab'},
        'responseStatus': {'code': 200},
    })


def alert(rule=PROCESS, time='2026-12-05T12:00:07.123456789Z', **fields):
    return json.dumps({'rule': rule, 'source': 'syscall', 'time': time, 'output_fields': fields})


def baseline(runtime, workloads=None, audit=None):
    return build_baseline([audit_event()] if audit is None else audit, runtime, workloads or snapshot(),
                          source='test', falco_source='test/falco', start=START, end=END)


def test_runtime_and_api_counts_stay_separate_and_replay_is_idempotent():
    runtime = [
        alert(**{'container.id': SHORT_ID, 'container.name': 'worker', 'proc.name': 'cat'}),
        alert(CONNECT, **{'k8s.pod.uid': 'pod-uid', 'fd.rip': '10.244.0.21', 'fd.rport': '8080',
                          'evt.res': 'SUCCESS'}),
    ]
    combined = baseline(runtime)
    assert baseline(runtime + runtime, audit=[audit_event(), audit_event()]) == combined
    assert combined['audit'] == replay([audit_event()], source='test', start=START, end=END,
                                      workload_snapshot=snapshot())
    workload = combined['workloads'][0]
    assert workload['workload']['uid'] == 'pod-uid'
    assert workload['api_permission_uses'] == workload['process_observations'] == workload['tcp_connect_observations'] == 1
    assert {event['attribution']['reason'] for event in combined['falco']['events']} == {'pod_uid', 'container_id'}


def test_names_alone_remain_unattributed_and_missing_fields_are_visible():
    runtime = [alert(**{'k8s.ns.name': 'lab', 'k8s.pod.name': 'probe', 'proc.name': 'cat',
                        'container.id': '<NA>'}),
               alert(CONNECT, **{'container.id': SHORT_ID, 'fd.rip': 'invalid', 'fd.rport': 0})]
    combined = baseline(runtime + ['non-JSON sensor output', 'non-JSON sensor output', alert('unrelated')])
    by_type = {event['type']: event for event in combined['falco']['events']}
    process, connect = by_type['process_exec'], by_type['tcp_connect']
    assert process['missing_fields'] == ['pod_uid_or_container_id']
    assert process['attribution']['reason'] == 'insufficient_identity_metadata'
    assert connect['missing_fields'] == ['destination_ip', 'destination_port', 'result']
    assert combined['falco']['coverage'] == {
        'cluster_capture_completeness': 'unknown', 'malformed_records': 1, 'unsupported_records': 1,
        'included_events': 2, 'uncertain_attribution': 1, 'incomplete_events': 2,
    }
    assert combined['workloads'][0]['process_observations'] == combined['workloads'][0]['tcp_connect_observations'] == 0
    assert combined['audit']['observed_permission_uses'] == 1


def test_container_prefix_collision_and_conflicting_pod_name_stay_visible():
    workloads = snapshot()
    second = deepcopy(workloads['items'][0])
    second['metadata'].update(name='other', uid='other-uid')
    second['status']['containerStatuses'][0]['containerID'] = 'containerd://' + SHORT_ID + '1' * 52
    workloads['items'].append(second)
    report = baseline([
        alert(**{'container.id': SHORT_ID, 'proc.name': 'cat'}),
        alert(time='2026-12-05T12:00:08Z',
              **{'container.full_id': FULL_ID, 'k8s.pod.name': 'other', 'proc.name': 'cat'}),
    ], workloads)
    assert [event['attribution']['reason'] for event in report['falco']['events']] == [
        'ambiguous_identity', 'identity_missing_or_conflicting_in_snapshot',
    ]


def test_nanosecond_distinct_falco_alerts_count_and_window_excludes_end():
    records = [
        alert(time=f'2026-12-05T12:00:07.12345678{ns}Z', **{'container.id': SHORT_ID, 'proc.name': 'cat'})
        for ns in (8, 9)
    ]
    outside = alert(time=END.isoformat(), **{'container.id': SHORT_ID, 'proc.name': 'cat'})
    combined = baseline(records + [records[0], outside])
    assert combined['workloads'][0]['process_observations'] == 2
    assert len({row['timestamp'] for row in combined['falco']['events']}) == 2
