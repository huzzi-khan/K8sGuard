import json
from pathlib import Path

from app.audit_replay import replay, timestamp


FIXTURE = Path(__file__).resolve().parents[2] / 'fixtures' / 'audit_replay.jsonl'
START = timestamp('2026-12-05T12:00:00Z')
END = timestamp('2026-12-05T12:01:00Z')


def report(lines):
    return replay(lines, source='kind-test', start=START, end=END)


def allowed_event():
    return json.loads(FIXTURE.read_text().splitlines()[0])


def test_only_allowed_request_counts_and_replay_is_idempotent():
    lines = FIXTURE.read_text().splitlines()
    result = report(lines)
    assert report(lines + list(reversed(lines))) == result
    assert result['source'] == 'kind-test'
    assert result['observation_window'] == {
        'start_inclusive': START.isoformat(), 'end_exclusive': END.isoformat(),
    }
    assert result['observed_permission_uses'] == result['denied_requests'] == 1
    assert result['permission_usage'] == [{
        'username': 'system:serviceaccount:k8sguard-m0:audit-fixture',
        'api_group': '', 'resource': 'configmaps', 'subresource': None,
        'namespace': 'k8sguard-m0', 'name': 'demo-allowed', 'verb': 'get', 'count': 1,
    }]
    assert [event['status_code'] for event in result['events']] == [200, 403]
    for event in result['events']:
        assert event['service_account'] == {'namespace': 'k8sguard-m0', 'name': 'audit-fixture'}


def test_stages_offsets_and_subresources_remain_distinct():
    complete = allowed_event()
    complete['objectRef'] = {'apiGroup': 'apps', 'resource': 'deployments', 'subresource': 'scale'}
    complete['stageTimestamp'] = '2026-12-05T13:00:02+01:00'
    early = dict(complete, stage='RequestReceived', stageTimestamp='2026-12-05T12:00:00Z')
    late = dict(complete, auditID='later', stageTimestamp=END.isoformat())
    result = report(map(json.dumps, [early, late, complete, complete]))
    assert [row['stage'] for row in result['events']] == ['RequestReceived', 'ResponseComplete']
    assert result['events'][-1]['timestamp'] == '2026-12-05T12:00:02+00:00'
    assert result['permission_usage'][0]['subresource'] == 'scale'
    assert result['observed_permission_uses'] == 1


def test_ambiguous_identity_and_missing_fields_are_visible():
    valid = allowed_event()
    missing = dict(valid, auditID='missing', user={})
    impersonated = dict(valid, auditID='impersonated', impersonatedUser={'username': 'example'})
    no_resource = dict(valid, auditID='missing-resource', objectRef={})
    unknown = dict(valid, auditID='unknown', annotations={}, responseStatus={'code': 500})
    result = report(map(json.dumps, [impersonated, missing, no_resource, unknown]))
    assert result['observed_permission_uses'] == 0
    assert result['coverage']['uncertain_attribution'] == 2
    assert result['coverage']['missing_permission_fields'] == 1
    assert result['coverage']['unknown_outcomes'] == 1
    assert result['events'][0]['impersonated_username'] == 'example'
    assert result['events'][0]['username'] == valid['user']['username']


def test_conflicting_records_and_non_metadata_input_do_not_count():
    valid = allowed_event()
    conflict = dict(valid, responseStatus={'code': 403})
    body = dict(valid, auditID='body', requestObject={})
    malformed = dict(valid, auditID='bad-time', stageTimestamp='2026-12-05T12:00:00')
    result = report([*(json.dumps(event) for event in (valid, conflict, body, malformed)), 'malformed'])
    assert result['coverage'] == {
        'status': 'no_events_in_window', 'cluster_capture_completeness': 'unknown',
        'rejected_input_records': 3, 'conflicting_event_stages': 1,
        'uncertain_attribution': 0, 'unknown_outcomes': 0, 'missing_permission_fields': 0,
    }
    assert not result['events']
    assert result['observed_permission_uses'] == result['denied_requests'] == 0


def test_authorization_and_response_status_are_distinct():
    allowed = dict(allowed_event(), responseStatus={'code': 404})
    rejected = dict(allowed_event(), auditID='rejected', responseStatus={'code': 403})
    result = report(map(json.dumps, [allowed, rejected]))
    assert result['observed_permission_uses'] == result['denied_requests'] == 1
    assert [(event['outcome'], event['status_code']) for event in result['events']] == [
        ('allowed', 404), ('denied', 403),
    ]
