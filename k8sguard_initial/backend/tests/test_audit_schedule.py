import json

from app.audit_replay import replay, timestamp
from app.audit_schedule import SCHEDULED_TIMESTAMP

START = timestamp('2026-12-05T12:00:00Z')
END = timestamp('2026-12-05T12:02:00Z')
ACCOUNT = 'shared'


def kube(kind, name, uid, created='2026-12-05T11:55:00Z', owner=None):
    metadata = dict(name=name, namespace='lab', uid=uid, creationTimestamp=created)
    if owner:
        metadata['ownerReferences'] = [dict(apiVersion=owner['apiVersion'], kind=owner['kind'],
                                            name=owner['metadata']['name'], uid=owner['metadata']['uid'],
                                            controller=True)]
    return dict(kind=kind, apiVersion='v1' if kind == 'Pod' else 'batch/v1', metadata=metadata)


def event(uid=None, *, audit_id='one'):
    user = {'username': f'system:serviceaccount:lab:{ACCOUNT}'}
    if uid:
        user['extra'] = {'authentication.kubernetes.io/pod-uid': [uid]}
    return json.dumps(dict(kind='Event', level='Metadata', apiVersion='audit.k8s.io/v1',
                           auditID=audit_id, stage='ResponseComplete', stageTimestamp='2026-12-05T12:01:20Z',
                           user=user, verb='get', objectRef={'apiGroup': '', 'resource': 'configmaps'},
                           responseStatus={'code': 200}))


def scheduled_workload():
    cron = kube('CronJob', 'nightly', 'cron')
    cron['spec'] = {'schedule': '* * * * *', 'timeZone': 'Etc/UTC'}
    job = kube('Job', 'nightly-1', 'job', created='2026-12-05T12:01:01Z', owner=cron)
    job['metadata']['annotations'] = {SCHEDULED_TIMESTAMP: '2026-12-05T12:01:00Z'}
    job['status'] = {'startTime': '2026-12-05T12:01:02Z'}
    pod = kube('Pod', 'nightly-1-a', 'pod', created='2026-12-05T12:01:03Z', owner=job)
    pod['spec'] = {'serviceAccountName': ACCOUNT}
    return cron, job, pod


def enriched(items, lines, captured='2026-12-05T12:02:05Z'):
    return replay(lines, source='kind-test', start=START, end=END,
                  workload_snapshot={'source': 'kind-test', 'captured_at': captured, 'items': list(items)})


def test_scheduled_job_and_audit_use_have_separate_evidence_and_replay_is_idempotent():
    items = scheduled_workload()
    line = event('pod')
    report = enriched(items, [line])
    assert enriched(items, [line, line]) == report
    assert {k: v for k, v in report.items() if k != 'schedule_context'} == replay(
        [line], source='kind-test', start=START, end=END)
    context = report['schedule_context']
    assert context['schedules'][0]['scheduled_opportunities'] == [
        {'time': '2026-12-05T12:00:00+00:00', 'run_observed': False},
        {'time': '2026-12-05T12:01:00+00:00', 'run_observed': True},
    ]
    assert context['observed_runs'][0]['started_at'] == '2026-12-05T12:01:02+00:00'
    assert context['event_attribution'][0]['status'] == 'verified'
    assert context['event_attribution'][0]['cronjob']['uid'] == 'cron'
    assert context['event_attribution'][0]['counted_permission_use'] is True
    assert report['observed_permission_uses'] == 1


def test_schedule_with_no_observed_run_is_a_nominal_opportunity():
    cron, _, _ = scheduled_workload()
    cron['spec']['suspend'] = True
    context = enriched([cron], [])['schedule_context']
    assert context['coverage'] == 'snapshot_only'
    assert not context['observed_runs']
    assert context['schedules'][0]['suspended_at_capture'] is True
    assert len(context['schedules'][0]['scheduled_opportunities']) == 2
    assert not any(slot['run_observed'] for slot in context['schedules'][0]['scheduled_opportunities'])


def test_shared_account_requires_a_bound_pod_uid_to_attribute_workload():
    cron, job, pod = scheduled_workload()
    other_job = kube('Job', 'manual', 'other-job')
    other_pod = kube('Pod', 'manual-a', 'other-pod', owner=other_job)
    other_pod['spec'] = {'serviceAccountName': ACCOUNT}
    report = enriched([cron, job, pod, other_job, other_pod], [event(), event('pod', audit_id='two')])
    uncertain, verified = report['schedule_context']['event_attribution']
    assert uncertain['reason'] == 'shared_service_account' and uncertain['cronjob'] is None
    assert len(uncertain['candidate_pods']) == 2
    assert verified['status'] == 'verified'
    assert report['observed_permission_uses'] == 2


def test_missing_owner_or_early_snapshot_preserves_uncertainty():
    cron, job, pod = scheduled_workload()
    lookalike = kube('Job', job['metadata']['name'], 'different-job', owner=cron)
    partial = enriched([cron, pod, lookalike], [event('pod')])
    row = partial['schedule_context']['event_attribution'][0]
    assert row['reason'] == 'job_missing_from_snapshot' and row['pod']['uid'] == 'pod'
    assert partial['observed_permission_uses'] == 1
    early = enriched([cron, job, pod], [event('pod')], captured='2026-12-05T12:01:45Z')
    assert early['schedule_context']['coverage'] == 'snapshot_before_window_end'
    assert early['schedule_context']['event_attribution'][0]['status'] == 'uncertain'


def test_conflicting_pod_uids_do_not_change_base_permission_count():
    report = enriched(scheduled_workload(), [event('pod'), event('other')])
    assert report['observed_permission_uses'] == 1
    assert report['schedule_context']['event_attribution'][0]['reason'] == 'conflicting_pod_uid_evidence'
