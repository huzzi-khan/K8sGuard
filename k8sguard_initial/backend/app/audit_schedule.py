"""Correlate replayed API requests with a Kubernetes workload metadata snapshot."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from croniter import CroniterBadDateError, CroniterBadCronError, croniter

from .audit_replay import counts_as_permission_use, object_field, text_field, timestamp

SCHEDULED_TIMESTAMP = 'batch.kubernetes.io/cronjob-scheduled-timestamp'
KINDS = {'Pod': 'v1', 'Job': 'batch/v1', 'CronJob': 'batch/v1'}
ALIASES = {'@yearly', '@annually', '@monthly', '@weekly', '@daily', '@midnight', '@hourly'}
MAX_WINDOW = timedelta(days=7)


def optional_time(value) -> datetime | None:
    try:
        return timestamp(value)
    except ValueError:
        return None


def identity(obj: dict) -> dict:
    meta = obj['metadata']
    return {'kind': obj['kind'], **{key: meta[key] for key in ('namespace', 'name', 'uid')}}


def index_snapshot(snapshot: dict) -> dict:
    objects = {}
    items = snapshot.get('items')
    if not isinstance(items, list):
        raise ValueError('Workload snapshot requires an items array')
    for obj in items:
        kind = text_field(obj, 'kind') if isinstance(obj, dict) else None
        if kind not in KINDS or KINDS[kind] != obj.get('apiVersion'):
            raise ValueError('Snapshot items must be v1 Pods or batch/v1 Jobs and CronJobs')
        meta = object_field(obj, 'metadata')
        namespace, name, uid = (text_field(meta, field) for field in ('namespace', 'name', 'uid'))
        if not namespace or not name or not uid or (namespace, uid) in objects:
            raise ValueError('Snapshot objects require a name, namespace and unique UID')
        objects[namespace, uid] = obj
    return objects


def controller(obj: dict, kind: str, objects: dict) -> tuple[dict | None, str]:
    meta = obj['metadata']
    refs = meta.get('ownerReferences', [])
    if not isinstance(refs, list) or any(not isinstance(ref, dict) for ref in refs):
        return None, 'invalid_controller_reference'
    owners = [ref for ref in refs if ref.get('controller') is True]
    if not owners:
        return None, 'no_controller' if not refs else 'controller_reference_missing'
    if len(owners) != 1:
        return None, 'conflicting_controller_references'
    ref = owners[0]
    if ref.get('kind') != kind or ref.get('apiVersion') != KINDS[kind]:
        return None, 'different_controller_kind'
    target = objects.get((meta['namespace'], text_field(ref, 'uid')))
    if target is None:
        return None, f'{kind.lower()}_missing_from_snapshot'
    target_meta = target['metadata']
    if target['kind'] != kind or target_meta['name'] != ref.get('name'):
        return None, 'controller_identity_mismatch'
    owner_created = optional_time(target_meta.get('creationTimestamp'))
    child_created = optional_time(meta.get('creationTimestamp'))
    if owner_created is None or child_created is None or owner_created > child_created:
        return None, 'controller_timing_unverified'
    return target, 'resolved'


def pod_account(pod: dict) -> str:
    return text_field(object_field(pod, 'spec'), 'serviceAccountName') or 'default'


def attribute_events(events: list, objects: dict, pod_hints: dict, in_scope: bool) -> list:
    pods_by_account: dict[tuple, list] = {}
    for pod in objects.values():
        if pod['kind'] == 'Pod':
            account = (pod['metadata']['namespace'], pod_account(pod))
            pods_by_account.setdefault(account, []).append(pod)

    results = []
    for event in events:
        key = event['audit_id'], event['stage']
        result = dict(audit_id=key[0], stage=key[1], status='uncertain', pod=None, job=None, cronjob=None)
        results.append(result)
        account = event['service_account']
        if not in_scope or not account:
            result['reason'] = 'snapshot_out_of_scope' if not in_scope else 'service_account_unconfirmed'
            continue
        hints = pod_hints.get(key, {None})
        if len(hints) != 1:
            result['reason'] = 'conflicting_pod_uid_evidence'
            continue
        uid = next(iter(hints))
        candidates = pods_by_account.get((account['namespace'], account['name']), [])
        if uid is None:
            result['reason'] = 'shared_service_account' if len(candidates) > 1 else 'pod_uid_unavailable'
            result['candidate_pods'] = sorted((identity(pod) for pod in candidates), key=lambda pod: pod['uid'])
            continue
        pod = objects.get((account['namespace'], uid))
        if pod is None or pod['kind'] != 'Pod':
            result['reason'] = 'pod_missing_from_snapshot'
            continue
        if pod_account(pod) != account['name']:
            result['reason'] = 'pod_service_account_mismatch'
            continue
        created = optional_time(pod['metadata'].get('creationTimestamp'))
        if created is None or created > timestamp(event['timestamp']):
            result['reason'] = 'pod_timing_unverified'
            continue
        result['pod'] = identity(pod)
        job, reason = controller(pod, 'Job', objects)
        if job is None:
            result['reason'] = reason
            continue
        result['job'] = identity(job)
        cronjob, reason = controller(job, 'CronJob', objects)
        if cronjob is None and reason != 'no_controller':
            result['reason'] = reason
            continue
        result.update(status='verified', reason='pod_uid_and_controller_references',
                      cronjob=identity(cronjob) if cronjob else None,
                      counted_permission_use=counts_as_permission_use(event))
    return results


def scheduled_times(spec: dict, created: datetime | None, start: datetime, end: datetime) -> tuple[str, list]:
    expression = text_field(spec, 'schedule')
    zone_name = text_field(spec, 'timeZone')
    if not expression or not zone_name or created is None:
        return 'schedule_timezone_or_creation_missing', []
    if end - start > MAX_WINDOW:
        return 'window_exceeds_seven_days', []
    fields = re.sub(r'jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|mon|tue|wed|thu|fri|sat|sun',
                    '1', expression.lower()).split()
    if expression not in ALIASES and (len(fields) != 5 or any(
        re.fullmatch(r'[0-9*,/?-]+', field) is None for field in fields
    )):
        return 'unsupported_schedule', []
    opportunities = []
    try:
        zone = ZoneInfo(zone_name)
        # Use the same fixed offset throughout the bounded window. A clock
        # transition requires controller-equivalent DST semantics.
        offsets = {(start + timedelta(days=day)).astimezone(zone).utcoffset()
                   for day in range((end - start).days + 1)}
        offsets.add(end.astimezone(zone).utcoffset())
        if len(offsets) != 1:
            return 'timezone_transition', []
        lower = max(created, start)
        if lower >= end:
            return 'evaluated', []
        offset = timezone(next(iter(offsets)))
        standard = croniter(expression, (lower - timedelta(microseconds=1)).astimezone(offset),
                            implement_cron_bug=True, max_years_between_matches=2)
        while (when := standard.get_next(datetime).astimezone(timezone.utc)) < end:
            opportunities.append(when)
    except CroniterBadDateError:
        return 'evaluated', opportunities
    except (CroniterBadCronError, ZoneInfoNotFoundError, ValueError):
        return 'unsupported_schedule', []
    return 'evaluated', opportunities


def enrich_schedule(report: dict, snapshot: dict, pod_hints: dict, start: datetime, end: datetime) -> dict:
    captured = timestamp(snapshot.get('captured_at'))
    if snapshot.get('source') != report['source']:
        raise ValueError('Workload snapshot source must match the replay source')
    objects = index_snapshot(snapshot)
    in_scope = captured >= end
    runs = []
    if in_scope:
        for job in objects.values():
            if job['kind'] != 'Job':
                continue
            started = optional_time(object_field(job, 'status').get('startTime'))
            if started is None or not start <= started < end:
                continue
            cronjob, reason = controller(job, 'CronJob', objects)
            scheduled = optional_time(object_field(job['metadata'], 'annotations').get(SCHEDULED_TIMESTAMP))
            runs.append({'job': identity(job), 'cronjob': identity(cronjob) if cronjob else None,
                         'owner_status': reason, 'started_at': started.isoformat(),
                         'scheduled_at': scheduled.isoformat() if scheduled else None})

    schedules = []
    for obj in objects.values():
        if obj['kind'] != 'CronJob':
            continue
        spec = object_field(obj, 'spec')
        status, slots = scheduled_times(spec, optional_time(obj['metadata'].get('creationTimestamp')), start, end) if in_scope else (
            'snapshot_before_window_end', [],
        )
        cronjob = identity(obj)
        seen_slots = {run['scheduled_at'] for run in runs if run['cronjob'] == cronjob}
        schedules.append({
            'cronjob': cronjob, 'schedule': spec.get('schedule'), 'time_zone': spec.get('timeZone'),
            'suspended_at_capture': spec.get('suspend', False), 'opportunity_status': status,
            'scheduled_opportunities': [
                {'time': slot.isoformat(), 'run_observed': slot.isoformat() in seen_slots} for slot in slots
            ],
        })

    return {
        'snapshot_captured_at': captured.isoformat(),
        'coverage': 'snapshot_only' if in_scope else 'snapshot_before_window_end',
        'schedules': sorted(schedules, key=lambda row: row['cronjob']['uid']),
        'observed_runs': sorted(runs, key=lambda row: (row['started_at'], row['job']['uid'])),
        'event_attribution': attribute_events(report['events'], objects, pod_hints, in_scope),
    }
