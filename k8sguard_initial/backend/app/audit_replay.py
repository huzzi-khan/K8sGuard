"""Replay Kubernetes Metadata audit JSONL into a bounded evidence report."""
from __future__ import annotations

import argparse
import json
from collections import Counter
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path

STAGES = {'RequestReceived', 'ResponseStarted', 'ResponseComplete', 'Panic'}
PERMISSION_FIELDS = ('username', 'api_group', 'resource', 'subresource', 'namespace', 'name', 'verb')


def timestamp(value: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError('Expected an ISO 8601 timestamp with an explicit offset')
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError('Expected an ISO 8601 timestamp with an explicit offset')
    return parsed.astimezone(timezone.utc)


def text_field(obj: dict, key: str) -> str | None:
    value = obj.get(key)
    return value if isinstance(value, str) and value else None


def object_field(obj: dict, key: str) -> dict:
    value = obj.get(key)
    return value if isinstance(value, dict) else {}


def normalize(event: dict) -> dict:
    if (event.get('kind'), event.get('apiVersion'), event.get('level')) != (
        'Event', 'audit.k8s.io/v1', 'Metadata',
    ) or 'requestObject' in event or 'responseObject' in event:
        raise ValueError('Expected a metadata-only audit.k8s.io/v1 Event')
    audit_id = text_field(event, 'auditID')
    stage = text_field(event, 'stage')
    if not audit_id or stage not in STAGES:
        raise ValueError('Audit ID and recognized stage are required')
    occurred = timestamp(event.get('stageTimestamp'))

    user = object_field(event, 'user')
    username = text_field(user, 'username')
    impersonated = object_field(event, 'impersonatedUser')
    parts = username.split(':') if username else []
    service_account = None
    if 'impersonatedUser' in event:
        attribution = 'ambiguous_impersonation'
    elif len(parts) == 4 and parts[:2] == ['system', 'serviceaccount'] and all(parts[2:]):
        service_account = {'namespace': parts[2], 'name': parts[3]}
        attribution = 'service_account'
    elif username and username != 'system:anonymous' and not username.startswith('system:serviceaccount:'):
        attribution = 'authenticated_identity'
    else:
        attribution = 'unknown'

    ref = object_field(event, 'objectRef')
    group = ref.get('apiGroup')
    if group is None and (text_field(event, 'requestURI') or '').startswith('/api/'):
        group = ''
    annotations = object_field(event, 'annotations')
    decision = text_field(annotations, 'authorization.k8s.io/decision')
    if decision not in {'allow', 'forbid'}:
        decision = None
    code = object_field(event, 'responseStatus').get('code')
    if type(code) is not int or not 100 <= code <= 599:
        code = None
    if stage != 'ResponseComplete':
        outcome = 'unknown'
    elif decision == 'forbid' or code in (401, 403):
        outcome = 'denied'
    elif decision == 'allow' or (code is not None and 200 <= code < 300):
        outcome = 'allowed'
    else:
        outcome = 'unknown'
    return {
        'audit_id': audit_id,
        'stage': stage,
        'timestamp': occurred.isoformat(),
        'username': username,
        'impersonated_username': text_field(impersonated, 'username'),
        'attribution': attribution,
        'service_account': service_account,
        'api_group': group if isinstance(group, str) else None,
        'resource': text_field(ref, 'resource'),
        'subresource': text_field(ref, 'subresource'),
        'namespace': text_field(ref, 'namespace'),
        'name': text_field(ref, 'name'),
        'verb': text_field(event, 'verb'),
        'outcome': outcome,
        'authorization_decision': decision,
        'status_code': code,
    }


def counts_as_permission_use(row: dict) -> bool:
    return (
        row['outcome'] == 'allowed'
        and row['attribution'] in {'service_account', 'authenticated_identity'}
        and row['api_group'] is not None and bool(row['resource']) and bool(row['verb'])
    )


def normalize_line(line):
    event = json.loads(line)
    if not isinstance(event, dict):
        raise ValueError('Audit event must be an object')
    row = normalize(event)
    extra = object_field(object_field(event, 'user'), 'extra')
    uids = extra.get('authentication.kubernetes.io/pod-uid')
    uid = uids[0] if isinstance(uids, list) and len(uids) == 1 else None
    return row, uid if isinstance(uid, str) and uid else None


def replay(
    lines: Iterable[str], *, source: str, start: datetime, end: datetime,
    workload_snapshot: dict | None = None,
) -> dict:
    if not source.strip() or start.tzinfo is None or end.tzinfo is None or start >= end:
        raise ValueError('Provide a source and an ordered, timezone-aware observation window')
    records: dict[tuple[str, str], dict] = {}
    conflicts: set[tuple[str, str]] = set()
    pod_hints: dict[tuple[str, str], set[str | None]] = {}
    rejected = 0
    for line in lines:
        if not line.strip():
            continue
        try:
            row, uid = normalize_line(line)
        except ValueError:
            rejected += 1
            continue
        if not start <= timestamp(row['timestamp']) < end:
            continue
        key = (row['audit_id'], row['stage'])
        if key in records and records[key] != row:
            conflicts.add(key)
        records.setdefault(key, row)
        if workload_snapshot is not None:
            pod_hints.setdefault(key, set()).add(uid)

    return summarize(records, conflicts, pod_hints, rejected, source=source, start=start,
                     end=end, workload_snapshot=workload_snapshot)


def summarize(records, conflicts, pod_hints, rejected, *, source, start, end, workload_snapshot):
    events = [row for key, row in records.items() if key not in conflicts]
    events.sort(key=lambda row: (row['timestamp'], row['audit_id'], row['stage']))
    usage = Counter(
        tuple(row[field] for field in PERMISSION_FIELDS)
        for row in events
        if counts_as_permission_use(row)
    )
    report = {
        'source': source,
        'observation_window': {
            'start_inclusive': start.astimezone(timezone.utc).isoformat(),
            'end_exclusive': end.astimezone(timezone.utc).isoformat(),
        },
        'coverage': {
            'status': 'input_only' if events else 'no_events_in_window',
            'cluster_capture_completeness': 'unknown',
            'rejected_input_records': rejected,
            'conflicting_event_stages': len(conflicts),
            'uncertain_attribution': sum(row['attribution'] in {'unknown', 'ambiguous_impersonation'} for row in events),
            'unknown_outcomes': sum(row['outcome'] == 'unknown' for row in events),
            'missing_permission_fields': sum(
                row['api_group'] is None or not row['resource'] or not row['verb'] for row in events
            ),
        },
        'events': events,
        'denied_requests': sum(row['outcome'] == 'denied' for row in events),
        'observed_permission_uses': sum(usage.values()),
        'permission_usage': [
            {**dict(zip(PERMISSION_FIELDS, key)), 'count': count}
            for key, count in sorted(usage.items(), key=lambda item: tuple(value or '' for value in item[0]))
        ],
    }

    if workload_snapshot is not None:
        from .audit_schedule import enrich_schedule
        report['schedule_context'] = enrich_schedule(report, workload_snapshot, pod_hints, start, end)
    return report


def read_lines(paths: Iterable[Path]) -> Iterable[str]:
    for path in paths:
        with path.open(encoding='utf-8') as stream:
            yield from stream


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, help='Stable label for one cluster and audit source')
    parser.add_argument('--start', required=True, type=timestamp, help='Inclusive stage timestamp')
    parser.add_argument('--end', required=True, type=timestamp, help='Exclusive stage timestamp')
    parser.add_argument('files', nargs='+', type=Path, help='Metadata audit JSONL collected from the same source')
    parser.add_argument('--workload-snapshot', type=Path, help='Read-only Pod, Job and CronJob metadata JSON')
    args = parser.parse_args()
    try:
        snapshot = json.loads(args.workload_snapshot.read_text(encoding='utf-8')) if args.workload_snapshot else None
        if args.workload_snapshot and not isinstance(snapshot, dict):
            raise ValueError('Workload snapshot must be a JSON object')
        report = replay(read_lines(args.files), source=args.source, start=args.start, end=args.end,
                        workload_snapshot=snapshot)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
