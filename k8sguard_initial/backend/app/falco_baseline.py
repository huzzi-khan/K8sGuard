"""Build a metadata-only workload baseline from API audit and Falco JSONL."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime
from ipaddress import IPv4Address
from pathlib import Path

from .audit_replay import counts_as_permission_use, object_field, read_lines, replay, text_field, timestamp
from .audit_schedule import controller, identity, index_snapshot, optional_time, pod_account

RULES = {
    'K8sGuard benign process probe': 'process_exec',
    'K8sGuard benign HTTP connect': 'tcp_connect',
}


def field(fields: dict, name: str) -> str | None:
    value = text_field(fields, name)
    return value if value not in {'<NA>', 'N/A'} else None


def container_id(value: str | None) -> str | None:
    if not value:
        return None
    token = value.split('://')[-1].lower()
    return token if re.fullmatch(r'[a-f0-9]{12,64}', token) else None


def normalize(event: dict, source: str) -> tuple[datetime, dict]:
    original_time = event.get('time')
    instant = timestamp(original_time)
    # Falco has nanosecond timestamps. Preserve the extra digits for replay
    # identity even though the observation window uses Python datetimes.
    fraction = re.search(r'[.,](\d+)(?=Z|[+-]\d)', original_time)
    precise_time = instant.strftime('%Y-%m-%dT%H:%M:%S.') + (
        fraction[1].ljust(9, '0') if fraction else '000000000'
    ) + 'Z'
    fields = object_field(event, 'output_fields')
    kind = RULES[event['rule']]
    row = {
        'timestamp': precise_time, 'type': kind, 'source': source,
        'sensor_type': event['source'], 'rule': event['rule'],
        'namespace': field(fields, 'k8s.ns.name'), 'pod_name': field(fields, 'k8s.pod.name'),
        'pod_uid': field(fields, 'k8s.pod.uid'),
        'container_id': container_id(field(fields, 'container.full_id') or field(fields, 'container.id')),
        'container_name': field(fields, 'container.name'), 'syscall': field(fields, 'evt.type'),
    }
    if kind == 'process_exec':
        row['process_name'] = field(fields, 'proc.name')
        needed = ('process_name',)
    else:
        destination = field(fields, 'fd.rip')
        try:
            destination = str(IPv4Address(destination))
        except ValueError:
            destination = None
        port = fields.get('fd.rport')
        if isinstance(port, str) and re.fullmatch(r'[0-9]{1,5}', port):
            port = int(port)
        row.update(destination_ip=destination,
                   destination_port=port if type(port) is int and 1 <= port <= 65535 else None,
                   protocol=field(fields, 'fd.l4proto'), result=field(fields, 'evt.res'))
        needed = ('destination_ip', 'destination_port', 'protocol', 'result')
    row['missing_fields'] = [name for name in needed if row[name] is None]
    if not (row['pod_uid'] or row['container_id']):
        row['missing_fields'].append('pod_uid_or_container_id')
    return instant, row


def normalize_line(line, source):
    event = json.loads(line)
    if not isinstance(event, dict) or not text_field(event, 'source') or not text_field(event, 'rule'):
        raise ValueError('Expected a Falco alert')
    if event['source'] != 'syscall' or event['rule'] not in RULES:
        return None
    return normalize(event, source)


def falco_records(lines, source: str, start: datetime, end: datetime) -> tuple[list, dict]:
    records = {}
    malformed = set()
    unsupported = set()
    for line in lines:
        if not line.strip():
            continue
        fingerprint = hashlib.sha256(line.strip().encode()).hexdigest()
        try:
            normalized = normalize_line(line, source)
            if normalized is None:
                unsupported.add(fingerprint)
                continue
            instant, row = normalized
        except ValueError:
            malformed.add(fingerprint)
            continue
        if start <= instant < end:
            key = json.dumps(row, sort_keys=True)
            records[key] = row

    return sorted(records.values(), key=lambda row: (row['timestamp'], json.dumps(row, sort_keys=True))), {
        'cluster_capture_completeness': 'unknown',
        'malformed_records': len(malformed), 'unsupported_records': len(unsupported),
    }


def runtime_pod(event: dict, pods: list, containers: list, end: datetime, captured: datetime):
    uid, cid = event['pod_uid'], event['container_id']
    if captured < end:
        return None, 'snapshot_before_window_end'
    if not (uid or cid):
        return None, 'insufficient_identity_metadata'
    if cid:
        matches = [(pod, name) for pod, name, full in containers if full.startswith(cid)]
        if uid:
            matches = [(pod, name) for pod, name in matches if pod['metadata']['uid'] == uid]
        if event['container_name']:
            matches = [(pod, name) for pod, name in matches if name == event['container_name']]
        candidates = [pod for pod, _ in matches]
    else:
        candidates = [pod for pod in pods if pod['metadata']['uid'] == uid]
    for field_name, key in (('namespace', 'namespace'), ('pod_name', 'name')):
        if event[field_name]:
            candidates = [pod for pod in candidates if pod['metadata'][key] == event[field_name]]
    if len(candidates) != 1:
        return None, 'ambiguous_identity' if candidates else 'identity_missing_or_conflicting_in_snapshot'
    pod = candidates[0]
    created = optional_time(pod['metadata'].get('creationTimestamp'))
    if created is None or created > timestamp(event['timestamp']):
        return None, 'pod_timing_unverified'
    return pod, 'container_id' if cid else 'pod_uid'


def build_baseline(audit_lines, runtime_lines, snapshot: dict, *, source: str, falco_source: str,
                   start: datetime, end: datetime) -> dict:
    if not falco_source.strip():
        raise ValueError('Provide a Falco source label')
    audit = replay(audit_lines, source=source, start=start, end=end, workload_snapshot=snapshot)
    records, coverage = falco_records(runtime_lines, falco_source, start, end)
    return correlate(audit, records, coverage, snapshot, falco_source, end)


def correlate(audit, records, coverage, snapshot, falco_source, end):
    context = audit['schedule_context']
    captured = timestamp(context['snapshot_captured_at'])
    objects = index_snapshot(snapshot)
    pods = [obj for obj in objects.values() if obj['kind'] == 'Pod']
    containers = []
    for pod in pods:
        status = object_field(pod, 'status')
        for key in ('containerStatuses', 'initContainerStatuses', 'ephemeralContainerStatuses'):
            entries = status.get(key)
            for item in entries if isinstance(entries, list) else []:
                if isinstance(item, dict) and (cid := container_id(text_field(item, 'containerID'))):
                    containers.append((pod, item.get('name'), cid))

    workloads: dict = {}

    def bucket(workload: dict) -> dict:
        return workloads.setdefault(workload['uid'], {
            'workload': workload, 'service_accounts': [], 'api_permission_uses': 0,
            'api_denied_requests': 0, 'process_observations': 0, 'tcp_connect_observations': 0,
            'scheduling': {'configuration': None, 'observed_runs': []},
        })

    for schedule in context['schedules']:
        bucket(schedule['cronjob'])['scheduling']['configuration'] = schedule
    for run in context['observed_runs']:
        bucket(run['cronjob'] or run['job'])['scheduling']['observed_runs'].append(run)
    audit_events = {(row['audit_id'], row['stage']): row for row in audit['events']}
    for row in context['event_attribution']:
        # A standalone Pod is still a workload once its audit Pod UID was verified.
        if row['status'] == 'verified' or (row['pod'] and row['reason'] == 'no_controller'):
            entry = bucket(row['cronjob'] or row['job'] or row['pod'])
            event = audit_events[row['audit_id'], row['stage']]
            entry['api_permission_uses'] += counts_as_permission_use(event)
            entry['api_denied_requests'] += event['outcome'] == 'denied'
            if event['username'] not in entry['service_accounts']:
                entry['service_accounts'].append(event['username'])

    for event in records:
        pod, reason = runtime_pod(event, pods, containers, end, captured)
        event['attribution'] = {'status': 'uncertain', 'reason': reason}
        if pod is None:
            continue
        pod_identity = identity(pod)
        event['attribution']['pod'] = pod_identity
        job, owner_status = controller(pod, 'Job', objects)
        cronjob = None
        if job:
            cronjob, owner_status = controller(job, 'CronJob', objects)
        if cronjob is None and owner_status != 'no_controller':
            event['attribution']['reason'] = owner_status
            continue
        workload = identity(cronjob or job or pod)
        event['attribution'].update(status='verified', workload=workload)
        entry = bucket(workload)
        principal = f"system:serviceaccount:{pod_identity['namespace']}:{pod_account(pod)}"
        if principal not in entry['service_accounts']:
            entry['service_accounts'].append(principal)
        if not event['missing_fields']:
            count = 'process_observations' if event['type'] == 'process_exec' else 'tcp_connect_observations'
            entry[count] += 1

    coverage.update(
        included_events=len(records),
        uncertain_attribution=sum(row['attribution']['status'] != 'verified' for row in records),
        incomplete_events=sum(bool(row['missing_fields']) for row in records),
    )
    return {'observation_window': audit['observation_window'], 'audit': audit,
            'falco': {'source': falco_source, 'coverage': coverage, 'events': records},
            'workloads': sorted(workloads.values(), key=lambda row: row['workload']['uid'])}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, help='Audit and workload snapshot source')
    parser.add_argument('--falco-source', required=True, help='Falco sensor label from the same cluster')
    parser.add_argument('--start', required=True, type=timestamp)
    parser.add_argument('--end', required=True, type=timestamp)
    parser.add_argument('--workload-snapshot', required=True, type=Path)
    parser.add_argument('--audit-file', required=True, type=Path, action='append')
    parser.add_argument('--falco-file', required=True, type=Path, action='append')
    args = parser.parse_args()
    try:
        snapshot = json.loads(args.workload_snapshot.read_text(encoding='utf-8'))
        if not isinstance(snapshot, dict):
            raise ValueError('Workload snapshot must be a JSON object')
        report = build_baseline(read_lines(args.audit_file), read_lines(args.falco_file), snapshot,
                                source=args.source, falco_source=args.falco_source, start=args.start, end=args.end)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
