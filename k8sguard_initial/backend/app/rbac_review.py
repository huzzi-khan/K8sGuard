"""Review declared RBAC permissions against version 1 baseline evidence."""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
from difflib import unified_diff
import json
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel

from .audit_replay import timestamp
from .module_a import WORKLOADS, namespace, native_kind, pod_spec
from .rbac_rule_semantics import RBAC_GROUP, covers_group, covers_resource, covers_verb
from .runtime_baseline import Baseline, Text, Window
from .scanner import analyze, identity, parse_manifests


class ReadScope(BaseModel):
    service_account: Text
    namespace: Text
    api_group: Literal['']
    resource: Literal['configmaps']
    verb: Literal['get']
    name: Text


class AuditCoverage(BaseModel):
    source: Text
    observation_window: Window
    basis: Text
    complete_named_reads: list[ReadScope]


def narrow(grant):
    return (grant['role'].startswith('Role/') and grant['binding'].startswith('RoleBinding/')
            and grant['scope'] != '*' and (grant['api_group'], grant['resource'], grant['verb']) == ('', 'configmaps', 'get')
            and bool(grant['resource_names'])
            and all(name and name != '*' for name in grant['resource_names']))


def check_single_rule(docs, grant, static):
    role = next((obj for obj in docs if identity(obj) == grant['role']), None)
    if role is None:
        return None
    namespace = grant['scope']
    matching = [obj for obj in docs if obj.get('apiVersion') == RBAC_GROUP + '/v1'
                and obj['kind'] == 'RoleBinding'
                and obj['metadata'].get('namespace', 'default') == namespace
                and obj.get('roleRef', {}).get('kind') == 'Role'
                and obj['roleRef'].get('name') == role['metadata']['name']]
    if (len(matching) != 1 or identity(matching[0]) != grant['binding']
            or matching[0]['roleRef'].get('apiGroup') != RBAC_GROUP):
        return None
    subjects = matching[0].get('subjects', [])
    if len(subjects) != 1 or subjects[0].get('kind') != 'ServiceAccount':
        return None
    # An alternative grant would leave the same authorization effective.
    for other in static['permission_grants']:
        if (other['grant_id'] != grant['grant_id'] and other['subject'] == grant['subject']
                and other['scope'] in ('*', namespace)
                and covers_group(other['api_group'], '') and covers_resource(other['resource'], 'configmaps')
                and covers_verb(other['verb'], 'get')
                and (not other['resource_names'] or set(grant['resource_names']).intersection(other['resource_names']))):
            return None
    expected = {'apiGroups': [''], 'resources': ['configmaps'], 'verbs': ['get']}
    indices = [
        i for i, rule in enumerate(role.get('rules', []))
        if isinstance(rule, dict) and {key: val for key, val in rule.items() if key != 'resourceNames'} == expected
        and isinstance(rule.get('resourceNames'), list)
        and all(isinstance(name, str) for name in rule['resourceNames'])
        and sorted(rule['resourceNames']) == sorted(grant['resource_names'])
    ]
    return (role, indices[0], matching[0]) if len(indices) == 1 else None


def proposed_diff(docs, grant, static):
    replacement = check_single_rule(docs, grant, static)
    if replacement is None:
        return None
    role, index, binding = replacement
    changed = deepcopy(role)
    del changed['rules'][index]
    after = analyze([changed if obj is role else obj for obj in docs])
    before_ids = {row['grant_id'] for row in static['permission_grants']}
    after_ids = {row['grant_id'] for row in after['permission_grants']}
    if after_ids != before_ids - {grant['grant_id']} or after['unresolved_references']:
        return None
    before_yaml = yaml.safe_dump(role, sort_keys=False).splitlines(keepends=True)
    after_yaml = yaml.safe_dump(changed, sort_keys=False).splitlines(keepends=True)
    return {
        'role': grant['role'],
        'before_rules': role['rules'],
        'reviewed_binding': {'name': binding['metadata']['name'], 'role_ref': binding['roleRef'],
                             'subjects': binding['subjects']},
        'proposed_role': changed,
        'unified_diff': ''.join(unified_diff(before_yaml, after_yaml, 'role.before.yaml', 'role.proposed.yaml')),
        'validation': {'method': 'module_a_offline_reanalysis', 'removed_grant_id': grant['grant_id'],
                       'other_modeled_grants_preserved': len(after_ids)},
    }


def evidence_for(baseline, grant, username, coverage, manifest_workloads):
    name = grant['resource_names'][0] if len(grant['resource_names']) == 1 else None
    scope = dict(service_account=username, namespace=grant['scope'], api_group=grant['api_group'],
                 resource=grant['resource'], verb=grant['verb'], name=name)
    attested = (bool(grant['resource_names']) and coverage is not None and coverage.source == baseline.audit_source
                and coverage.observation_window == baseline.observation_window
                and all(any(row.model_dump() == {**scope, 'name': name} for row in coverage.complete_named_reads)
                        for name in grant['resource_names']))
    attributed = [row for workload in baseline.workloads for row in workload.audit]
    in_window = lambda row: (baseline.observation_window.start_inclusive <= timestamp(row.event.timestamp)
                              < baseline.observation_window.end_exclusive)

    def matches(row):
        event = row.event
        return (in_window(row) and event.username == username and grant['scope'] in ('*', event.namespace)
                and covers_group(grant['api_group'], event.api_group)
                and covers_resource(grant['resource'], '/'.join(filter(None, (event.resource, event.subresource))))
                and covers_verb(grant['verb'], event.verb)
                and (not grant['resource_names'] or event.name in grant['resource_names']))

    all_rows = attributed + baseline.unattributed_audit
    uses = sorted({row.event.audit_id for row in all_rows if row.counts_as_permission_use and matches(row)})
    denied = sorted({row.event.audit_id for row in all_rows if row.event.outcome == 'denied' and matches(row)})
    # A CronJob without a run may have no service-account label in the
    # baseline. Join its schedule through a verified static object UID.
    static_schedules = {(obj['metadata']['uid'], namespace(obj), obj['metadata']['name'])
                        for obj in manifest_workloads if obj['kind'] == 'CronJob' and obj['metadata'].get('uid')}
    candidates = [
        row for row in baseline.workloads
        if username in row.service_accounts or (
            not row.service_accounts and row.workload.kind == 'CronJob'
            and (row.workload.uid, row.workload.namespace, row.workload.name) in static_schedules
        )
    ]
    ambiguity = sorted({row.event.audit_id for row in baseline.unattributed_audit
                        if row.event.username in (username, None) and in_window(row)})
    schedule = candidates[0].scheduling if len(candidates) == 1 else None
    config = schedule.configuration if schedule else None
    incomplete = sorted({row.event.audit_id for row in all_rows
                         if in_window(row) and row.event.username == username
                         and row.event.verb == 'get' and row.event.resource == 'configmaps'
                         and (row.event.api_group is None or row.event.namespace is None or row.event.name is None)})
    return {
        'scope': scope, 'coverage': 'declared_for_exact_scope' if attested else 'unconfirmed',
        'coverage_basis': coverage.basis if attested else None,
        'observed_use_ids': uses, 'denied_request_ids': denied,
        'ambiguous_audit_ids': ambiguity,
        'incomplete_audit_ids': incomplete,
        'workloads': [row.workload.model_dump() for row in candidates],
        'schedule': config.model_dump() if config else None,
        'observed_runs': [run.model_dump() for run in schedule.observed_runs] if schedule else [],
        'workload_api_activity_ids': sorted({
            row.event.audit_id for workload in candidates for row in workload.audit
            if row.counts_as_permission_use and row.event.username == username and in_window(row)
        }),
    }, candidates


def review(docs: list[dict], baseline: Baseline, coverage: AuditCoverage | None = None) -> dict:
    if len({identity(obj) for obj in docs}) != len(docs):
        raise ValueError('Duplicate static resource identity')
    static = analyze(docs)
    recommendations = []
    gap_fields = ('rejected_input_records', 'conflicting_event_stages', 'uncertain_attribution',
                  'unknown_outcomes', 'missing_permission_fields')
    for grant in static['permission_grants']:
        _, ns, name = grant['subject'].split('/', 2)
        username = f'system:serviceaccount:{ns}:{name}'
        manifest_workloads = [
            obj for obj in docs if obj['kind'] in WORKLOADS and native_kind(obj)
            and namespace(obj) == ns and pod_spec(obj).get('serviceAccountName', 'default') == name
        ]
        evidence, candidates = evidence_for(baseline, grant, username, coverage, manifest_workloads)
        if narrow(grant):
            risk = {'level': 'limited', 'reason': 'Retaining this grant permits reading the listed ConfigMaps.'}
        else:
            risk = {'level': 'flagged' if grant['indicators'] else 'unassessed',
                    'reason': 'See the static permission indicators and granted scope.'}
        reasons = []
        if evidence['coverage'] == 'unconfirmed':
            reasons.append('named_read_coverage_unconfirmed')
        if (evidence['incomplete_audit_ids'] or baseline.audit_coverage.get('status') != 'input_only'
                or any(baseline.audit_coverage.get(key) != 0 for key in gap_fields)):
            reasons.append('audit_coverage_gaps')
        if ('ingestion_status' in baseline.audit_coverage
                and (baseline.audit_coverage['ingestion_status'] != 'reading'
                     or any(baseline.audit_coverage.get(key, 0) for key in
                            ('capture_gaps', 'retention_gap', 'expired_on_arrival', 'poll_before_window_end')))):
            reasons.append('live_audit_ingestion_incomplete')
        if (baseline.snapshot_coverage != 'snapshot_only'
                or timestamp(baseline.snapshot_captured_at) < baseline.observation_window.end_exclusive):
            reasons.append('workload_snapshot_coverage_unconfirmed')
        if len(candidates) != 1 or evidence['ambiguous_audit_ids']:
            reasons.append('workload_attribution_ambiguous_or_missing')
        if (len(manifest_workloads) != 1 or len(candidates) != 1
                or manifest_workloads[0]['kind'] != candidates[0].workload.kind
                or manifest_workloads[0]['metadata']['name'] != candidates[0].workload.name):
            reasons.append('static_workload_missing_or_shared')
        if static['unresolved_references']:
            reasons.append('static_references_unresolved')
        schedule = candidates[0].scheduling if len(candidates) == 1 else None
        if schedule is None or schedule.configuration is None or schedule.configuration.opportunity_status != 'evaluated':
            reasons.append('schedule_coverage_unconfirmed')
        elif not schedule.configuration.scheduled_opportunities:
            reasons.append('scheduled_work_outside_window')
        elif (schedule.configuration.suspended_at_capture
              or not all(slot.run_observed for slot in schedule.configuration.scheduled_opportunities)
              or any(not any(run.cronjob == candidates[0].workload and run.scheduled_at
                             and timestamp(run.scheduled_at) == timestamp(slot.time)
                             and baseline.observation_window.start_inclusive <= timestamp(run.started_at)
                             < baseline.observation_window.end_exclusive
                             for run in schedule.observed_runs)
                     for slot in schedule.configuration.scheduled_opportunities)):
            reasons.append('scheduled_runs_not_all_observed')
        if evidence['denied_request_ids']:
            reasons.append('matching_denied_attempt_observed')
        if len(candidates) == 1 and not evidence['workload_api_activity_ids']:
            reasons.append('no_confirmed_workload_api_activity')

        proposal = None
        if evidence['observed_use_ids']:
            decision, confidence = 'retain', 'observed_use'
            reasons.insert(0, 'matching_read_observed')
        else:
            if not narrow(grant):
                reasons.append('unsupported_grant_shape')
            elif not reasons:
                proposal = proposed_diff(docs, grant, static)
                if proposal is None:
                    reasons.append('shared_or_overlapping_grant_or_unverified_diff')
            decision, confidence = ('propose_removal', 'sufficient_for_review') if proposal else ('defer', 'insufficient')
        recommendations.append({
            'grant': grant, 'risk_of_retaining': risk, 'change_confidence': confidence, 'decision': decision,
            'reasons': reasons or ['in_scope_audit_and_scheduled_activity_without_matching_read'],
            'evidence': evidence, 'proposal': proposal,
            'audit_only_decision': 'retain' if evidence['observed_use_ids'] else 'propose_removal',
        })
    modeled = Counter(row['grant']['subject'] for row in recommendations)
    exercised = Counter(row['grant']['subject'] for row in recommendations if row['evidence']['observed_use_ids'])
    for row in recommendations:
        subject = row['grant']['subject']
        schedule = row['evidence']['schedule']
        slots = schedule['scheduled_opportunities'] if schedule and schedule['opportunity_status'] == 'evaluated' else None
        row['confidence_signals'] = {
            'schedule_coverage': {'nominal_slots': len(slots),
                                  'slots_with_retained_run': sum(slot['run_observed'] for slot in slots)}
            if slots is not None else None,
            'permission_coverage': {'modeled_grants': modeled[subject], 'exercised_grants': exercised[subject]},
            'peer_corroboration': 'unavailable_for_supported_fixture',
        }
    return {
        'schema_version': 1, 'method': 'named_configmap_read_review_v1',
        'audit_source': baseline.audit_source,
        'observation_window': baseline.observation_window.model_dump(mode='json'),
        'audit_input_coverage': baseline.audit_coverage,
        'static_unresolved_references': static['unresolved_references'],
        'recommendations': recommendations,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifests', required=True, type=Path)
    parser.add_argument('--baseline', required=True, type=Path, help='Version 1 baseline API JSON')
    parser.add_argument('--coverage', type=Path, help='Explicit evidence of audit coverage for named reads')
    args = parser.parse_args()
    try:
        docs = parse_manifests(args.manifests.read_bytes())
        baseline = Baseline.model_validate_json(args.baseline.read_bytes())
        coverage = AuditCoverage.model_validate_json(args.coverage.read_bytes()) if args.coverage else None
        print(json.dumps(review(docs, baseline, coverage), indent=2))
    except (ValueError, OSError) as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    main()
