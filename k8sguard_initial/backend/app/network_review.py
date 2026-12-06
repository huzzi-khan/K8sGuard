"""Review a closed, same-namespace Pod ingress inventory against verified Falco flows."""
import os
from ipaddress import IPv4Address
from subprocess import SubprocessError
from typing import Literal
from uuid import uuid4

import yaml
from fastapi import APIRouter, File, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from kubernetes import client
from kubernetes.client.exceptions import ApiException
from pydantic import BaseModel, Field, ValidationError
from urllib3.exceptions import HTTPError

from .audit_replay import timestamp
from .evidence_store import configured_path, get, put, transaction
from .module_a import oid, namespace
from .network_reachability import evaluate_flows
from .policy_review import read_upload
from .rbac_admission import LAB_NAMESPACE, lab_client
from .runtime_baseline import Text, Window, current_baseline
from .scanner import parse_manifests

router = APIRouter(prefix='/api/network-reviews', tags=['network policy review'])


class IngressCoverage(BaseModel):
    source: Text
    observation_window: Window
    namespace: Text
    destination_uid: Text
    required_peer_uids: list[Text] = Field(min_length=1)
    unnecessary_peer_uids: list[Text] = Field(min_length=1)
    basis: Text
    protocol: Literal['TCP'] = 'TCP'
    port: Literal[8080] = 8080


def review_ingress(docs, baseline, coverage):
    result = {'schema_version': 1, 'method': 'fixture_pod_ingress_v1', 'decision': 'defer',
              'reasons': [], 'observation_window': baseline.observation_window.model_dump(mode='json'),
              'coverage': coverage.model_dump(mode='json'), 'observed_connections': [],
              'modeled_reachability': [], 'proposal': None, 'admission': 'unchecked', 'live_connectivity': 'unverified'}

    def defer(reason):
        result['reasons'].append(reason)
        return result

    if (baseline.falco_source != coverage.source or baseline.observation_window != coverage.observation_window
            or baseline.snapshot_coverage != 'snapshot_only'
            or timestamp(baseline.snapshot_captured_at) < baseline.observation_window.end_exclusive):
        return defer('flow_source_window_or_snapshot_unverified')
    if (any(baseline.falco_coverage.get(key, 0) for key in
            ('malformed_records', 'uncertain_attribution', 'incomplete_events', 'capture_gaps',
             'retention_gap', 'expired_on_arrival', 'poll_before_window_end'))
            or baseline.falco_coverage.get('ingestion_status', 'reading') != 'reading'):
        return defer('flow_capture_has_visible_gaps')

    if len({oid(obj) for obj in docs}) != len(docs):
        return defer('duplicate_manifest_identity')
    if any(obj['kind'] not in {'Pod', 'Namespace', 'NetworkPolicy'} for obj in docs):
        return defer('unsupported_ingress_inventory')
    if len(docs) > 100 or any(obj['kind'] == 'NetworkPolicy'
                              and obj.get('apiVersion') != 'networking.k8s.io/v1' for obj in docs):
        return defer('unsupported_ingress_inventory')
    pods = [obj for obj in docs if obj['kind'] == 'Pod']
    pods_by_uid = {obj['metadata'].get('uid'): obj for obj in pods}
    required = set(coverage.required_peer_uids)
    unnecessary = set(coverage.unnecessary_peer_uids)
    destination = pods_by_uid.get(coverage.destination_uid)
    if (destination is None or required & unnecessary or coverage.destination_uid in required | unnecessary
            or len(pods) != len(pods_by_uid)
            or any(namespace(obj) != coverage.namespace or obj.get('spec', {}).get('hostNetwork') for obj in pods)
            or set(pods_by_uid) != required | unnecessary | {coverage.destination_uid}):
        return defer('peer_inventory_is_incomplete_or_unsupported')
    try:
        ip = str(IPv4Address(destination.get('status', {}).get('podIP')))
    except ValueError:
        return defer('destination_ip_unverified')
    if sum(obj.get('status', {}).get('podIP') == ip for obj in pods) != 1:
        return defer('destination_ip_ambiguous')

    def selector(obj):
        labels = obj['metadata'].get('labels') or {}
        if labels and sum(all(
                peer['metadata'].get('labels', {}).get(key) == value for key, value in labels.items()
        ) for peer in pods) == 1:
            return {'matchLabels': labels}
        return None

    target_selector = selector(destination)
    peers = [selector(pods_by_uid[uid]) for uid in sorted(required)]
    if target_selector is None or any(peer is None for peer in peers):
        return defer('pod_labels_do_not_select_exactly_the_reviewed_peers')
    verified = set()
    for workload in baseline.workloads:
        for flow in workload.tcp:
            pod = flow.attribution.pod
            if (not pod or flow.attribution.status != 'verified' or flow.missing_fields
                    or flow.destination_ip != ip or flow.destination_port != coverage.port
                    or (flow.protocol or '').upper() != coverage.protocol or flow.result != 'SUCCESS'
                    or not coverage.observation_window.start_inclusive <= timestamp(flow.timestamp)
                    < coverage.observation_window.end_exclusive):
                continue
            obj = pods_by_uid.get(pod.uid)
            if not obj or pod.kind != 'Pod' or pod.name != obj['metadata']['name'] or pod.namespace != namespace(obj):
                return defer('a_flow_source_does_not_match_the_reviewed_pod_inventory')
            occurred = timestamp(flow.timestamp)
            if timestamp(destination['metadata'].get('creationTimestamp')) > occurred:
                return defer('destination_pod_did_not_exist_at_flow_time')
            verified.add(pod.uid)
            result['observed_connections'].append({'source_uid': pod.uid, 'destination_uid': coverage.destination_uid,
                                                   'direction': 'outbound_connect', 'timestamp': flow.timestamp,
                                                   'protocol': coverage.protocol, 'port': coverage.port})
    if not required <= verified:
        return defer('required_connections_lack_verified_tcp_evidence')
    if verified - required:
        return defer('a_connection_outside_the_declared_required_peers_was_observed')

    proposed = {
        'apiVersion': 'networking.k8s.io/v1', 'kind': 'NetworkPolicy',
        'metadata': {'namespace': coverage.namespace, 'name': 'k8sguard-reviewed-ingress'},
        'spec': {'podSelector': target_selector, 'policyTypes': ['Ingress'],
                 'ingress': [{'from': [{'podSelector': peer} for peer in peers],
                              'ports': [{'protocol': coverage.protocol, 'port': coverage.port}]}]},
    }
    if any(oid(obj) == oid(proposed) for obj in docs):
        return defer('candidate_policy_already_exists')

    # Existing policy grants are additive. Evaluate both directions for every
    # declared peer, including existing egress isolation.
    def matrix(objects):
        return {row['source']: row for row in evaluate_flows(objects, (coverage.port,), coverage.protocol)
                if row['target'] == oid(destination)}

    before, after = matrix(docs), matrix([*docs, proposed])
    for uid in sorted(required | unnecessary):
        source = oid(pods_by_uid[uid])
        result['modeled_reachability'].append({'source_uid': uid, 'required': uid in required,
                                               'before': before[source], 'after': after[source]})
    if any(row['before']['policy_result'] != 'allowed'
           or row['after']['policy_result'] != ('allowed' if row['required'] else 'denied')
           for row in result['modeled_reachability']):
        return defer('existing_policy_union_or_egress_does_not_support_the_intended_change')
    manifest = yaml.safe_dump(proposed, sort_keys=False)
    result.update(decision='propose', reasons=['verified_required_connections_and_declared_peer_inventory'],
                  proposal={'manifest': proposed, 'unified_diff': '--- /dev/null\n+++ network-policy.yaml\n'
                            + f'@@ -0,0 +1,{len(manifest.splitlines())} @@\n'
                            + ''.join('+' + line for line in manifest.splitlines(keepends=True)),
                            'dependency_impact': 'Ingress-only policy. Pod egress, including DNS, is unchanged.'})
    return result


@router.post('')
async def generate_network_review(request: Request, manifests: UploadFile = File(...),
                                  coverage: UploadFile = File(...)):
    baseline = await run_in_threadpool(current_baseline, request)
    if baseline is None:
        raise HTTPException(status_code=409, detail='Import or materialize a Runtime Baseline first.')
    manifests_bytes, coverage_bytes = await read_upload(manifests), await read_upload(coverage)
    try:
        result = await run_in_threadpool(review_ingress, parse_manifests(manifests_bytes), baseline,
                                        IngressCoverage.model_validate_json(coverage_bytes))
    except (ValidationError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise HTTPException(status_code=422, detail='Invalid NetworkPolicy snapshot or coverage declaration.') from exc
    result['review_id'] = str(uuid4())
    if path := configured_path():
        with transaction(path) as db:
            put(db, 'network_review', result['review_id'], result)
    else:
        request.app.state.network_review = result
    return result


@router.get('/{review_id}')
def get_network_review(request: Request, review_id: str):
    if path := configured_path():
        with transaction(path) as db:
            result = get(db, 'network_review', review_id)
    else:
        result = getattr(request.app.state, 'network_review', None)
    if not result or result['review_id'] != review_id:
        raise HTTPException(status_code=404, detail='NetworkPolicy review unavailable.')
    return result


@router.post('/{review_id}/admission')
def network_admission(request: Request, review_id: str):
    review = get_network_review(request, review_id)
    manifest = review['proposal']['manifest'] if review['proposal'] else None
    verdict = {'schema_version': 1, 'method': 'kubernetes_server_dry_run', 'operation': 'create',
               'status': 'unavailable', 'detail': 'No enabled lab proposal for this review.'}
    if (not manifest or manifest['metadata']['namespace'] != LAB_NAMESPACE
            or os.environ.get('K8SGUARD_ENABLE_LAB_DRY_RUN') != '1'):
        return verdict
    try:
        with lab_client() as api:
            response = client.NetworkingV1Api(api).create_namespaced_network_policy(
                LAB_NAMESPACE, manifest, dry_run='All', _request_timeout=8,
            )
            if api.sanitize_for_serialization(response)['spec'] != manifest['spec']:
                return {**verdict, 'status': 'rejected', 'detail': 'Admission returned a different policy spec.'}
    except ApiException as exc:
        return {**verdict, 'status': 'rejected' if exc.status in (400, 401, 403, 409, 422) else 'unavailable',
                'detail': f'Lab API returned HTTP {exc.status}.'}
    except (HTTPError, OSError, ValueError, SubprocessError):
        return {**verdict, 'detail': 'The named lab API could not be verified or reached.'}
    return {**verdict, 'status': 'accepted', 'detail': 'The lab API accepted the proposed NetworkPolicy.'}
