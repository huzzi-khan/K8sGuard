"""Explicit, authenticated Role changes for the isolated kind fixture."""
import fcntl
import os
import secrets
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from subprocess import SubprocessError
from uuid import uuid4

from fastapi import APIRouter, Header, HTTPException, Request
from kubernetes import client
from kubernetes.client.exceptions import ApiException
from pydantic import BaseModel, Field
from urllib3.exceptions import HTTPError

from .audit_replay import timestamp
from .evidence_store import configured_path, get, put, transaction
from .policy_review import fingerprint, stored_review
from .rbac_admission import LAB_CONTEXT, LAB_NAMESPACE, lab_client
from .runtime_baseline import current_baseline

router = APIRouter(prefix='/api/lab-policy-actions', tags=['kind lab policy actions'])
ROLE = 'routine-reader'
WRITER = 'k8sguard-policy-writer'
READER = 'routine'
REQUIRED = 'routine-settings'
REMOVED = 'legacy-settings'
ANNOTATION = 'k8sguard.local/policy-action'
FRESH_FOR = timedelta(hours=1)
TIMEOUT = 8


class ApprovalRequest(BaseModel):
    review_id: str
    grant_id: str
    proposal_digest: str
    reason: str = Field(min_length=1, max_length=500)


def fail(status, detail):
    raise HTTPException(status_code=status, detail=detail)


def gate(token):
    path = configured_path()
    expected = os.environ.get('K8SGUARD_LAB_CONTROL_TOKEN')
    reviewer = os.environ.get('K8SGUARD_LAB_REVIEWER', '').strip()
    if os.environ.get('K8SGUARD_ENABLE_LAB_WRITES') != '1' or not path or not expected or not reviewer:
        fail(503, 'Lab policy writes are disabled.')
    if not token or not secrets.compare_digest(token.encode(), expected.encode()):
        fail(403, 'A valid local lab control token is required.')
    return path, reviewer


def now():
    return datetime.now(timezone.utc)


def fresh(review, baseline):
    instant = now()
    if (baseline is None or fingerprint(baseline.model_dump(mode='json')) != review['baseline_digest']
            or not instant - FRESH_FOR <= timestamp(review['created_at']) <= instant
            or not instant - FRESH_FOR <= timestamp(review['observation_window']['end_exclusive']) <= instant):
        fail(409, 'The reviewed baseline changed or the review or evidence window is stale.')


@contextmanager
def credentials(account):
    """Build a token-only client from the verified kind server and CA."""
    with lab_client() as verified:
        path = Path(f'/tmp/k8sguard-m0-{os.getuid()}/{account}.token')
        if path.is_symlink() or not path.is_file():
            fail(503, 'Lab service account token file is missing.')
        stat = path.stat()
        if stat.st_uid != os.getuid() or stat.st_mode & 0o077:
            fail(503, 'Lab service account token file must be private.')
        cfg = client.Configuration()
        cfg.host = verified.configuration.host
        cfg.ssl_ca_cert = verified.configuration.ssl_ca_cert
        cfg.api_key['authorization'] = path.read_text().strip()
        cfg.api_key_prefix['authorization'] = 'Bearer'
        with client.ApiClient(cfg) as api:
            auth = client.AuthenticationV1Api(api).create_self_subject_review(
                {'apiVersion': 'authentication.k8s.io/v1', 'kind': 'SelfSubjectReview'}, _request_timeout=TIMEOUT,
            )
            if auth.status.user_info.username != f'system:serviceaccount:{LAB_NAMESPACE}:{account}':
                fail(503, 'Lab service account identity does not match the configured fixture.')
            yield api


def probe(expected):
    """Verify the actual named ConfigMap reads as the fixture workload identity."""
    with credentials(READER) as api:
        core = client.CoreV1Api(api)
        for name, code in expected.items():
            try:
                core.read_namespaced_config_map(name, LAB_NAMESPACE, _request_timeout=TIMEOUT)
                actual = 200
            except ApiException as exc:
                actual = exc.status
            if actual != code:
                fail(409, f'Fixture workload access check failed for {name} (expected {code}, got {actual}).')
    return expected


def read_role(api):
    rbac = client.RbacAuthorizationV1Api(api)
    role = rbac.read_namespaced_role(ROLE, LAB_NAMESPACE, _request_timeout=TIMEOUT)
    return api.sanitize_for_serialization(role)


def checked_binding(api, binding):
    rbac = client.RbacAuthorizationV1Api(api)
    values = rbac.list_namespaced_role_binding(LAB_NAMESPACE, _request_timeout=TIMEOUT)
    references = [
        {'name': row.metadata.name, 'role_ref': api.sanitize_for_serialization(row.role_ref),
         'subjects': api.sanitize_for_serialization(row.subjects)}
        for row in values.items if row.role_ref.kind == 'Role' and row.role_ref.name == ROLE
    ]
    if references != [binding]:
        fail(409, 'The live Role bindings differ from the reviewed single fixture binding.')


def check_scope(proposal):
    def rule(name):
        return {'apiGroups': [''], 'resources': ['configmaps'], 'verbs': ['get'], 'resourceNames': [name]}

    if (proposal['target'] != {'context': LAB_CONTEXT, 'namespace': LAB_NAMESPACE, 'kind': 'Role', 'name': ROLE}
            or sorted(map(fingerprint, proposal['before_rules'])) != sorted(map(fingerprint, [rule(REQUIRED), rule(REMOVED)]))
            or proposal['proposed_role']['rules'] != [rule(REQUIRED)]
            or proposal['reviewed_binding']['subjects'] != [
                {'kind': 'ServiceAccount', 'namespace': LAB_NAMESPACE, 'name': READER},
            ]):
        fail(409, 'The write path only supports the routine-reader ConfigMap fixture.')


def replace(api, body, dry_run):
    rbac = client.RbacAuthorizationV1Api(api)
    return api.sanitize_for_serialization(rbac.replace_namespaced_role(
        ROLE, LAB_NAMESPACE, body, dry_run='All' if dry_run else None, _request_timeout=TIMEOUT,
    ))


def remote_error(exc):
    if isinstance(exc, ApiException) and exc.status in {400, 401, 403, 404, 409, 422}:
        fail(409, f'Lab API refused the operation (HTTP {exc.status}).')
    fail(503, 'Could not verify the lab operation. Retry to reconcile any pending write.')


@router.post('/approvals', status_code=201)
def approve(request: Request, body: ApprovalRequest, x_lab_control_token: str | None = Header(default=None)):
    path, reviewer = gate(x_lab_control_token)
    review = stored_review(request, body.review_id)
    row = next((row for row in review['recommendations'] if row['grant']['grant_id'] == body.grant_id), None) if review else None
    if not row or not row['proposal']:
        fail(404, 'No stored proposal for this review and grant.')
    proposal = row['proposal']
    if proposal['proposal_digest'] != body.proposal_digest or not body.reason.strip():
        fail(409, 'Approval must identify the reviewed proposal digest and include a reason.')
    check_scope(proposal)
    fresh(review, current_baseline(request))
    try:
        with credentials(WRITER) as api:
            checked_binding(api, proposal['reviewed_binding'])
            role = read_role(api)
    except (ApiException, HTTPError, OSError, ValueError, SubprocessError) as exc:
        remote_error(exc)
    if role['rules'] != proposal['before_rules']:
        fail(409, 'The live Role rules differ from the reviewed input.')
    identifier = body.proposal_digest
    approval = {'schema_version': 1, 'id': identifier, 'reviewer': reviewer, 'reason': body.reason.strip(),
                'approved_at': now().isoformat(), 'review_id': body.review_id, 'grant_id': body.grant_id,
                'proposal': proposal, 'prior': role}
    with transaction(path) as db:
        existing = get(db, 'approval', identifier)
        if existing:
            return existing
        put(db, 'approval', identifier, approval)
    return approval


@contextmanager
def operation_lock(path):
    fd = os.open(f'{path}.actions.lock', os.O_NOFOLLOW | os.O_CREAT | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def state(path, kind, identifier):
    with transaction(path) as db:
        return get(db, kind, identifier)


def record(path, kind, identifier, value):
    with transaction(path) as db:
        put(db, kind, identifier, value)
    return value


def transition(request, path, identifier, action):
    with operation_lock(path):
        approval = state(path, 'approval', identifier)
        if not approval:
            fail(404, 'Lab approval is unavailable.')
        complete = state(path, action, identifier)
        if complete:
            return complete
        proposal = approval['proposal']
        prior = approval['prior']
        expected = prior
        rules = proposal['proposed_role']['rules']
        after_access = {REQUIRED: 200, REMOVED: 403}
        if action == 'rollback':
            applied = state(path, 'apply', identifier)
            if not applied and not state(path, 'apply_intent', identifier):
                fail(409, 'A recorded apply is required before rollback.')
            expected, rules = applied['role'] if applied else None, prior['rules']
            after_access = {REQUIRED: 200, REMOVED: 200}
        pending = state(path, action + '_intent', identifier)
        tag = f'{action}:{identifier}'
        with credentials(WRITER) as api:
            checked_binding(api, proposal['reviewed_binding'])
            live = read_role(api)
            if live['metadata']['uid'] != prior['metadata']['uid']:
                fail(409, 'The approved Role UID changed.')
            if pending and (live['metadata'].get('annotations') or {}).get(ANNOTATION) == tag:
                if live['rules'] != rules:
                    fail(409, 'The Role changed after the recorded write attempt.')
                updated = live
            else:
                if action == 'apply':
                    fresh(stored_review(request, approval['review_id']), current_baseline(request))
                    if now() - timestamp(approval['approved_at']) > FRESH_FOR:
                        fail(409, 'Lab approval expired.')
                if expected is None:
                    if ((live['metadata'].get('annotations') or {}).get(ANNOTATION) != f'apply:{identifier}'
                            or live['rules'] != proposal['proposed_role']['rules']):
                        fail(409, 'The pending apply could not be verified for rollback.')
                    expected = live
                if (live['metadata']['resourceVersion'] != expected['metadata']['resourceVersion']
                        or live['rules'] != expected['rules']):
                    fail(409, 'The approved live Role rules or resource version changed.')
                if action == 'apply':
                    probe({REQUIRED: 200, REMOVED: 200})
                body = deepcopy(live)
                body['rules'] = rules
                body['metadata']['annotations'] = {**(body['metadata'].get('annotations') or {}), ANNOTATION: tag}
                admitted = replace(api, body, dry_run=True)
                if admitted['rules'] != rules or admitted['metadata']['annotations'].get(ANNOTATION) != tag:
                    fail(409, 'Admission changed the approved rules or action marker.')
                if not pending:
                    record(path, action + '_intent', identifier,
                           {'recorded_at': now().isoformat(), 'resource_version': live['metadata']['resourceVersion'],
                            'admission': 'accepted', 'approval_id': identifier})
                checked_binding(api, proposal['reviewed_binding'])
                if action == 'apply':
                    fresh(stored_review(request, approval['review_id']), current_baseline(request))
                updated = replace(api, body, dry_run=False)
                live = read_role(api)
                if live['metadata']['resourceVersion'] != updated['metadata']['resourceVersion']:
                    fail(409, 'The Role changed during post-write verification.')
            checked_binding(api, proposal['reviewed_binding'])
            if updated['rules'] != rules or (updated['metadata'].get('annotations') or {}).get(ANNOTATION) != tag:
                fail(409, 'The stored Role differs from the approved action.')
            verified = probe(after_access)
            checked_binding(api, proposal['reviewed_binding'])
            if read_role(api)['metadata']['resourceVersion'] != updated['metadata']['resourceVersion']:
                fail(409, 'The Role changed during workload verification.')
        return record(path, action, identifier, {'schema_version': 1, 'approval_id': identifier,
                      'status': 'applied' if action == 'apply' else 'rolled_back',
                      'admission': 'accepted', 'verified_at': now().isoformat(),
                      'role': updated, 'workload_access': verified})


def run_action(request, identifier, action, token):
    path, _ = gate(token)
    try:
        return transition(request, path, identifier, action)
    except (ApiException, HTTPError, OSError, ValueError, SubprocessError, HTTPException) as exc:
        try:
            if isinstance(exc, HTTPException):
                raise exc
            remote_error(exc)
        except HTTPException as error:
            if state(path, 'approval', identifier):
                record(path, f'action_failure:{identifier}', str(uuid4()),
                       {'action': action, 'recorded_at': now().isoformat(), 'status': error.status_code,
                        'detail': error.detail})
            raise


@router.post('/approvals/{identifier}/apply')
def apply(request: Request, identifier: str, x_lab_control_token: str | None = Header(default=None)):
    return run_action(request, identifier, 'apply', x_lab_control_token)


@router.post('/approvals/{identifier}/rollback')
def rollback(request: Request, identifier: str, x_lab_control_token: str | None = Header(default=None)):
    return run_action(request, identifier, 'rollback', x_lab_control_token)


@router.get('/approvals/{identifier}')
def history(identifier: str, x_lab_control_token: str | None = Header(default=None)):
    path, _ = gate(x_lab_control_token)
    with transaction(path) as db:
        approval = get(db, 'approval', identifier)
        if not approval:
            fail(404, 'Lab approval is unavailable.')
        return {**{kind: get(db, kind, identifier) for kind in
                   ('approval', 'apply_intent', 'apply', 'rollback_intent', 'rollback')},
                'failures': [get(db, f'action_failure:{identifier}', row[0]) for row in db.execute(
                    'SELECT id FROM artifacts WHERE kind=? ORDER BY seq', (f'action_failure:{identifier}',),
                )]}
