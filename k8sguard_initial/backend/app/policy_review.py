"""Local review workflow for the existing RBAC recommendation engine."""
from datetime import datetime, timezone
from hashlib import sha256
from uuid import uuid4

from fastapi import APIRouter, File, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from pydantic import ValidationError

from .evidence_store import configured_path, encoded, get, put, transaction
from .rbac_admission import LAB_CONTEXT, LAB_NAMESPACE, validate_lab_proposal
from .rbac_review import AuditCoverage, review
from .runtime_baseline import current_baseline
from .scanner import MAX_BYTES, parse_manifests

router = APIRouter(prefix='/api/policy-reviews', tags=['policy review'])


async def read_upload(file: UploadFile) -> bytes:
    data = await file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(status_code=413, detail='Review input exceeds the 2 MiB upload limit')
    return data


@router.get('/current')
def current_review(request: Request):
    if path := configured_path():
        with transaction(path) as db:
            return get(db, 'review')
    return getattr(request.app.state, 'policy_review', None)


def stored_review(request, review_id):
    if path := configured_path():
        with transaction(path) as db:
            return get(db, 'review', review_id)
    stored = current_review(request)
    return stored if stored and stored['review_id'] == review_id else None


def fingerprint(value):
    return sha256(encoded(value).encode()).hexdigest()


@router.get('/{review_id}')
def get_review(request: Request, review_id: str):
    stored = stored_review(request, review_id)
    if stored is None:
        raise HTTPException(status_code=404, detail='Review unavailable. Generate a new review.')
    return stored


@router.post('')
async def generate_review(request: Request, manifests: UploadFile = File(...),
                          coverage: UploadFile | None = File(None)):
    baseline = await run_in_threadpool(current_baseline, request)
    if baseline is None:
        raise HTTPException(status_code=409, detail='Import a report in Runtime Baseline before reviewing a policy.')
    raw_manifests = await read_upload(manifests)
    raw_coverage = await read_upload(coverage) if coverage else None
    try:
        declaration = AuditCoverage.model_validate_json(raw_coverage) if raw_coverage is not None else None
        docs = parse_manifests(raw_manifests)
        result = review(docs, baseline, declaration)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail='Invalid audit coverage declaration.') from exc
    except (ValueError, TypeError, AttributeError, KeyError) as exc:
        raise HTTPException(status_code=422, detail='Invalid Kubernetes manifests for RBAC review.') from exc
    stored = {'review_id': str(uuid4()), 'created_at': datetime.now(timezone.utc).isoformat(),
              'baseline_digest': fingerprint(baseline.model_dump(mode='json')), **result}
    for row in stored['recommendations']:
        if proposal := row['proposal']:
            role = proposal['proposed_role']
            proposal['target'] = {'context': LAB_CONTEXT if role['metadata'].get('namespace') == LAB_NAMESPACE else None,
                                  'namespace': role['metadata'].get('namespace', 'default'),
                                  'kind': role['kind'], 'name': role['metadata']['name']}
            proposal['observation_window'] = stored['observation_window']
            proposal['proposal_digest'] = fingerprint({
                'review_id': stored['review_id'], 'baseline_digest': stored['baseline_digest'], 'proposal': proposal,
            })
    if path := configured_path():
        def save():
            with transaction(path) as db:
                put(db, 'review', stored['review_id'], stored)

        await run_in_threadpool(save)
    else:
        request.app.state.policy_review = stored
    return stored


@router.post('/{review_id}/grants/{grant_id}/admission')
def check_admission(request: Request, review_id: str, grant_id: str):
    stored = stored_review(request, review_id)
    if stored is None:
        raise HTTPException(status_code=404, detail='Review unavailable. Generate a new review.')
    row = next((row for row in stored['recommendations'] if row['grant']['grant_id'] == grant_id), None)
    if row is None or row['proposal'] is None:
        raise HTTPException(status_code=404, detail='No proposed Role for that grant.')
    return validate_lab_proposal(row['proposal'])
