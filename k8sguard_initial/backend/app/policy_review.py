"""Local review workflow for the existing RBAC recommendation engine."""
from uuid import uuid4

from fastapi import APIRouter, File, HTTPException, Request, UploadFile
from pydantic import ValidationError

from .rbac_admission import validate_lab_proposal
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
    return getattr(request.app.state, 'policy_review', None)


@router.post('')
async def generate_review(request: Request, manifests: UploadFile = File(...),
                          coverage: UploadFile | None = File(None)):
    baseline = current_baseline(request)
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
    stored = {'review_id': str(uuid4()), **result}
    request.app.state.policy_review = stored
    return stored


@router.post('/{review_id}/grants/{grant_id}/admission')
def check_admission(request: Request, review_id: str, grant_id: str):
    stored = current_review(request)
    if stored is None or stored['review_id'] != review_id:
        raise HTTPException(status_code=404, detail='Review unavailable. Generate a new review.')
    row = next((row for row in stored['recommendations'] if row['grant']['grant_id'] == grant_id), None)
    if row is None or row['proposal'] is None:
        raise HTTPException(status_code=404, detail='No proposed Role for that grant.')
    return validate_lab_proposal(row['proposal'])
