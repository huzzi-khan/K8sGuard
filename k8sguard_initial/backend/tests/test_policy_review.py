from pathlib import Path
import runpy

from fastapi import FastAPI
from fastapi.testclient import TestClient
from kubernetes.client.exceptions import ApiException

from app import policy_review, rbac_admission
from app.runtime_baseline import router as baseline_router

DEMO = runpy.run_path(str(Path(__file__).resolve().parents[2] / 'evaluation' / 'rbac_review_check.py'))


def test_review_endpoint_runs_engine_and_validates_only_stored_proposal(tmp_path, monkeypatch):
    DEMO['export_lab_inputs'](tmp_path)
    app = FastAPI()
    app.include_router(baseline_router)
    app.include_router(policy_review.router)
    browser = TestClient(app)
    assert browser.get('/api/policy-reviews/current').json() is None
    uploads = {name: (filename, (tmp_path / filename).read_bytes())
               for name, filename in [('manifests', 'manifests.yaml'), ('coverage', 'coverage.json')]}
    assert browser.post('/api/policy-reviews', files=uploads).status_code == 409
    assert browser.post('/api/baselines', files={'file': ('baseline.json', (tmp_path / 'baseline.json').read_bytes())}).status_code == 200
    assert browser.post('/api/policy-reviews', files={**uploads, 'coverage': ('coverage.json', b'broken')}).status_code == 422
    response = browser.post('/api/policy-reviews', files=uploads)
    assert response.status_code == 200, response.text
    result = response.json()
    assert result == browser.get('/api/policy-reviews/current').json()
    rows = DEMO['by_name'](result)
    assert [rows[name]['decision'] for name in ('routine-settings', 'legacy-settings', 'maintenance-settings')] == [
        'retain', 'propose_removal', 'defer',
    ]
    base = f"/api/policy-reviews/{result['review_id']}/grants"
    assert browser.post(f"{base}/{rows['maintenance-settings']['grant']['grant_id']}/admission").status_code == 404
    recorded = []

    def validate(proposal):
        recorded.append(proposal)
        return {'status': 'accepted'}

    monkeypatch.setattr(policy_review, 'validate_lab_proposal', validate)
    response = browser.post(f"{base}/{rows['legacy-settings']['grant']['grant_id']}/admission",
                            json={'proposed_role': {'metadata': {'name': 'untrusted'}}})
    assert response.json() == {'status': 'accepted'}
    assert recorded == [rows['legacy-settings']['proposal']]
    assert recorded[0]['proposed_role']['metadata']['name'] == 'routine-reader'


def lab_proposal():
    docs, baseline, coverage = DEMO['scenario']('k8sguard-m0')
    result = policy_review.review(docs, baseline, coverage)
    return DEMO['by_name'](result)['legacy-settings']['proposal']


class FakeRoleApi:
    def __init__(self, live=None, reject=False):
        self.live = live
        self.reject = reject
        self.calls = []

    def read_namespaced_role(self, name, namespace, **kwargs):
        if self.live is None:
            raise ApiException(status=404)
        return self.live

    def create_namespaced_role(self, namespace, body, **kwargs):
        self.calls.append(('create', namespace, body, kwargs))
        if self.reject:
            raise ApiException(status=422)
        return body

    def replace_namespaced_role(self, name, namespace, body, **kwargs):
        self.calls.append(('replace', namespace, body, kwargs))
        return body

    @staticmethod
    def sanitize_for_serialization(value):
        return value


def test_admission_sends_only_dry_run_and_distinguishes_rejection(monkeypatch):
    proposal = lab_proposal()
    api = FakeRoleApi()
    monkeypatch.setattr(rbac_admission.client, 'RbacAuthorizationV1Api', lambda _: api)
    accepted = rbac_admission.dry_run_role(api, proposal)
    assert accepted['status'] == 'accepted' and accepted['operation'] == 'create'
    api.reject = True
    rejected = rbac_admission.dry_run_role(api, proposal)
    assert rejected['status'] == 'rejected' and 'HTTP 422' in rejected['detail']
    assert all(namespace == 'k8sguard-m0' and options['dry_run'] == 'All'
               for _, namespace, _, options in api.calls)


def test_admission_replace_is_guarded_by_current_rules_and_resource_version(monkeypatch):
    proposal = lab_proposal()
    live = {'metadata': {'name': 'routine-reader', 'namespace': 'k8sguard-m0', 'resourceVersion': '42'},
            'rules': proposal['before_rules']}
    api = FakeRoleApi(live)
    monkeypatch.setattr(rbac_admission.client, 'RbacAuthorizationV1Api', lambda _: api)
    result = rbac_admission.dry_run_role(api, proposal)
    assert (result['status'], result['operation']) == ('accepted', 'replace')
    _, _, body, options = api.calls[0]
    assert options['dry_run'] == 'All'
    assert body['metadata']['resourceVersion'] == '42'
    assert body['rules'] == proposal['proposed_role']['rules']
    live['rules'] = []
    assert rbac_admission.dry_run_role(api, proposal)['status'] == 'unavailable'
    assert len(api.calls) == 1


def test_admission_is_disabled_by_default_and_blocks_non_lab_namespace(monkeypatch):
    proposal = lab_proposal()
    monkeypatch.delenv('K8SGUARD_ENABLE_LAB_DRY_RUN', raising=False)
    assert rbac_admission.validate_lab_proposal(proposal)['status'] == 'unavailable'
    monkeypatch.setenv('K8SGUARD_ENABLE_LAB_DRY_RUN', '1')
    proposal['proposed_role']['metadata']['namespace'] = 'default'
    assert 'scoped to namespace' in rbac_admission.validate_lab_proposal(proposal)['detail']
