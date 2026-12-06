"""Exercise backend review, controlled Role writes, and generated ingress in kind."""
import argparse
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml
from fastapi.testclient import TestClient

from app import lab_policy_actions as actions
from app.audit_replay import timestamp
from app.evidence_store import transaction
from app.falco_baseline import normalize_line
from app.live_ingest import kind_poll, poll
from app.main import app
from app.rbac_admission import LAB_CONTEXT, LAB_NAMESPACE, lab_client
from rbac_review_check import export_lab_inputs

STATE = Path(f'/tmp/k8sguard-m0-{os.getuid()}')
ZONE = timezone.utc


def k(*args, body=None, check=True):
    return subprocess.run(['kubectl', '--kubeconfig', str(STATE / 'kubeconfig'), '--context', LAB_CONTEXT,
                           '--namespace', LAB_NAMESPACE, '--request-timeout=12s', *args],
                          input=body, check=check, capture_output=True, text=True, timeout=25)


def data(*args):
    return json.loads(k(*args, '-o', 'json').stdout)


def create(stack, obj):
    live = json.loads(k('create', '-f', '-', '-o', 'json', body=json.dumps(obj)).stdout)
    stack.callback(k, 'delete', obj['kind'], live['metadata']['name'], '--ignore-not-found')


def api_json(response, expected=200):
    assert response.status_code == expected, (response.status_code, response.text)
    return response.json()


def fixture_inputs(directory, fresh):
    export_lab_inputs(directory)
    manifests = (directory / 'manifests.yaml').read_text()
    baseline = json.loads((directory / 'baseline.json').read_text())
    coverage = json.loads((directory / 'coverage.json').read_text())
    if not fresh:
        return manifests, baseline, coverage
    slot = datetime.now(ZONE).replace(second=0, microsecond=0) - timedelta(minutes=2)
    shift = slot - timestamp('2026-12-05T12:01:00Z')
    schedule = f'{slot.minute} {slot.hour} * * *'
    old_schedule = '1 12 * * *'

    def rebase(value):
        if isinstance(value, dict):
            return {key: rebase(item) for key, item in value.items()}
        if isinstance(value, list):
            return [rebase(item) for item in value]
        if isinstance(value, str) and value.startswith('2026-12-0') and 'T' in value:
            try:
                return (timestamp(value) + shift).isoformat()
            except ValueError:
                pass
        return schedule if value == old_schedule else value

    return manifests.replace(old_schedule, schedule), rebase(baseline), rebase(coverage)


def review(api, manifests, baseline, coverage):
    api_json(api.post('/api/baselines', files={'file': ('baseline.json', json.dumps(baseline))}))
    result = api_json(api.post('/api/policy-reviews', files={
        'manifests': ('manifests.yaml', manifests), 'coverage': ('coverage.json', json.dumps(coverage)),
    }))
    row = next(row for row in result['recommendations'] if row['decision'] == 'propose_removal')
    return {
        'review_id': result['review_id'], 'grant_id': row['grant']['grant_id'],
        'proposal_digest': row['proposal']['proposal_digest'], 'reason': 'Controlled fixture verification',
    }


def verify_rbac(api, directory):
    manifests, baseline, coverage = fixture_inputs(directory, fresh=True)
    docs = list(yaml.safe_load_all(manifests))
    role = next(obj for obj in docs if obj['kind'] == 'Role' and obj['metadata']['name'] == actions.ROLE)
    binding = next(obj for obj in docs if obj['kind'] == 'RoleBinding' and obj['metadata']['name'] == actions.ROLE)
    reader = next(obj for obj in docs if obj['kind'] == 'ServiceAccount' and obj['metadata']['name'] == actions.READER)
    writer = {
        'apiVersion': 'rbac.authorization.k8s.io/v1', 'kind': 'Role',
        'metadata': {'namespace': LAB_NAMESPACE, 'name': actions.WRITER},
        'rules': [
            {'apiGroups': ['rbac.authorization.k8s.io'], 'resources': ['roles'],
             'resourceNames': [actions.ROLE], 'verbs': ['get', 'update']},
            {'apiGroups': ['rbac.authorization.k8s.io'], 'resources': ['rolebindings'], 'verbs': ['list']},
            {'apiGroups': [''], 'resources': ['configmaps'], 'verbs': ['get'],
             'resourceNames': [actions.REQUIRED, actions.REMOVED]},
        ],
    }
    writer_binding = {
        'apiVersion': writer['apiVersion'], 'kind': 'RoleBinding', 'metadata': writer['metadata'],
        'roleRef': {'apiGroup': 'rbac.authorization.k8s.io', 'kind': 'Role', 'name': actions.WRITER},
        'subjects': [{'kind': 'ServiceAccount', 'namespace': LAB_NAMESPACE, 'name': actions.WRITER}],
    }
    account = {'apiVersion': 'v1', 'kind': 'ServiceAccount', 'metadata': writer['metadata']}
    with ExitStack() as stack:
        for obj in (reader, role, binding, account, writer, writer_binding):
            create(stack, obj)
        for name in (actions.REQUIRED, actions.REMOVED):
            create(stack, {'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': {
                'namespace': LAB_NAMESPACE, 'name': name, 'labels': {'k8sguard-lab': 'true'},
            }})
        for name in (actions.READER, actions.WRITER):
            token_path = STATE / (name + '.token')
            fd = os.open(token_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            stack.callback(token_path.unlink)
            with os.fdopen(fd, 'w') as stream:
                stream.write(k('create', 'token', name, '--duration=15m').stdout)
        actor = f'system:serviceaccount:{LAB_NAMESPACE}:{actions.WRITER}'
        for verb, resource, expected in [('update', f'role/{actions.ROLE}', 'yes'),
                                         ('update', 'role/maintenance-reader', 'no'),
                                         ('create', 'roles', 'no')]:
            answer = k('auth', 'can-i', verb, resource, '--as', actor, check=False)
            assert answer.stdout.strip() == expected, (verb, resource, answer.stdout)

        body = review(api, manifests, baseline, coverage)
        route = f"/api/policy-reviews/{body['review_id']}/grants/{body['grant_id']}/admission"

        def snapshot():
            obj = data('get', 'role', actions.ROLE)
            return obj['rules'], obj['metadata']['resourceVersion']

        before = snapshot()
        verdict = api_json(api.post(route))
        assert (verdict['status'], verdict['operation']) == ('accepted', 'replace'), verdict
        assert snapshot() == before
        drift = [{'op': 'remove', 'path': '/rules/0'}]
        k('patch', 'role', actions.ROLE, '--type=json', '-p', json.dumps(drift))
        drifted = snapshot()
        verdict = api_json(api.post(route))
        assert verdict['status'] == 'unavailable' and 'live Role rules differ' in verdict['detail'], verdict
        assert snapshot() == drifted
        print(f'PASS dry-run replace {before[1]} and stale dry-run blocked {drifted[1]}, full rules and versions unchanged')
        k('patch', 'role', actions.ROLE, '--type=merge', '-p', json.dumps({'rules': role['rules']}))

        headers = {'X-Lab-Control-Token': os.environ['K8SGUARD_LAB_CONTROL_TOKEN']}
        approvals = '/api/lab-policy-actions/approvals'
        assert api.post(approvals, json=body).status_code == 403
        stale = api_json(api.post(approvals, json=body, headers=headers), 201)
        k('annotate', 'role', actions.ROLE, 'fixture-metadata-changed=true')
        refusal = api.post(f"{approvals}/{stale['id']}/apply", headers=headers)
        assert refusal.status_code == 409 and 'resource version changed' in refusal.text, refusal.text

        body = review(api, manifests, baseline, coverage)
        approved = api_json(api.post(approvals, json=body, headers=headers), 201)
        route = f"{approvals}/{approved['id']}"
        applied = api_json(api.post(route + '/apply', headers=headers))
        assert applied['status'] == 'applied' and applied['workload_access'] == {
            actions.REQUIRED: 200, actions.REMOVED: 403,
        }
        assert api_json(api.post(route + '/apply', headers=headers)) == applied
        rolled = api_json(api.post(route + '/rollback', headers=headers))
        assert rolled['status'] == 'rolled_back' and rolled['role']['rules'] == role['rules']
        assert rolled['workload_access'] == {actions.REQUIRED: 200, actions.REMOVED: 200}
        assert api_json(api.post(route + '/rollback', headers=headers)) == rolled
        assert api_json(api.get(route, headers=headers))['rollback'] == rolled
        print('PASS scoped writer apply, workload GET 200/403, stale version rejection, retry and rollback GET 200/200')


def verify_network(api, directory, browser_inputs=None):
    # This check owns only the generated policy. Restore the existing lab
    # ingress fixture after temporarily opening the initial test path.
    fixture = Path(__file__).resolve().parents[2] / 'lab' / 'milestone-0' / 'network-policy.yaml'
    existing = data('get', 'networkpolicy', 'echo-ingress')
    fixture_spec = yaml.safe_load(fixture.read_text())['spec']
    if existing['spec'] != fixture_spec:
        raise RuntimeError('The existing echo-ingress policy differs from the lab fixture.')
    if {obj['metadata']['name'] for obj in data('get', 'pods')['items']} != {'echo', 'allowed', 'blocked'}:
        raise RuntimeError('The network check requires the three isolated lab Pods.')
    with ExitStack() as stack:
        from kubernetes import client

        with lab_client() as lab:
            client.NetworkingV1Api(lab).delete_namespaced_network_policy(
                'echo-ingress', LAB_NAMESPACE, body=client.V1DeleteOptions(preconditions=client.V1Preconditions(
                    uid=existing['metadata']['uid'], resource_version=existing['metadata']['resourceVersion'],
                )), _request_timeout=8,
            )
        fields = ('name', 'namespace', 'labels', 'annotations')
        restore = {'apiVersion': existing['apiVersion'], 'kind': existing['kind'], 'spec': existing['spec'],
                   'metadata': {key: existing['metadata'][key] for key in fields if key in existing['metadata']}}
        stack.callback(k, 'create', '-f', '-', body=json.dumps(restore))
        pods = [data('get', 'pod', name) for name in ('echo', 'allowed', 'blocked')]
        echo, allowed, blocked = pods
        url = f"http://{echo['status']['podIP']}:8080/"

        def connection(name):
            res = k('exec', name, '--', 'wget', '-T', '3', '-O', '-', url, check=False)
            if res.returncode == 0 and 'k8sguard-ok' in res.stdout:
                return 'allowed'
            if 'timed out' in res.stderr.lower():
                return 'blocked'
            return 'error'

        def expect(allowed_state, blocked_state):
            for _ in range(10):
                if (connection('allowed'), connection('blocked')) == (allowed_state, blocked_state):
                    return
                time.sleep(1)
            raise RuntimeError('The expected connections did not converge.')

        expect('allowed', 'allowed')
        k('exec', 'allowed', '--', 'nslookup', 'kubernetes.default.svc.cluster.local')
        start = datetime.now(ZONE)
        k('exec', 'allowed', '--', 'cat', '/etc/hostname')
        assert connection('allowed') == 'allowed'
        source = 'kind-falco-connector'
        records = []
        for _ in range(12):
            raw = k('-n', 'falco', 'logs', 'daemonset/falco', '-c', 'falco',
                    '--since-time=' + start.isoformat()).stdout
            records = []
            for line in raw.splitlines():
                try:
                    normalized = normalize_line(line, source)
                except ValueError:
                    continue
                if normalized and normalized[0] >= start and normalized[1]['pod_name'] == 'allowed':
                    records.append((normalized[1]['type'], line))
            if {kind for kind, _ in records} == {'process_exec', 'tcp_connect'}:
                break
            time.sleep(1)
        assert {kind for kind, _ in records} == {'process_exec', 'tcp_connect'}
        end = datetime.now(ZONE)
        pod_snapshot = [data('get', 'pod', name) for name in ('echo', 'allowed', 'blocked')]
        falco_path = directory / 'falco.jsonl'
        rotated = directory / 'falco.jsonl.1'
        falco_path.write_text(''.join(line + '\n' for _, line in records))
        database = os.environ['K8SGUARD_STATE_DB']
        poll(database, 'falco', source, falco_path)
        falco_path.rename(rotated)
        falco_path.write_bytes(rotated.read_bytes())
        assert poll(database, 'falco', source, falco_path, [str(rotated)])['capture_gaps'] == 0
        with transaction(database) as db:
            assert db.execute("SELECT count(*) FROM events WHERE kind='falco'").fetchone()[0] == len(set(records))

        window = {'start_inclusive': start.isoformat(), 'end_exclusive': end.isoformat()}
        envelope = {'audit_source': 'unconfigured-audit', 'falco_source': source, 'window': window,
                    'snapshot': {'source': 'unconfigured-audit', 'captured_at': datetime.now(ZONE).isoformat(),
                                 'items': pod_snapshot}}
        baseline = api_json(api.post('/api/baselines/materialize',
                                     files={'snapshot': ('window.json', json.dumps(envelope))}))
        assert sum(row['process_observations'] for row in baseline['workloads']) >= 1
        assert sum(row['tcp_connect_observations'] for row in baseline['workloads']) >= 1
        policies = [{**obj, 'kind': 'NetworkPolicy', 'apiVersion': 'networking.k8s.io/v1'}
                    for obj in data('get', 'networkpolicy')['items']]
        declaration = {'source': source, 'observation_window': window, 'namespace': LAB_NAMESPACE,
                       'destination_uid': echo['metadata']['uid'], 'required_peer_uids': [allowed['metadata']['uid']],
                       'unnecessary_peer_uids': [blocked['metadata']['uid']],
                       'basis': 'Disposable lab fixture provides the ingress peer and dependency inventory.'}
        result = api_json(api.post('/api/network-reviews', files={
            'manifests': ('inventory.yaml', yaml.safe_dump_all([*pod_snapshot, *policies])),
            'coverage': ('coverage.json', json.dumps(declaration)),
        }))
        assert result['decision'] == 'propose', result['reasons']
        verdict = api_json(api.post(f"/api/network-reviews/{result['review_id']}/admission"))
        assert verdict['status'] == 'accepted', verdict
        assert not k('get', 'networkpolicy', result['proposal']['manifest']['metadata']['name'],
                     '--ignore-not-found', '-o', 'name').stdout
        create(stack, result['proposal']['manifest'])
        expect('allowed', 'blocked')
        k('exec', 'allowed', '--', 'nslookup', 'kubernetes.default.svc.cluster.local')
        print('PASS retained live Falco process and TCP counts across rotation and duplicate delivery')
        print('PASS generated ingress modeled allow/deny, admission accepted, live required HTTP and DNS preserved, other HTTP timed out')
        if browser_inputs:
            browser_inputs.mkdir(mode=0o700, parents=True, exist_ok=True)
            (browser_inputs / 'network-window.json').write_text(json.dumps(envelope))
            (browser_inputs / 'network-coverage.json').write_text(json.dumps(declaration))
            (browser_inputs / 'network-inventory.yaml').write_text(yaml.safe_dump_all([*pod_snapshot, *policies]))
            browser_db = browser_inputs / 'prototype-evidence.db'
            if browser_db.exists():
                raise FileExistsError(browser_db)
            shutil.copyfile(database, browser_db)
            browser_db.chmod(0o600)
            with transaction(browser_db) as db:
                db.execute('DELETE FROM artifacts')  # keep collector checkpoints, start the browser with empty history


def verify_collectors(_api, directory):
    database = directory / 'evidence.db'
    sources = {'audit': 'kind-k8sguard-m0/configmap-get', 'falco': 'kind-k8sguard-m0/falco'}
    cutoff = datetime.now(ZONE).isoformat(timespec='microseconds')

    def collect():
        for kind, source in sources.items():
            health = kind_poll(database, kind, source, timedelta(days=7))
            assert health['status'] == 'reading', health
        with transaction(database) as db:
            counts = dict(db.execute('SELECT kind, count(*) FROM events WHERE occurred < ? GROUP BY kind', (cutoff,)))
        assert counts.keys() == sources.keys() and min(counts.values()) > 0
        return counts

    first = collect()
    second = collect()
    assert first == second, (first, second)
    print(f"PASS direct node collection after restart retained {second['audit']} audit and {second['falco']} Falco events")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    checks = {'rbac': verify_rbac, 'network': verify_network, 'collectors': verify_collectors}
    parser.add_argument('check', choices=checks)
    parser.add_argument('--browser-inputs', type=Path, help='Export private evidence fixtures for Firefox verification')
    args = parser.parse_args()
    if args.browser_inputs and args.check != 'network':
        parser.error('--browser-inputs requires the network check')
    with lab_client():
        pass
    with tempfile.TemporaryDirectory(prefix='k8sguard-backend-') as path:
        os.environ.update(K8SGUARD_STATE_DB=str(Path(path) / 'evidence.db'), K8SGUARD_ENABLE_LAB_WRITES='1',
                          K8SGUARD_ENABLE_LAB_DRY_RUN='1', K8SGUARD_LAB_REVIEWER='lab-verifier',
                          K8SGUARD_LAB_CONTROL_TOKEN=secrets.token_urlsafe())
        with TestClient(app) as api:
            if args.browser_inputs:
                verify_network(api, Path(path), args.browser_inputs)
            else:
                checks[args.check](api, Path(path))


if __name__ == '__main__':
    main()
