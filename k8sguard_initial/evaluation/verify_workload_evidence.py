"""Verify Module A to B navigation with benign kind audit and synthetic replay."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from uuid import uuid4

import requests

from app.live_ingest import kind_poll
from verify_backend_lab import LAB_CONTEXT, LAB_NAMESPACE, api_json, create, data, k, lab_client
from verify_frontend_prototype import API, ROOT, Browser, prepare_runtime_snapshots, scanner_config, server
from verify_runtime_baseline_browser import wait_for


def fixture(stack, account):
    def add(kind, name, **fields):
        api_version = 'rbac.authorization.k8s.io/v1' if kind in {'Role', 'RoleBinding'} else 'v1'
        create(stack, {'apiVersion': api_version, 'kind': kind,
                       'metadata': {'name': name, 'namespace': LAB_NAMESPACE, 'labels': {'k8sguard-lab': 'true'}},
                       **fields})

    add('ConfigMap', account, data={'test': 'benign'})
    add('ServiceAccount', account)
    add('Role', account, rules=[{'apiGroups': [''], 'resources': ['configmaps'],
                                'resourceNames': [account], 'verbs': ['get']}])
    add('RoleBinding', account, roleRef={'apiGroup': 'rbac.authorization.k8s.io', 'kind': 'Role', 'name': account},
        subjects=[{'kind': 'ServiceAccount', 'namespace': LAB_NAMESPACE, 'name': account}])
    for name in (account, account + '-peer'):
        add('Pod', name, spec={
            'serviceAccountName': account, 'automountServiceAccountToken': True, 'terminationGracePeriodSeconds': 1,
            'containers': [{'name': 'reader', 'image': 'curlimages/curl:8.18.0',
                            'command': ['sleep', '600']}],
        })
    k('wait', '--for=condition=ready', f'pod/{account}', f'pod/{account}-peer', '--timeout=20s')
    return [data('get', 'pod', name) for name in (account, account + '-peer')]


def collect(api, directory, database, account, pods):
    start = datetime.now(timezone.utc)
    route = f'/api/v1/namespaces/{LAB_NAMESPACE}/configmaps/'
    for name, expected in ((account, '200'), (account + '-denied', '403')):
        code = k('exec', account, '--', 'sh', '-ec', r'''
            mount=/var/run/secrets/kubernetes.io/serviceaccount
            printf 'header = "Authorization: Bearer %s"\n' "$(cat "$mount/token")" |
              curl --config - --silent --show-error --cacert "$mount/ca.crt" --max-time 10 \
                -o /dev/null -w '%{http_code}' "https://kubernetes.default.svc$1"
        ''', 'reader', route + name).stdout
        assert code == expected, code
    token = k('create', 'token', account, '--duration=10m').stdout.strip()
    response = requests.get(api.configuration.host + route + account,
                            headers={'Authorization': f'Bearer {token}'},
                            verify=api.configuration.ssl_ca_cert, timeout=10)
    assert response.status_code == 200
    end = datetime.now(timezone.utc)
    audit_source = f'{LAB_CONTEXT}/configmap-get'
    snapshot = {'source': audit_source, 'captured_at': datetime.now(timezone.utc).isoformat(), 'items': pods}
    window = {'start_inclusive': start.isoformat(), 'end_exclusive': end.isoformat()}
    envelope = {'audit_source': audit_source, 'falco_source': f'{LAB_CONTEXT}/falco',
                'window': window, 'snapshot': snapshot}
    path = directory / 'window.json'
    path.write_text(json.dumps(envelope))

    def ready():
        kind_poll(database, 'audit', audit_source, timedelta(days=7))
        result = api_json(requests.post(API + '/api/baselines/materialize',
                                       files={'snapshot': ('window.json', path.read_bytes())}, timeout=10))
        workload = next((entry for entry in result['workloads'] if entry['workload']['name'] == account), None)
        shared = any(row['attribution']['reason'] == 'shared_service_account'
                     and row['event']['name'] == account for row in result['unattributed_audit'])
        return result if workload and workload['api_permission_uses'] == workload['api_denied_requests'] == 1 and shared else None

    result = wait_for(ready, 'live audit and shared ServiceAccount evidence')
    assert result['falco_coverage']['ingestion_status'] == 'unconfigured'
    assert api_json(requests.get(API + '/api/baselines/current', timeout=5)) == result
    envelope['snapshot']['items'] = pods[1:]
    partial = directory / 'partial.json'
    partial.write_text(json.dumps(envelope))
    return partial


def button(browser, container, label):
    browser.wait('''const [selector, label] = arguments;
        const item = [...document.querySelectorAll(selector + ' button')].find(e => e.textContent.includes(label));
        if (item && !item.disabled) { item.focus(); return true; }
        return false;
    ''', label, container, label)
    browser.key('\ue007')


def live_walkthrough(browser, account, token, uid, partial):
    browser.input('#scan-token', token)
    button(browser, '.scan-card', 'Scan Live Cluster')
    browser.text('.snapshot', LAB_CONTEXT)
    browser.nav('Findings & mappings')
    browser.wait('''return [...document.querySelectorAll('.pr-queue tbody tr')].some(row =>
        row.textContent.includes(arguments[0]) && /POD TOKEN AUTOMOUNT/i.test(row.textContent))
    ''', 'Pod token finding', 'Pod/' + LAB_NAMESPACE + '/' + account)
    browser.js('''const id = arguments[0];
        [...document.querySelectorAll('.pr-queue tbody tr')].find(row =>
          row.querySelector('small').textContent === id && /POD TOKEN AUTOMOUNT/i.test(row.textContent)
        ).querySelector('button').click()
    ''', f'Pod/{LAB_NAMESPACE}/{account}')
    button(browser, '#scan-finding-inspector', f'Pod/{LAB_NAMESPACE}/{account}')
    button(browser, '.hg-inspector', 'Open workload runtime evidence')
    browser.wait("return document.activeElement.textContent.startsWith('Runtime evidence for Pod')", 'runtime heading focus')
    browser.text('.baseline-source', LAB_CONTEXT + '/configmap-get')
    for message in ('Workload UID matched', uid, 'Confirmed uses 1', 'Confirmed use · HTTP 200',
                    'Denied attempt · HTTP 403', 'Non-CronJob API activity', 'shared service account',
                    'cannot justify tightening access'):
        browser.text('.linked-workload', message)
    browser.text('.runtime-source-health:nth-child(2)', 'unconfigured')
    browser.screenshot('live-workload-match')
    browser.upload('input[name=snapshot]', partial)
    for message in ('No matching workload entry', 'Unobserved use', 'pod missing from snapshot'):
        browser.text('.linked-workload', message)
    assert not browser.js("return document.querySelector('.linked-workload').innerText.includes('Confirmed use')")
    browser.screenshot('incomplete-workload-snapshot')
    print('PASS Firefox live scan finding to graph to runtime, bound Pod UID, HTTP 200 and 403, shared identity and incomplete snapshot')


def replay_walkthrough(browser, directory, database, kubeconfig):
    prepare_runtime_snapshots(directory)
    manifest = directory / 'nightly.yaml'
    manifest.write_text('''apiVersion: batch/v1
kind: CronJob
metadata: {name: nightly, namespace: lab, uid: cron}
spec:
  schedule: '* * * * *'
  jobTemplate:
    spec:
      template:
        spec:
          serviceAccountName: shared
          automountServiceAccountToken: true
          containers: [{name: reader, image: 'busybox:1.37.0'}]
''')
    with server(directory, kubeconfig, '', database=database, dry_run=False), browser:
        browser.upload('input[name=scan-manifests]', manifest)
        browser.text('.snapshot', 'Manifest upload')
        browser.nav('Findings & mappings')
        button(browser, '#scan-finding-inspector', 'Open runtime evidence for CronJob lab/nightly')
        browser.text('.runtime-baseline', 'No baseline loaded')
        browser.upload('input[name=replay]', directory / 'reference.json')
        for message in ('Confirmed use · HTTP 200', 'API activity attributed to the CronJob',
                        'Matching run observed', 'pod uid unavailable'):
            browser.text('.linked-workload', message)
        browser.upload('input[name=replay]', directory / 'observed.json')
        browser.text('.runtime-source-health', 'Evidence gaps')
        browser.nav('Runtime Baseline')
        browser.text('.baseline-workload', 'nightly')
        button(browser, '.runtime-baseline [role=tablist]', 'Compare windows')
        browser.choose('select[name=reference]', 1)
        browser.choose('select[name=observed]', 2)
        button(browser, '.runtime-compare', 'Compare windows')
        browser.text('.runtime-compare [role=alert]', 'ordered, nonoverlapping windows')
        browser.choose('select[name=reference]', 2)
        browser.choose('select[name=observed]', 1)
        button(browser, '.runtime-compare', 'Compare windows')
        browser.text('.runtime-deltas tbody', '-1')
        browser.click('.runtime-deltas summary')
        browser.text('.runtime-deltas', 'Capture gaps')
        browser.screenshot('replay-window-comparison')
    print('PASS Firefox replay links scheduled evidence, preserves gaps, and compares compatible retained windows')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--frontend', default='http://127.0.0.1:5174/')
    parser.add_argument('--screenshots', type=Path)
    args = parser.parse_args()
    # Keep uploads in a private directory Firefox can reach on snap-based hosts.
    with (
        lab_client() as api,
        TemporaryDirectory(prefix='k8sguard-workload-evidence-', dir=Path.home()) as temp,
        ExitStack() as stack,
    ):
        directory = Path(temp)
        account = f'evidence-{uuid4().hex[:8]}'
        pods = fixture(stack, account)
        k('apply', '-f', str(ROOT / 'lab/milestone-0/scanner-rbac.yaml'))
        scanner = scanner_config(directory, 'k8sguard-m0-scanner', 'scanner.kubeconfig')
        token = secrets.token_urlsafe()
        database = directory / 'live.db'
        with server(directory, scanner, token, database=database, dry_run=False):
            partial = collect(api, directory, database, account, pods)
            with Browser(args.frontend, args.screenshots) as browser:
                live_walkthrough(browser, account, token, pods[0]['metadata']['uid'], partial)
        replay_walkthrough(Browser(args.frontend, args.screenshots), directory, directory / 'replay.db', scanner)


if __name__ == '__main__':
    main()
