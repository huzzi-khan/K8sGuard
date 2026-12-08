"""Verify the prototype in Firefox against FastAPI and the disposable kind lab."""
import argparse
from base64 import b64decode
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
from uuid import uuid4

import requests
import yaml

from verify_backend_lab import LAB_CONTEXT, LAB_NAMESPACE, STATE, create, k, lab_client
from verify_runtime_baseline_browser import APP, wait_for

API = 'http://127.0.0.1:8000'
ROOT = APP.parent


class Browser:
    def __init__(self, frontend, screenshots):
        self.frontend = frontend
        self.screenshots = screenshots
        self.session = ''

    def command(self, method, path, body=None):
        response = requests.request(method, 'http://127.0.0.1:4445' + self.session + path, json=body, timeout=40)
        value = response.json()['value']
        if not response.ok:
            raise RuntimeError(value['message'])
        return value

    def __enter__(self):
        caps = {'browserName': 'firefox', 'moz:firefoxOptions': {'args': ['-headless']}}
        self.session = '/session/' + self.command('POST', '/session', {'capabilities': {'alwaysMatch': caps}})['sessionId']
        self.command('POST', '/window/rect', {'width': 1500, 'height': 1120})
        self.command('POST', '/url', {'url': self.frontend})
        self.wait("return !document.querySelector('.launch') && !!document.querySelector('.rail-item')", 'navigation')
        return self

    def __exit__(self, *_):
        self.command('DELETE', '')

    def js(self, script, *arguments):
        return self.command('POST', '/execute/sync', {'script': script, 'args': arguments})

    def wait(self, script, label, *arguments):
        return wait_for(lambda: self.js(script, *arguments), label)

    def text(self, selector, expected):
        return self.wait("return document.querySelector(arguments[0])?.innerText.includes(arguments[1])",
                         expected, selector, expected)

    def click(self, selector):
        self.js('document.querySelector(arguments[0]).click()', selector)

    def nav(self, label):
        self.click(f'.rail-item[aria-label="{label}"]')

    def upload(self, selector, path):
        control = self.command('POST', '/element', {'using': 'css selector', 'value': selector})
        self.command('POST', '/element/' + next(iter(control.values())) + '/value', {'text': str(path.resolve())})

    def key(self, value):
        self.command('POST', '/actions', {'actions': [{'id': 'keyboard', 'type': 'key', 'actions': [
            {'type': 'keyDown', 'value': value}, {'type': 'keyUp', 'value': value},
        ]}]})

    def activate(self, selector):
        self.js('document.querySelector(arguments[0]).focus()', selector)
        self.key('\ue007')

    def input(self, selector, value):
        self.js("""
            const input = document.querySelector(arguments[0]);
            Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, arguments[1]);
            input.dispatchEvent(new Event('input', {bubbles: true}));
        """, selector, value)

    def choose(self, selector, index):
        self.js("""
            const input = document.querySelector(arguments[0]);
            input.selectedIndex = arguments[1];
            input.dispatchEvent(new Event('change', {bubbles:true}));
        """, selector, index)

    def screenshot(self, name):
        if self.screenshots:
            self.screenshots.mkdir(parents=True, exist_ok=True)
            (self.screenshots / f'{name}.png').write_bytes(b64decode(self.command('GET', '/screenshot')))


@contextmanager
def server(directory, kubeconfig, token, database=None, dry_run=True):
    env = {**os.environ, 'KUBECONFIG': str(kubeconfig), 'K8SGUARD_CONTEXT': LAB_CONTEXT,
           'K8SGUARD_LOCAL_SCAN_TOKEN': token, 'K8SGUARD_ENABLE_LAB_DRY_RUN': '1' if dry_run else '0',
           'K8SGUARD_ENABLE_LAB_WRITES': '0'}
    if database:
        env['K8SGUARD_STATE_DB'] = str(database)
    else:
        env.pop('K8SGUARD_STATE_DB', None)
    with (directory / 'frontend-api.log').open('ab') as log:
        process = subprocess.Popen([sys.executable, '-m', 'uvicorn', 'app.main:app', '--app-dir',
                                    str(APP / 'backend'), '--host', '127.0.0.1', '--port', '8000'],
                                   env=env, stdout=log, stderr=log)
        try:
            def ready():
                if process.poll() is not None:
                    raise RuntimeError('Verification API exited. Check the private frontend-api.log.')
                try:
                    return requests.get(API + '/health', timeout=1).ok
                except requests.ConnectionError:
                    return False
            wait_for(ready, 'verification API')
            yield
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=15)


def scanner_config(directory, account, filename):
    raw = yaml.safe_load((STATE / 'kubeconfig').read_text())
    context = next(item['context'] for item in raw['contexts'] if item['name'] == LAB_CONTEXT)
    cluster = next(item for item in raw['clusters'] if item['name'] == context['cluster'])
    token = k('create', 'token', account, '--duration=15m').stdout.strip()
    path = directory / filename
    path.write_text(yaml.safe_dump({
        'apiVersion': 'v1', 'kind': 'Config', 'current-context': LAB_CONTEXT,
        'clusters': [cluster], 'users': [{'name': account, 'user': {'token': token}}],
        'contexts': [{'name': LAB_CONTEXT, 'context': {'cluster': cluster['name'], 'user': account}}],
    }))
    path.chmod(0o600)
    return path


def limited_scanner(stack, directory):
    name = 'prototype-scan-' + uuid4().hex[:8]
    common = {'metadata': {'name': name}}
    rbac = {'apiVersion': 'rbac.authorization.k8s.io/v1', **common}
    create(stack, {'apiVersion': 'v1', 'kind': 'ServiceAccount', 'metadata': {'name': name, 'namespace': LAB_NAMESPACE}})
    create(stack, {'kind': 'ClusterRole', **rbac, 'rules': [{'apiGroups': [''], 'resources': ['pods'], 'verbs': ['list']}]})
    create(stack, {'kind': 'ClusterRoleBinding', **rbac,
                   'roleRef': {'apiGroup': 'rbac.authorization.k8s.io', 'kind': 'ClusterRole', 'name': name},
                   'subjects': [{'kind': 'ServiceAccount', 'name': name, 'namespace': LAB_NAMESPACE}]})
    return scanner_config(directory, name, 'partial-scanner.kubeconfig')


def offline_and_graph(browser, directory):
    browser.nav('Findings & mappings')
    browser.text('.scan-findings', 'No scan loaded')
    browser.activate('.scan-findings .btn-outline')
    scanner = 'input[name=scan-manifests]'
    browser.upload(scanner, directory / 'invalid-scan.yaml')
    browser.text('[role=alert]', 'Invalid YAML')
    browser.upload(scanner, directory / 'scan-fixture.yaml')
    browser.text('.snapshot-card', 'Manifest upload')
    assert not browser.js("return !!document.querySelector('[role=alert]')")
    browser.screenshot('scan-overview')
    browser.activate('.snapshot-card button')
    browser.text('.scan-findings', 'Source Kubernetes objects')
    browser.activate('.scan-findings [data-selected=true] .pr-grant')
    browser.activate('.pr-object-list button')
    browser.text('.hg-inspector', 'Role/demo/excessive')
    browser.text('.hg-inspector [data-current-finding=true]', 'RBAC_WILDCARD')
    assert browser.js("return document.activeElement.matches('.hg-inspector')")
    browser.screenshot('graph-evidence')
    print('PASS Firefox invalid manifest recovery, scan-to-finding keyboard flow and graph source object')


def live_scan(browser, token, partial):
    browser.nav('Command centre')
    browser.input('#scan-token', token)
    browser.wait("return !document.querySelector('.scan-option:first-child .btn-primary').disabled", 'live scan token input')
    browser.activate('.scan-option:first-child .btn-primary')
    browser.text('.snapshot-card', LAB_CONTEXT)
    if partial:
        browser.text('.scan-collection-warning', 'Partial collection')
        browser.nav('Scans & sources')
        browser.text('.scan-collection-warning', 'Partial collection')
        browser.activate('.scan-collection-warning summary')
        browser.wait("return document.querySelectorAll('.scan-collection-warning details[open] li').length > 0",
                     'expanded collection warnings')
    else:
        assert not browser.js("return !!document.querySelector('.scan-collection-warning')")
    assert browser.js("return !document.querySelector('#scan-token')?.value")
    print(f'PASS Firefox scoped live scan ({"partial warnings" if partial else "full fixture access"})')


def prepare_runtime_snapshots(directory):
    fixture = APP / 'fixtures' / 'runtime_baseline_synthetic.json'
    report = json.loads(fixture.read_text())
    pattern = re.compile(r'^\d{4}-\d{2}-\d{2}T')

    def shift(value):
        if isinstance(value, dict):
            return {key: shift(item) for key, item in value.items()}
        if isinstance(value, list):
            return [shift(item) for item in value]
        if isinstance(value, str) and pattern.match(value):
            return (datetime.fromisoformat(value) - timedelta(days=7)).isoformat()
        return value

    reference, observed = shift(report), report
    observed['falco']['events'] = [event for event in observed['falco']['events'] if event['type'] != 'process_exec']
    observed['falco']['coverage']['included_events'] = len(observed['falco']['events'])
    observed['audit']['coverage']['capture_gaps'] = 1
    observed['audit']['coverage']['ingestion_status'] = 'reading'
    observed['workloads'][0]['process_observations'] = 0
    (directory / 'reference.json').write_text(json.dumps(reference))
    (directory / 'observed.json').write_text(json.dumps(observed))


def prepare_snapshots(directory):
    prepare_runtime_snapshots(directory)
    declaration = json.loads((directory / 'network-coverage.json').read_text())
    declaration['source'] = 'unconfirmed-falco-source'
    (directory / 'network-deferred.json').write_text(json.dumps(declaration))
    (directory / 'invalid.json').write_text('{')
    shutil.copyfile(APP / 'fixtures' / 'insecure.yaml', directory / 'scan-fixture.yaml')
    shutil.copyfile(APP / 'fixtures' / 'k8sguard_invalid.yaml', directory / 'invalid-scan.yaml')


def runtime(browser, directory):
    browser.nav('Runtime Baseline')
    browser.text('.runtime-baseline', 'No retained snapshots')
    browser.upload('input[name=replay]', directory / 'invalid.json')
    browser.text('.runtime-baseline [role=alert]', 'Expected a normalized')
    browser.upload('input[name=replay]', directory / 'reference.json')
    browser.text('.baseline-workload', 'nightly')
    browser.text('.runtime-baseline', 'pod uid unavailable')
    browser.text('.runtime-baseline', 'insufficient identity metadata')
    first = wait_for(lambda: browser.js("return document.querySelectorAll('select[name=history] option').length === 2 && document.querySelector('select[name=history] option:nth-child(2)').value"), 'first retained snapshot')
    browser.upload('input[name=replay]', directory / 'observed.json')
    browser.wait("return document.querySelectorAll('select[name=history] option').length === 3", 'two retained snapshots')
    browser.text('.runtime-baseline', 'Capture gaps')
    browser.choose('select[name=history]', 2)
    browser.text('.runtime-baseline', 'Retained snapshot')
    assert browser.js("return document.querySelector('select[name=history]').value") == first
    browser.js("document.querySelector('.runtime-baseline [role=tab]').focus()")
    browser.key('\ue014')
    browser.wait("return document.activeElement.textContent === 'Compare windows' && document.activeElement.getAttribute('aria-selected') === 'true'", 'keyboard comparison tab')
    browser.choose('select[name=reference]', 1)
    browser.choose('select[name=observed]', 2)
    browser.activate('.runtime-compare button')
    browser.text('.runtime-compare [role=alert]', 'ordered, nonoverlapping windows')
    browser.choose('select[name=reference]', 2)
    browser.choose('select[name=observed]', 1)
    browser.activate('.runtime-compare button')
    browser.text('.runtime-deltas', 'Observed count changes')
    browser.text('.runtime-deltas tbody', '-1')
    browser.screenshot('runtime-comparison')
    browser.upload('input[name=snapshot]', directory / 'network-window.json')
    browser.text('.baseline-workload', 'allowed')
    browser.text('.runtime-baseline', 'kind-falco-connector')
    browser.text('.runtime-baseline', 'unconfigured')
    print('PASS Firefox empty history, attribution, saved snapshots, HTTP 409 comparison, count deltas and live materialization')


def network(browser, directory):
    browser.nav('NetworkPolicy Review')
    browser.text('.network-review', 'No NetworkPolicy review loaded')

    def generate(filename):
        browser.upload('.network-review input[name=manifests]', directory / 'network-inventory.yaml')
        browser.upload('.network-review input[name=coverage]', directory / filename)
        browser.activate('.network-review form button')
    generate('invalid.json')
    browser.text('.network-review [role=alert]', 'Invalid NetworkPolicy')
    generate('network-deferred.json')
    browser.text('.network-review', 'Reason for deferral')
    browser.text('.network-review', 'source, observation window')
    generate('network-coverage.json')
    browser.text('.network-review', 'Declared coverage')
    browser.text('.network-review', 'Pod/k8sguard-m0/allowed')
    browser.text('.network-review table', 'Denied')
    browser.screenshot('network-review')
    browser.js("document.querySelector('.network-review [role=tab]').focus()")
    browser.key('\ue014')
    browser.text('.network-review [role=tabpanel]:not([hidden])', 'kind: NetworkPolicy')
    browser.key('\ue014')
    browser.activate('.network-review .pr-validation button')
    browser.text('.network-review .pr-admission', 'Accepted')
    browser.text('.network-review .pr-validation', 'Unverified for this review')
    browser.screenshot('network-admission')
    with ExitStack() as stack:
        create(stack, {
            'apiVersion': 'networking.k8s.io/v1', 'kind': 'NetworkPolicy',
            'metadata': {'name': 'k8sguard-reviewed-ingress', 'namespace': LAB_NAMESPACE},
            'spec': {'podSelector': {'matchLabels': {'k8sguard-verification-fixture': 'no-selected-pods'}},
                     'policyTypes': ['Ingress'], 'ingress': []},
        })
        browser.activate('.network-review .pr-validation button')
        browser.text('.network-review .pr-admission', 'Rejected')
        browser.text('.network-review .pr-admission', 'HTTP 409')
    print('PASS Firefox NetworkPolicy propose/defer, flow and model, diff, accepted dry run and Kubernetes rejection')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs', type=Path, help='Private folder prepared by the network and RBAC lab evaluators')
    parser.add_argument('--frontend-url', default='http://127.0.0.1:5174/')
    parser.add_argument('--screenshots', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    directory = args.inputs.resolve()
    prepare_snapshots(directory)
    db = directory / 'prototype-evidence.db'
    assert db.is_file()
    browser_db = directory / 'prototype-browser-state.db'
    shutil.copyfile(db, browser_db)
    token = secrets.token_urlsafe(24)
    with lab_client(), ExitStack() as stack:
        k('apply', '-f', str(ROOT / 'lab' / 'milestone-0' / 'scanner-rbac.yaml'))
        full = scanner_config(directory, 'k8sguard-m0-scanner', 'full-scanner.kubeconfig')
        stack.callback(full.unlink, missing_ok=True)
        scoped = limited_scanner(stack, directory)
        stack.callback(scoped.unlink, missing_ok=True)
        with server(directory, full, token, dry_run=False), Browser(args.frontend_url, args.screenshots) as browser:
            offline_and_graph(browser, directory)
            live_scan(browser, token, partial=False)
            browser.nav('Runtime Baseline')
            browser.text('.runtime-baseline', 'Persistent evidence storage is disabled')
            assert browser.js("return document.querySelector('input[name=snapshot]').disabled")
            browser.upload('input[name=replay]', directory / 'reference.json')
            browser.text('.baseline-workload', 'nightly')
            print('PASS Firefox persistence-disabled history and replay fallback')

        with Browser(args.frontend_url, args.screenshots) as browser:
            with server(directory, scoped, token, browser_db):
                live_scan(browser, token, partial=True)
                runtime(browser, directory)
                network(browser, directory)
            with server(directory, scoped, token, browser_db, dry_run=False):
                browser.activate('.network-review .pr-validation button')
                browser.text('.network-review .pr-admission', 'Unavailable')
                browser.text('.network-review .pr-admission', 'No enabled lab proposal')
                print('PASS Firefox unavailable admission with lab dry run disabled')

        for options in ([], ['--replace']):
            with server(directory, full, token):
                args_for_browser = ['--frontend-url', args.frontend_url, *options]
                if args.screenshots:
                    args_for_browser.extend(['--screenshots', str(args.screenshots)])
                subprocess.run([sys.executable, str(APP / 'evaluation' / 'verify_policy_review_browser.py'),
                                str(directory), *args_for_browser], check=True)


if __name__ == '__main__':
    main()
