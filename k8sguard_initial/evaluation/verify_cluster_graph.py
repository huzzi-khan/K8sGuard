"""Verify the namespace graph and scan coverage in Firefox against kind."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import secrets
import shutil
from tempfile import TemporaryDirectory

from verify_backend_lab import k, lab_client
from verify_frontend_prototype import APP, ROOT, Browser, limited_scanner, live_scan, offline_and_graph, scanner_config, server


def select(browser, object_id):
    browser.activate(f'[data-object-id="{object_id}"]')
    browser.text('.hg-selection code', object_id)


def layer(browser, name):
    tab = '.hg-modes [data-state="active"]'
    browser.js('''
        const button = [...document.querySelectorAll('.hg-modes [role=tab]')]
            .find(item => item.textContent.trim() === arguments[0]);
        button.focus();
    ''', name)
    browser.key('\ue007')
    browser.text(tab, name)


def offline_graph(browser, directory):
    shutil.copyfile(APP / 'fixtures/insecure.yaml', directory / 'scan-fixture.yaml')
    shutil.copyfile(APP / 'fixtures/k8sguard_invalid.yaml', directory / 'invalid-scan.yaml')
    screenshots = browser.screenshots
    browser.screenshots = None
    offline_and_graph(browser, directory)
    browser.screenshots = screenshots

    browser.nav('Command centre')
    browser.upload('input[name=scan-manifests]', directory / 'operator_and_paths.yaml')
    browser.wait("return document.querySelector('.metric-card strong')?.innerText === '7'", 'operator fixture upload')
    browser.nav('Attack graph')
    browser.text('.hg-inventory .hg-detail-heading', '7 objects')
    browser.text('[data-group="cluster"]', '1 object')
    browser.text('[data-group="namespace:app-ns"]', '6 objects')
    browser.activate('[data-group="namespace:app-ns"]')
    assert browser.js("return document.activeElement.matches('.hg-detail-heading h2')")
    select(browser, 'Deployment/app-ns/data-service')
    browser.activate('.hg-action')
    browser.text('.hg-detail-heading', 'data-service relationships')
    layer(browser, 'Access')
    browser.text('.hg-inspector', 'ServiceAccount/app-ns/scanning-bot')
    browser.activate('.hg-grant summary')
    browser.text('.hg-grant[open]', 'RoleBinding/app-ns/secret-access')
    browser.text('.hg-grant[open]', 'Role/app-ns/secrets-reader')
    browser.text('.hg-grant[open] pre', '"secrets"')
    browser.screenshot('source-inspector')

    layer(browser, 'Coverage')
    browser.text('.hg-selection code', 'Deployment/app-ns/data-service')
    browser.text('.hg-coverage', 'Coverage reflects the submitted manifests only.')
    browser.text('.hg-coverage [data-resource-type="Deployment"]', 'Provided')
    layer(browser, 'Access')
    browser.text('.hg-selection code', 'Deployment/app-ns/data-service')
    browser.activate('.hg-grant summary')
    browser.activate('.hg-grant[open] .hg-grant-objects div:last-child button')
    browser.text('.hg-selection code', 'Role/app-ns/secrets-reader')
    layer(browser, 'Coverage')
    browser.text('.hg-selection code', 'Role/app-ns/secrets-reader')

    browser.activate('.hg-breadcrumb button:last-of-type')
    select(browser, 'Certificate/app-ns/service-tls')
    layer(browser, 'Operator references')
    browser.text('.hg-inspector', 'ClusterIssuer org-issuer · resolved')
    browser.activate('.hg-inspector details summary')
    browser.text('.hg-inspector pre', 'ClusterIssuer/cluster/org-issuer')
    assert browser.js('return !!document.querySelector(\'[data-object-id="ClusterIssuer/cluster/org-issuer"]\')')
    print('PASS Firefox offline inventory, workload and granting rule, persistent selection, Operator evidence, and finding deep link')


def kind_graph(browser, token, partial):
    live_scan(browser, token, partial)
    browser.nav('Attack graph')
    browser.text('.hg-inventory .hg-detail-heading', 'Visible inventory')
    assert browser.js("return document.querySelector('.hg-modes [data-state=active]').innerText") == 'Topology'
    if not partial:
        browser.text('[data-group="cluster"]', 'ClusterRole')
        browser.text('[data-group="namespace:kube-system"]', 'objects')
        browser.screenshot('overview')
        browser.activate('[data-group="cluster"]')
        browser.text('.hg-pages', '1–12 of')
        browser.activate('.hg-pages button:last-of-type')
        browser.text('.hg-pages', '13–24 of')
        browser.activate('.hg-breadcrumb button:first-of-type')
    else:
        browser.text('[data-group="cluster"]', '0 objects')
    browser.activate('[data-group="namespace:k8sguard-m0"]')
    select(browser, 'Pod/k8sguard-m0/echo')
    browser.activate('.hg-action')
    layer(browser, 'Network')
    if partial:
        browser.text('.hg-inspector', 'NetworkPolicy reads were denied.')
        assert browser.js("return document.querySelector('[data-object-id=\"ServiceAccount/k8sguard-m0/default\"]')?.dataset.reference") == 'true'
        browser.text('.hg-inspector', 'This scan cannot determine the full set of policies that apply.')
        assert not browser.js("return document.querySelector('.hg-inspector').innerText.includes('echo-ingress')")
    else:
        browser.text('.hg-inspector', 'NetworkPolicy/k8sguard-m0/echo-ingress')
        browser.activate('.hg-inspector details summary')
        browser.text('.hg-inspector pre', 'Pod/k8sguard-m0/echo')
    layer(browser, 'Coverage')
    browser.text('.hg-selection code', 'Pod/k8sguard-m0/echo')
    browser.text('[data-resource-type="Pod"]', 'Read')
    browser.text('[data-resource-type="NetworkPolicy"]', 'Denied' if partial else 'Read')
    browser.text('[data-resource-type="CronJob"]', 'Denied' if partial else 'Read empty')
    browser.text('[data-resource-type="Certificate"]', 'Not requested')
    if partial:
        browser.screenshot('partial-scan')
    print(f'PASS Firefox {"Pod-only" if partial else "standard"} kind scan, echo selection, policy evidence and coverage')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--frontend-url', default='http://127.0.0.1:5174/')
    parser.add_argument('--screenshots', type=Path, required=True)
    args = parser.parse_args()
    os.environ['K8SGUARD_INCLUDE_OPERATORS'] = '0'
    upload_root = Path.home() / 'snap/firefox/common'
    if not upload_root.is_dir():
        upload_root = None
    token = secrets.token_urlsafe(24)
    with lab_client(), TemporaryDirectory(prefix='k8sguard-graph-', dir=upload_root) as temp, ExitStack() as stack:
        directory = Path(temp)
        shutil.copyfile(APP / 'fixtures/operator_and_paths.yaml', directory / 'operator_and_paths.yaml')
        k('apply', '-f', str(ROOT / 'lab/milestone-0/scanner-rbac.yaml'))
        standard = scanner_config(directory, 'k8sguard-m0-scanner', 'scanner.kubeconfig')
        limited = limited_scanner(stack, directory)
        with server(directory, standard, token, dry_run=False), Browser(args.frontend_url, args.screenshots) as browser:
            offline_graph(browser, directory)
            kind_graph(browser, token, partial=False)
        with server(directory, limited, token, dry_run=False), Browser(args.frontend_url, args.screenshots) as browser:
            kind_graph(browser, token, partial=True)


if __name__ == '__main__':
    main()
