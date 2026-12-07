"""Verify Operator reference evidence in Firefox using manifests and synthetic kind CRDs."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import secrets
import shutil
from tempfile import TemporaryDirectory
from uuid import uuid4

from verify_backend_lab import LAB_NAMESPACE, create, k, lab_client
from verify_cluster_graph import layer, select
from verify_frontend_prototype import APP, Browser, live_scan, scanner_config, server

GROUP = 'cert-manager.io'
CARD = '.hg-operator-reference'


def seed_reference(stack):
    kinds = [('Certificate', 'certificates', 'Namespaced'), ('ClusterIssuer', 'clusterissuers', 'Cluster')]
    existing = k('get', 'crd', *(f'{plural}.{GROUP}' for _, plural, _ in kinds),
                 '--ignore-not-found', '-o', 'name').stdout.strip()
    if existing:
        raise RuntimeError('The disposable lab must have neither fixture CRD before this check.')

    for kind, plural, scope in kinds:
        name = f'{plural}.{GROUP}'
        create(stack, {
            'apiVersion': 'apiextensions.k8s.io/v1', 'kind': 'CustomResourceDefinition',
            'metadata': {'name': name},
            'spec': {
                'group': GROUP, 'scope': scope,
                'names': {'plural': plural, 'singular': kind.lower(), 'kind': kind},
                'versions': [{
                    'name': 'v1', 'served': True, 'storage': True,
                    'schema': {'openAPIV3Schema': {'type': 'object', 'properties': {
                        'spec': {'type': 'object', 'x-kubernetes-preserve-unknown-fields': True},
                    }}},
                }],
            },
        })
        k('wait', '--for=condition=Established', f'crd/{name}', '--timeout=10s')

    create(stack, {
        'apiVersion': f'{GROUP}/v1', 'kind': 'ClusterIssuer', 'metadata': {'name': 'fixture-shared-issuer'},
        'spec': {'selfSigned': {}},
    })
    create(stack, {
        'apiVersion': f'{GROUP}/v1', 'kind': 'Certificate',
        'metadata': {'name': 'fixture-certificate', 'namespace': LAB_NAMESPACE},
        'spec': {'issuerRef': {'kind': 'ClusterIssuer', 'name': 'fixture-shared-issuer'}},
    })
    k('get', f'clusterissuers.{GROUP}', 'fixture-shared-issuer', '-o', 'name')


def restricted_scanner(stack, directory):
    name = 'operator-reference-' + uuid4().hex[:8]
    rbac_group = 'rbac.authorization.k8s.io'
    create(stack, {
        'apiVersion': 'v1', 'kind': 'ServiceAccount',
        'metadata': {'name': name, 'namespace': LAB_NAMESPACE}, 'automountServiceAccountToken': False,
    })
    create(stack, {
        'apiVersion': f'{rbac_group}/v1', 'kind': 'ClusterRole', 'metadata': {'name': name},
        'rules': [{'apiGroups': [GROUP], 'resources': ['certificates'], 'verbs': ['list']}],
    })
    create(stack, {
        'apiVersion': f'{rbac_group}/v1', 'kind': 'ClusterRoleBinding', 'metadata': {'name': name},
        'roleRef': {'apiGroup': rbac_group, 'kind': 'ClusterRole', 'name': name},
        'subjects': [{'kind': 'ServiceAccount', 'name': name, 'namespace': LAB_NAMESPACE}],
    })
    return scanner_config(directory, name, 'operators.kubeconfig')


def offline(browser, fixture):
    browser.upload('input[name=scan-manifests]', fixture)
    browser.text('.snapshot-card', 'Manifest upload')
    browser.nav('Attack graph')
    browser.activate('[data-group="cluster"]')
    select(browser, 'ClusterIssuer/cluster/shared-issuer')
    layer(browser, 'Operator references')
    browser.text(CARD, 'Expected relationship')
    browser.text(CARD, 'spec.issuerRef')
    browser.wait('return document.querySelectorAll(arguments[0]).length === 2',
                 'two namespaces share one issuer', '.hg-edge[data-reference-outcome="expected"]')
    layer(browser, 'Findings')
    assert browser.js('return document.querySelectorAll(arguments[0]).length',
                      '.hg-edge[data-reference-outcome="expected"][data-highlight="unflagged"]') == 2
    layer(browser, 'Operator references')
    browser.screenshot('shared-issuer')

    browser.activate('.hg-breadcrumb button:first-of-type')
    browser.activate('[data-group="namespace:team-a"]')
    select(browser, 'Certificate/team-a/missing-issuer-certificate')
    browser.text(CARD, 'Unresolved target')
    browser.text(CARD, 'Outside the supplied snapshot')
    browser.text(CARD, 'Issuer/team-a/missing-issuer')
    assert not browser.js('return !!document.querySelector(arguments[0])',
                          '.hg-edge[aria-label^="Certificate/team-a/missing-issuer-certificate"]')
    browser.screenshot('unresolved-target')

    select(browser, 'ExternalSecret/team-a/restricted-store-reference')
    browser.text(CARD, 'Configuration concern')
    browser.text(CARD, 'explicit namespace conditions exclude team-a')
    browser.text(CARD, 'spec.conditions[].namespaces')
    browser.text(CARD, 'Allowed namespaces team-b.')
    assert browser.js('return !!document.querySelector(arguments[0])',
                      '.hg-edge[data-reference-outcome="configuration_concern"][data-highlight="review"]')
    browser.activate('.hg-edge[data-reference-outcome="configuration_concern"]')
    browser.text(CARD, 'ClusterSecretStore/cluster/team-b-store')
    browser.screenshot('store-namespace-concern')
    print('PASS Firefox ordinary shared issuer, unresolved manifest target, and evidenced namespace concern')


def restricted(browser, token):
    live_scan(browser, token, partial=True)
    browser.nav('Attack graph')
    browser.activate(f'[data-group="namespace:{LAB_NAMESPACE}"]')
    select(browser, f'Certificate/{LAB_NAMESPACE}/fixture-certificate')
    layer(browser, 'Operator references')
    browser.text(CARD, 'Unresolved target')
    browser.text(CARD, 'List denied')
    browser.text(CARD, 'This scan cannot determine whether the expected target exists.')
    browser.text(CARD, 'ClusterIssuer/cluster/fixture-shared-issuer')
    assert not browser.js("return !!document.querySelector('.hg-edge')")
    browser.screenshot('restricted-target')
    browser.activate(CARD + ' .hg-coverage-link')
    browser.text('[data-resource-type="ClusterIssuer"]', 'Denied')
    browser.text('.hg-selection code', f'Certificate/{LAB_NAMESPACE}/fixture-certificate')
    print('PASS Firefox restricted list reports denied target visibility and keeps the Certificate selected')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--frontend-url', default='http://127.0.0.1:5174/')
    parser.add_argument('--screenshots', type=Path, required=True)
    args = parser.parse_args()
    os.environ['K8SGUARD_INCLUDE_OPERATORS'] = '1'
    upload_root = Path.home() / 'snap/firefox/common'
    token = secrets.token_urlsafe(24)
    with lab_client(), ExitStack() as stack:
        temp = stack.enter_context(TemporaryDirectory(prefix='k8sguard-operator-', dir=upload_root if upload_root.is_dir() else None))
        directory = Path(temp)
        seed_reference(stack)
        kubeconfig = restricted_scanner(stack, directory)
        fixture = directory / 'operator_reference_evidence.yaml'
        shutil.copyfile(APP / 'fixtures' / fixture.name, fixture)
        with server(directory, kubeconfig, token, dry_run=False), Browser(args.frontend_url, args.screenshots) as browser:
            offline(browser, fixture)
            restricted(browser, token)


if __name__ == '__main__':
    main()
