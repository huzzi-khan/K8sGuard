"""Check severity, evidence and coverage in the Firefox graph inspector."""
import argparse
from contextlib import ExitStack
from pathlib import Path
import secrets
import shutil
from tempfile import TemporaryDirectory

import yaml

from verify_backend_lab import lab_client
from verify_cluster_graph import layer, select
from verify_frontend_prototype import APP, Browser, limited_scanner, live_scan, server

GRANT_EDGE = '[aria-label^="RoleBinding/app-ns/secret-access grants role Role/app-ns/secrets-reader"]'
ORDINARY_EDGE = '[aria-label^="Deployment/app-ns/data-service uses service account ServiceAccount/app-ns/scanning-bot"]'
SECRET_FINDING = '[data-rule="EFFECTIVE_SECRET_READ"]'


def upload(browser, path, objects, namespace):
    browser.nav('Command centre')
    browser.upload('input[name=scan-manifests]', path)
    browser.wait("return document.querySelector('.metric-card strong')?.innerText === arguments[0]",
                 'fixture upload', str(objects))
    browser.nav('Attack graph')
    browser.activate(f'[data-group="namespace:{namespace}"]')
    if namespace == 'app-ns':
        select(browser, 'Deployment/app-ns/data-service')
        browser.activate('.hg-action')
    layer(browser, 'Findings')


def offline_scenarios(browser, directory):
    fixture = directory / 'operator_and_paths.yaml'
    upload(browser, fixture, 7, 'app-ns')
    browser.activate(GRANT_EDGE)
    browser.text(SECRET_FINDING, 'Evidenced configuration')
    browser.text(SECRET_FINDING, 'High')
    browser.text(SECRET_FINDING, 'Direct configuration evidence')
    browser.text(SECRET_FINDING, 'Submitted manifests')
    browser.text(SECRET_FINDING, 'Broad Secret reads can expose sensitive material')
    browser.text(SECRET_FINDING, 'ServiceAccount/app-ns/scanning-bot')
    browser.text(SECRET_FINDING, 'Role/app-ns/secrets-reader')
    assert browser.js('return document.querySelector(arguments[0]).dataset.highlight', GRANT_EDGE) == 'risk'
    detail = SECRET_FINDING + ' [data-evidence-field="rules[0]"]'
    browser.activate(detail + ' summary')
    browser.text(detail + ' pre', '"secrets"')
    browser.screenshot('high-risk-grant')

    browser.activate(ORDINARY_EDGE)
    browser.text('.hg-unflagged', 'No finding is attached to this relationship.')
    assert browser.js('return document.querySelector(arguments[0]).dataset.highlight', ORDINARY_EDGE) == 'unflagged'
    assert not browser.js("return !!document.querySelector('.hg-inspector [data-rule]')")
    browser.screenshot('ordinary-relationship')

    upload(browser, directory / 'conditional.yaml', 6, 'app-ns')
    browser.activate(GRANT_EDGE)
    browser.text(SECRET_FINDING, 'Conditional concern')
    browser.text(SECRET_FINDING, 'High')
    browser.text(SECRET_FINDING, 'Unresolved')
    assert browser.js('return document.querySelector(arguments[0]).dataset.highlight', GRANT_EDGE) == 'review'
    browser.screenshot('conditional-grant')

    upload(browser, directory / 'insecure.yaml', 4, 'demo')
    select(browser, 'Pod/demo/vulnerable-pod')
    browser.text('[data-rule="PRIVILEGED_CONTAINER"]', 'Critical')
    browser.text('[data-rule="PRIVILEGED_CONTAINER"]', 'spec.containers[0].securityContext.privileged')
    print('PASS Firefox supported Secret-read grant, unflagged relationship, unresolved subject and privileged field')


def partial_scenario(browser, token):
    live_scan(browser, token, partial=True)
    browser.nav('Attack graph')
    browser.activate('[data-group="namespace:k8sguard-m0"]')
    select(browser, 'Pod/k8sguard-m0/echo')
    layer(browser, 'Findings')
    browser.text('.hg-finding-coverage', 'Coverage gap')
    browser.text('.hg-finding-coverage', 'The scan cannot determine the full set of broad Secret-read grants')
    browser.text('.hg-finding-coverage', 'Role · Denied')
    browser.text('.hg-finding-coverage', 'RoleBinding · Denied')
    assert not browser.js("return !!document.querySelector('.hg-inspector [data-rule]')")
    assert browser.js("return document.querySelector('[data-object-id=\"Pod/k8sguard-m0/echo\"]').dataset.highlight") == 'unflagged'
    browser.screenshot('coverage-gap')
    browser.activate('.hg-finding-coverage button')
    browser.text('.hg-selection code', 'Pod/k8sguard-m0/echo')
    browser.text('[data-resource-type="Role"]', 'Denied')
    print('PASS Firefox Pod-only scan keeps echo selected and reports an inconclusive RBAC check')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--frontend-url', default='http://127.0.0.1:5174/')
    parser.add_argument('--screenshots', type=Path, required=True)
    args = parser.parse_args()
    upload_root = Path.home() / 'snap/firefox/common'
    if not upload_root.is_dir():
        upload_root = None
    token = secrets.token_urlsafe(24)
    with lab_client(), TemporaryDirectory(prefix='k8sguard-findings-', dir=upload_root) as temp, ExitStack() as stack:
        directory = Path(temp)
        fixture = directory / 'operator_and_paths.yaml'
        shutil.copyfile(APP / 'fixtures/operator_and_paths.yaml', fixture)
        shutil.copyfile(APP / 'fixtures/insecure.yaml', directory / 'insecure.yaml')
        docs = yaml.safe_load_all(fixture.read_text())
        (directory / 'conditional.yaml').write_text(yaml.safe_dump_all(doc for doc in docs if doc['kind'] != 'ServiceAccount'))
        limited = limited_scanner(stack, directory)
        with server(directory, limited, token, dry_run=False), Browser(args.frontend_url, args.screenshots) as browser:
            offline_scenarios(browser, directory)
            partial_scenario(browser, token)


if __name__ == '__main__':
    main()
