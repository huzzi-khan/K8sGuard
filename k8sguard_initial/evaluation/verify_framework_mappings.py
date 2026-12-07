"""Verify framework references and mapping-free findings in Firefox."""
import argparse
from pathlib import Path
import secrets
import shutil
from tempfile import TemporaryDirectory

from verify_frontend_prototype import APP, Browser, server


def focus_text(browser, selector, label):
    browser.js("""
        const target = [...document.querySelectorAll(arguments[0])]
            .find(item => item.textContent.trim() === arguments[1]);
        target.focus();
    """, selector, label)
    browser.key('\ue007')


def choose_finding(browser, title):
    browser.nav('Findings & mappings')
    focus_text(browser, '.scan-findings .pr-grant', title)
    browser.text('#scan-finding-title', title)


def open_graph_reference(browser, object_id):
    browser.activate('.pr-object-list button')
    browser.text('.hg-selection code', object_id)
    assert browser.js("return document.activeElement.matches('.hg-inspector')")
    focus_text(browser, '.hg-inspector summary', 'Framework references')


def verify(browser, fixture):
    browser.upload('input[name=scan-manifests]', fixture)
    browser.text('.snapshot-card', 'Manifest upload')

    choose_finding(browser, 'EFFECTIVE POD EXEC')
    browser.text('[data-framework="attack"]', 'T1609')
    browser.text('[data-framework="attack"]', 'Potential behavior')
    browser.text('[data-framework="attack"]', 'pods/exec')
    assert browser.js("return document.querySelector('[data-framework=attack] a').href") == 'https://attack.mitre.org/techniques/T1609/'
    open_graph_reference(browser, 'ServiceAccount/review/exec-reviewer')
    browser.text('.hg-inspector [data-framework="attack"]', 'remain unobserved')
    browser.js("document.querySelector('.hg-inspector').scrollTop = 0")
    browser.screenshot('attack-reference')

    choose_finding(browser, 'PRIVILEGED CONTAINER')
    browser.text('[data-framework="cis"]', 'Local static indicator · CIS unassessed')
    browser.text('[data-framework="cis"]', 'Upstream Kubernetes 1.34–1.35')
    browser.text('[data-framework="cis"]', 'CIS Kubernetes Benchmark v2.0.1')
    assert browser.js("return document.querySelector('[data-framework=cis] a').href") == (
        'https://www.cisecurity.org/insights/blog/cis-benchmarks-june-2026-update')
    open_graph_reference(browser, 'Pod/review/privileged-example')
    browser.text('.hg-inspector [data-framework="cis"]', 'effective admission policy')
    browser.text('.hg-inspector [data-framework="attack"]', 'Relevant condition')
    # Keep both reference cards within the inspector viewport for the capture.
    browser.js("document.querySelector('.hg-inspector details[open] .framework-references').scrollIntoView({block:'nearest'});")
    browser.screenshot('cis-local-indicator')

    choose_finding(browser, 'EFFECTIVE RBAC IMPERSONATE')
    browser.text('.pr-inspector-title', 'critical')
    browser.text('.pr-tab-content .pr-diff', '"impersonate"')
    browser.text('.framework-references', 'No framework reference for this finding')
    open_graph_reference(browser, 'ServiceAccount/review/identity-reviewer')
    browser.text('.hg-inspector', 'critical')
    browser.text('.hg-inspector', 'ClusterRoleBinding/cluster/identity-review-binding')
    browser.text('.hg-inspector .framework-references', 'No framework reference for this finding')
    assert browser.js('return document.querySelector(arguments[0]).dataset.highlight',
                      '[data-object-id="ServiceAccount/review/identity-reviewer"]') == 'risk'
    browser.js("document.querySelector('.hg-inspector').scrollTop = 0")
    browser.screenshot('finding-without-mapping')
    print('PASS Firefox ATT&CK source and limits, unassessed CIS indicator, and actionable mapping-free finding')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--frontend-url', default='http://127.0.0.1:5174/')
    parser.add_argument('--screenshots', required=True, type=Path)
    args = parser.parse_args()
    upload_root = Path.home() / 'snap/firefox/common'
    with TemporaryDirectory(prefix='k8sguard-frameworks-', dir=upload_root if upload_root.is_dir() else None) as temp:
        directory = Path(temp)
        fixture = directory / 'framework_reference_evidence.yaml'
        shutil.copyfile(APP / 'fixtures' / fixture.name, fixture)
        with server(directory, directory / 'unused.kubeconfig', secrets.token_urlsafe(24), dry_run=False):
            with Browser(args.frontend_url, args.screenshots) as browser:
                verify(browser, fixture)


if __name__ == '__main__':
    main()
