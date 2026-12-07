"""Verify the live scan API with two list-only identities in the kind lab."""
import argparse
from collections import Counter
from contextlib import ExitStack
from datetime import datetime
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory

import requests
import yaml

from verify_backend_lab import LAB_CONTEXT, k, lab_client
from verify_frontend_prototype import API, ROOT, limited_scanner, scanner_config, server


def verify_scan(directory, kubeconfig, partial, baseline):
    token = secrets.token_urlsafe(24)
    with server(directory, kubeconfig, token, dry_run=False):
        response = requests.post(f'{API}/api/scans/live', headers={'X-Local-Scan-Token': token}, timeout=60)
        response.raise_for_status()
        result = response.json()
        scan_url = f"{API}/api/scans/{result['scan_id']}"
        saved = requests.get(scan_url, timeout=5)
        saved.raise_for_status()
        assert saved.json() == result
        graph = requests.get(f'{scan_url}/graph', timeout=5)
        graph.raise_for_status()
        assert graph.json() == {'nodes': result['nodes'], 'edges': result['edges']}
        assert any(node['id'] == 'Pod/k8sguard-m0/echo' for node in result['nodes'])

    scanner_token = yaml.safe_load(kubeconfig.read_text())['users'][0]['user']['token']
    assert token not in response.text and scanner_token not in response.text
    assert result['cluster_context'] == LAB_CONTEXT
    assert result['collection_partial'] is partial
    assert len(result['collection_errors']) == (12 if partial else 0)
    assert any(policy['resource'] == 'NetworkPolicy/k8sguard-m0/echo-ingress'
               for policy in result['network_policies']) is not partial
    if partial:
        assert 'cronjobs: Kubernetes API HTTP 403' in result['collection_errors']
        assert 'networkpolicies: Kubernetes API HTTP 403' in result['collection_errors']

    identity = 'Pod-only' if partial else 'standard'
    if baseline:
        assert 'coverage' not in result
        print(f"{identity}: {result['resources']} resources, {len(result['collection_errors'])} errors, no coverage")
        return

    coverage = result['coverage']
    assert coverage['source'] == 'live_cluster'
    assert coverage['scope'] == 'cluster'
    assert coverage['context'] == LAB_CONTEXT
    assert datetime.fromisoformat(coverage['scanned_at']).utcoffset().total_seconds() == 0
    builtin = {row['resource']: row for row in coverage['resource_types'] if row['status'] != 'not_requested'}
    assert sum(row['count'] for row in builtin.values()) == result['resources']
    expected = {'read': 1, 'denied': 12} if partial else {'read': 13}
    assert Counter(row['status'] for row in builtin.values()) == expected
    assert builtin['pods']['count'] > 0
    assert builtin['cronjobs']['count'] == 0
    assert (builtin['networkpolicies']['count'] == 0) is partial
    print(f"{identity}: {result['resources']} resources, {expected}, "
          f"CronJobs {builtin['cronjobs']['status']} ({builtin['cronjobs']['count']}), "
          f"NetworkPolicies {builtin['networkpolicies']['status']} ({builtin['networkpolicies']['count']})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', action='store_true', help='Expect the original API without coverage')
    args = parser.parse_args()
    os.environ['K8SGUARD_INCLUDE_OPERATORS'] = '0'
    with lab_client(), TemporaryDirectory(prefix='k8sguard-scan-coverage-') as temp, ExitStack() as stack:
        directory = Path(temp)
        k('apply', '-f', str(ROOT / 'lab/milestone-0/scanner-rbac.yaml'))
        standard = scanner_config(directory, 'k8sguard-m0-scanner', 'scanner.kubeconfig')
        limited = limited_scanner(stack, directory)
        verify_scan(directory, standard, partial=False, baseline=args.baseline)
        verify_scan(directory, limited, partial=True, baseline=args.baseline)


if __name__ == '__main__':
    main()
