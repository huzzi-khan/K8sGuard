"""Validate a proposed Role using only Kubernetes server-side dry run."""
import os
import subprocess
from copy import deepcopy
from pathlib import Path
from urllib.parse import urlsplit

from kubernetes import client, config
from kubernetes.client.exceptions import ApiException
from urllib3.exceptions import HTTPError

LAB_CLUSTER = 'k8sguard-m0'
LAB_CONTEXT = f'kind-{LAB_CLUSTER}'
LAB_NAMESPACE = LAB_CLUSTER


def result(status, detail, operation=None):
    return {'method': 'kubernetes_server_dry_run', 'status': status, 'detail': detail,
            'context': LAB_CONTEXT, 'operation': operation}


def lab_client():
    path = Path(f'/tmp/k8sguard-m0-{os.getuid()}/kubeconfig')
    if path.is_symlink() or not path.is_file() or path.stat().st_uid != os.getuid():
        raise ValueError('The private lab kubeconfig is unavailable.')
    expected = subprocess.run(
        ['kind', 'get', 'kubeconfig', '--name', LAB_CLUSTER],
        check=True, capture_output=True, text=True, timeout=8,
        env={**os.environ, 'DOCKER_HOST': 'unix:///var/run/docker.sock', 'DOCKER_CONTEXT': '',
             'KIND_EXPERIMENTAL_PROVIDER': 'docker'},
    ).stdout
    if path.read_text().strip() != expected.strip():
        raise ValueError('The kubeconfig does not match the named local kind cluster.')
    api = config.new_client_from_config(config_file=str(path), context=LAB_CONTEXT)
    server = urlsplit(api.configuration.host)
    if server.scheme != 'https' or server.hostname != '127.0.0.1' or not api.configuration.verify_ssl:
        api.close()
        raise ValueError('Validation requires the authenticated loopback lab API.')
    return api


def dry_run_role(api, proposal):
    """Compare the stored rule change with the live Role when it exists."""
    role = proposal['proposed_role']
    metadata = role['metadata']
    name = metadata['name']
    rbac = client.RbacAuthorizationV1Api(api)
    operation = 'replace'
    try:
        try:
            original = api.sanitize_for_serialization(
                rbac.read_namespaced_role(name, LAB_NAMESPACE, _request_timeout=8)
            )
        except ApiException as exc:
            if exc.status != 404:
                raise
            operation = 'create'
            proposed = {**role, 'metadata': {key: metadata[key] for key in ('name', 'namespace', 'labels', 'annotations')
                                             if key in metadata}}
            response = rbac.create_namespaced_role(LAB_NAMESPACE, proposed, dry_run='All', _request_timeout=8)
        else:
            if original.get('rules', []) != proposal['before_rules']:
                return result('unavailable', 'The live Role rules differ from the reviewed input.', operation)
            proposed = deepcopy(original)
            proposed['rules'] = role['rules']
            response = rbac.replace_namespaced_role(name, LAB_NAMESPACE, proposed, dry_run='All', _request_timeout=8)
        admitted = api.sanitize_for_serialization(response)
    except ApiException as exc:
        if exc.status in {400, 401, 403, 409, 422}:
            return result('rejected', f'Kubernetes rejected the request (HTTP {exc.status}).', operation)
        return result('unavailable', 'The lab API did not complete the dry-run check.', operation)
    except (HTTPError, OSError):
        return result('unavailable', 'The lab API could not be reached.', operation)

    if admitted.get('rules', []) != role['rules']:
        return result('rejected', 'The server returned a different set of Role rules.', operation)
    return result('accepted', 'The lab API accepted the proposed Role rules in dry-run mode.', operation)


def validate_lab_proposal(proposal):
    role = proposal['proposed_role']
    if role.get('apiVersion') != 'rbac.authorization.k8s.io/v1' or role.get('kind') != 'Role':
        return result('unavailable', 'Validation supports namespaced RBAC Roles.')
    if role['metadata'].get('namespace') != LAB_NAMESPACE:
        return result('unavailable', f'Validation is scoped to namespace {LAB_NAMESPACE}.')
    if os.environ.get('K8SGUARD_ENABLE_LAB_DRY_RUN') != '1':
        return result('unavailable', 'Lab dry run is disabled for this API session.')
    try:
        with lab_client() as api:
            return dry_run_role(api, proposal)
    except ValueError as exc:
        return result('unavailable', str(exc))
    except (OSError, subprocess.SubprocessError, config.ConfigException):
        return result('unavailable', 'Could not verify the private kubeconfig for the named kind cluster.')
