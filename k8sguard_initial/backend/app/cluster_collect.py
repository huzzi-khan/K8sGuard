"""Explicit, read-only snapshot collector; run on a trusted developer machine.

No kubectl invocation and no credentials sent to a browser. Kubernetes RBAC of the
calling identity governs which resources can be seen. Collection failures are
reported, not silently interpreted as security passes.
"""
from __future__ import annotations
from dataclasses import dataclass, field
import json
from pathlib import Path

from .scan_coverage import scan_started_at


RESOURCE_TYPES = {
    'pods': ('Pod', 'v1'),
    'namespaces': ('Namespace', 'v1'),
    'serviceaccounts': ('ServiceAccount', 'v1'),
    'deployments': ('Deployment', 'apps/v1'),
    'daemonsets': ('DaemonSet', 'apps/v1'),
    'statefulsets': ('StatefulSet', 'apps/v1'),
    'jobs': ('Job', 'batch/v1'),
    'cronjobs': ('CronJob', 'batch/v1'),
    'roles': ('Role', 'rbac.authorization.k8s.io/v1'),
    'clusterroles': ('ClusterRole', 'rbac.authorization.k8s.io/v1'),
    'rolebindings': ('RoleBinding', 'rbac.authorization.k8s.io/v1'),
    'clusterrolebindings': ('ClusterRoleBinding', 'rbac.authorization.k8s.io/v1'),
    'networkpolicies': ('NetworkPolicy', 'networking.k8s.io/v1'),
}


# Only these resources may be requested by the optional Operator scan.
OPERATOR_TYPES = {
    'cert-manager.io': (('v1',), {
        'certificates': ('Certificate', ('issuerRef',)),
        'issuers': ('Issuer', ()),
        'clusterissuers': ('ClusterIssuer', ()),
    }),
    'external-secrets.io': (('v1', 'v1beta1'), {
        'externalsecrets': ('ExternalSecret', ('secretStoreRef',)),
        'secretstores': ('SecretStore', ()),
        'clustersecretstores': ('ClusterSecretStore', ()),
    }),
}


CLUSTER_SCOPED = {'namespaces', 'clusterroles', 'clusterrolebindings', 'clusterissuers', 'clustersecretstores'}


@dataclass
class Snapshot:
    context: str
    scanned_at: str = field(default_factory=scan_started_at)
    resources: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    resource_types: list[dict] = field(default_factory=list)

    @property
    def usable(self) -> bool:
        return bool(self.resources) or any(row['status'] == 'read' for row in self.resource_types)

    def record(self, resource, kind, api_version, status, count=0):
        self.resource_types.append({
            'resource': resource,
            'kind': kind,
            'api_version': api_version,
            'scope': 'cluster' if resource in CLUSTER_SCOPED else 'all_namespaces',
            'status': status,
            'count': count,
        })

    def coverage(self) -> dict:
        return {
            'source': 'live_cluster',
            'scope': 'cluster',
            'context': self.context,
            'scanned_at': self.scanned_at,
            'resource_types': self.resource_types,
        }


def record_list(snapshot, resource, kind, api_version, label, response, project):
    """Keep valid list items and flag known omissions."""
    items = response.get('items') if isinstance(response, dict) else None
    metadata = response.get('metadata') if isinstance(response, dict) else None
    count = 0
    incomplete = not isinstance(items, list)
    if isinstance(items, list):
        for item in items:
            item_metadata = item.get('metadata') if isinstance(item, dict) else None
            if not isinstance(item_metadata, dict) or not isinstance(item_metadata.get('name'), str):
                incomplete = True
                continue
            snapshot.resources.append(project(item))
            count += 1
    if isinstance(metadata, dict) and metadata.get('continue'):
        incomplete = True
    if incomplete:
        snapshot.errors.append(f'{label}: Incomplete Kubernetes list')
    snapshot.record(resource, kind, api_version, 'incomplete' if incomplete else 'read', count)


def record_failure(snapshot, resource, kind, api_version, label, exc):
    status = getattr(exc, 'status', None)
    snapshot.errors.append(f'{label}: Kubernetes API HTTP {status}' if status else f'{label}: {type(exc).__name__}')
    snapshot.record(resource, kind, api_version, 'denied' if status in (401, 403) else 'unavailable')


def project_operator(item, kind, api_version, fields):
    metadata = item['metadata']
    spec = item.get('spec')
    spec = spec if isinstance(spec, dict) else {}
    return {
        'apiVersion': api_version,
        'kind': kind,
        'metadata': {key: metadata[key] for key in ('name', 'namespace') if key in metadata},
        'spec': {
            key: {field: spec[key][field] for field in ('name', 'kind', 'group', 'namespace')
                  if isinstance(spec[key].get(field), str)}
            for key in fields if isinstance(spec.get(key), dict)
        },
    }


def collect_operator_resources(snapshot: Snapshot, custom_api=None):
    for group, (versions, types) in OPERATOR_TYPES.items():
        for plural, (kind, fields) in types.items():
            if custom_api is None:
                snapshot.record(plural, kind, f'{group}/{versions[0]}', 'not_requested')
                continue
            label = f'{plural}.{group}'
            for version in versions:
                api_version = f'{group}/{version}'
                try:
                    response = custom_api.list_cluster_custom_object(group, version, plural, _request_timeout=20)
                except Exception as exc:
                    if getattr(exc, 'status', None) == 404:
                        continue
                    record_failure(snapshot, plural, kind, api_version, label, exc)
                else:
                    record_list(snapshot, plural, kind, api_version, label, response,
                                lambda item: project_operator(item, kind, api_version, fields))
                break
            else:
                snapshot.errors.append(f'{label}: API unavailable in supported versions ({", ".join(versions)})')
                snapshot.record(plural, kind, api_version, 'unavailable')


def normalize_resource(item: dict, collection: str) -> dict:
    """Restore Kubernetes type metadata often absent from list items."""
    kind, api_version = RESOURCE_TYPES[collection]
    normalized = dict(item)
    normalized.setdefault('kind', kind)
    normalized.setdefault('apiVersion', api_version)
    return normalized


def collect_snapshot(context: str, *, include_operators: bool = False) -> Snapshot:
    try:
        from kubernetes import client, config
    except ImportError as exc:
        raise RuntimeError('Install backend requirements including kubernetes') from exc
    if not context:
        raise ValueError('An explicit kubeconfig context is required')
    snapshot = Snapshot(context)
    with config.new_client_from_config(context=context) as api:
        core=client.CoreV1Api(api)
        apps=client.AppsV1Api(api)
        batch=client.BatchV1Api(api)
        networking=client.NetworkingV1Api(api)
        rbac=client.RbacAuthorizationV1Api(api)
        calls={
          'pods':core.list_pod_for_all_namespaces,
          'namespaces':core.list_namespace,
          'serviceaccounts':core.list_service_account_for_all_namespaces,
          'deployments':apps.list_deployment_for_all_namespaces,
          'daemonsets':apps.list_daemon_set_for_all_namespaces,
          'statefulsets':apps.list_stateful_set_for_all_namespaces,
          'jobs':batch.list_job_for_all_namespaces,
          'cronjobs':batch.list_cron_job_for_all_namespaces,
          'roles':rbac.list_role_for_all_namespaces,
          'clusterroles':rbac.list_cluster_role,
          'rolebindings':rbac.list_role_binding_for_all_namespaces,
          'clusterrolebindings':rbac.list_cluster_role_binding,
          'networkpolicies':networking.list_network_policy_for_all_namespaces,
        }
        for name, call in calls.items():
            kind, api_version = RESOURCE_TYPES[name]
            try:
                response = api.sanitize_for_serialization(call(_request_timeout=20))
            except Exception as exc:
                record_failure(snapshot, name, kind, api_version, name, exc)
            else:
                record_list(snapshot, name, kind, api_version, name, response,
                            lambda item: normalize_resource(item, name))
        collect_operator_resources(snapshot, client.CustomObjectsApi(api) if include_operators else None)
    return snapshot


def collection_limitations(include_operators: bool) -> str:
    coverage = 'Live Operator coverage is limited to the cert-manager and External Secrets allowlist.'
    if not include_operators:
        return 'Live Operator collection was disabled.'
    return coverage


def main():
    import argparse
    from .scanner import analyze
    parser=argparse.ArgumentParser(description='Read-only K8sGuard Kubernetes scanner')
    parser.add_argument('--context', required=True, help='Explicit kubeconfig context')
    parser.add_argument('--include-operators', action='store_true', help='List allowlisted Operator resources')
    parser.add_argument('--output',default='k8sguard-scan.json')
    parser.add_argument('--max-resources',type=int,default=10000)
    args=parser.parse_args()
    snapshot = collect_snapshot(args.context, include_operators=args.include_operators)
    if not snapshot.usable:
        raise SystemExit(f'No usable resources or lists collected. Collection errors: {snapshot.errors}')
    if len(snapshot.resources) > args.max_resources:
        raise SystemExit('Snapshot exceeds resource safety limit')
    result = analyze(snapshot.resources)
    result['collection_errors'] = snapshot.errors
    result['source'] = 'live_cluster_snapshot'
    result['collection_partial'] = bool(snapshot.errors)
    result['coverage'] = snapshot.coverage()
    result['limitations'].append(collection_limitations(args.include_operators))
    destination = Path(args.output)
    destination.write_text(json.dumps(result, indent=2, default=str), encoding='utf8')
    print(f'Wrote {destination} with {len(snapshot.resources)} resources; {len(snapshot.errors)} collection errors')
    for error in snapshot.errors:
        print('WARNING:', error)


if __name__ == '__main__':
    main()
