"""Explicit, read-only snapshot collector; run on a trusted developer machine.

No kubectl invocation and no credentials sent to a browser. Kubernetes RBAC of the
calling identity governs which resources can be seen. Collection failures are
reported, not silently interpreted as security passes.
"""
from __future__ import annotations
import json
from pathlib import Path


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


def collect_operator_resources(custom_api) -> tuple[list[dict], list[str]]:
    from kubernetes.client.exceptions import ApiException

    resources, errors = [], []
    for group, (versions, types) in OPERATOR_TYPES.items():
        for plural, (kind, fields) in types.items():
            for version in versions:
                try:
                    response = custom_api.list_cluster_custom_object(
                        group, version, plural, _request_timeout=20,
                    )
                except ApiException as exc:
                    if exc.status == 404:
                        continue
                    errors.append(f'{plural}.{group}: Kubernetes API HTTP {exc.status}')
                except Exception as exc:
                    errors.append(f'{plural}.{group}: {type(exc).__name__}')
                else:
                    for item in response['items']:
                        metadata = item['metadata']
                        spec = item.get('spec') or {}
                        resources.append({
                            'apiVersion': f'{group}/{version}',
                            'kind': kind,
                            'metadata': {key: metadata[key] for key in ('name', 'namespace') if key in metadata},
                            'spec': {
                                key: {field: spec[key][field] for field in ('name', 'kind', 'group', 'namespace')
                                      if field in spec[key]}
                                for key in fields if isinstance(spec.get(key), dict)
                            },
                        })
                break
            else:
                errors.append(f'{plural}.{group}: API unavailable in supported versions ({", ".join(versions)})')
    return resources, errors


def normalize_resource(item: dict, collection: str) -> dict:
    """Restore Kubernetes type metadata often absent from list items."""
    kind, api_version = RESOURCE_TYPES[collection]
    normalized = dict(item)
    normalized.setdefault('kind', kind)
    normalized.setdefault('apiVersion', api_version)
    return normalized


def collect_snapshot(context: str, *, include_operators: bool = False) -> tuple[list[dict], list[str]]:
    try:
        from kubernetes import client, config
    except ImportError as exc:
        raise RuntimeError('Install backend requirements including kubernetes') from exc
    if not context:
        raise ValueError('An explicit kubeconfig context is required')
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
        resources=[]; errors=[]
        for name,call in calls.items():
            try:
                response=call(_request_timeout=20)
                obj=api.sanitize_for_serialization(response)
                for item in obj.get('items',[]):
                    if isinstance(item, dict):
                        resources.append(normalize_resource(item, name))
            except Exception as exc:
                status = getattr(exc, 'status', None)
                errors.append(f'{name}: Kubernetes API HTTP {status}' if status else f'{name}: {type(exc).__name__}')
        if include_operators:
            operator_resources, operator_errors = collect_operator_resources(client.CustomObjectsApi(api))
            resources.extend(operator_resources)
            errors.extend(operator_errors)
    return resources, errors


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
    resources,errors=collect_snapshot(args.context, include_operators=args.include_operators)
    if not resources:
        raise SystemExit('No resources collected. Check kubeconfig context and read permissions. Errors: '+str(errors))
    if len(resources)>args.max_resources:raise SystemExit('Snapshot exceeds resource safety limit')
    result=analyze(resources)
    result['collection_errors']=errors
    result['source']='live_cluster_snapshot'
    result['collection_partial'] = bool(errors)
    result['limitations'].append(collection_limitations(args.include_operators))
    destination=Path(args.output)
    destination.write_text(json.dumps(result,indent=2,default=str),encoding='utf8')
    print(f'Wrote {destination} with {len(resources)} resources; {len(errors)} collection errors')
    for error in errors:print('WARNING:',error)

if __name__=='__main__': main()
