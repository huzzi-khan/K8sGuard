"""Resolve allowlisted Operator fields against scan inventory and coverage."""
from .module_a import add_finding, namespace, oid

CERT_MANAGER = 'cert-manager.io'
EXTERNAL_SECRETS = 'external-secrets.io'
CERT_DOC = 'https://cert-manager.io/docs/usage/certificate/'
SECRET_DOC = 'https://external-secrets.io/latest/api/externalsecret/'
STORE_DOC = 'https://external-secrets.io/latest/api/clustersecretstore/'
STORE_V1BETA1_DOC = 'https://external-secrets.io/v0.12.0/api/clustersecretstore/'

# Only these resources may be requested by the optional Operator scan.
OPERATOR_TYPES = {
    CERT_MANAGER: (('v1',), {
        'certificates': ('Certificate', 'issuerRef'),
        'issuers': ('Issuer', None),
        'clusterissuers': ('ClusterIssuer', None),
    }),
    EXTERNAL_SECRETS: (('v1', 'v1beta1'), {
        'externalsecrets': ('ExternalSecret', 'secretStoreRef'),
        'secretstores': ('SecretStore', None),
        'clustersecretstores': ('ClusterSecretStore', None),
    }),
}
VERSIONS = {
    (group, kind): tuple(f'{group}/{version}' for version in versions)
    for group, (versions, types) in OPERATOR_TYPES.items() for kind, _ in types.values()
}
RULES = {
    'Certificate': (CERT_MANAGER, 'issuerRef', 'Issuer', 'ClusterIssuer', CERT_DOC),
    'ExternalSecret': (EXTERNAL_SECRETS, 'secretStoreRef', 'SecretStore', 'ClusterSecretStore', SECRET_DOC),
}
TARGET_LISTS = {
    (group, kind): plural
    for group, (_, types) in OPERATOR_TYPES.items() for plural, (kind, _) in types.items()
}


def namespace_conditions(value):
    """Return only lists of namespace names when every condition is understood."""
    if not isinstance(value, list) or not value:
        return None
    conditions = []
    for condition in value:
        if not isinstance(condition, dict) or condition.keys() != {'namespaces'}:
            return None
        names = condition['namespaces']
        if not isinstance(names, list) or not names or not all(isinstance(name, str) and name for name in names):
            return None
        conditions.append({'namespaces': names.copy()})
    return conditions


def unresolved_target(coverage, plural):
    if coverage is None or coverage.get('source') != 'live_cluster':
        return 'not_in_snapshot', 'The supplied documents contain no supported target match. Its existence in the cluster is unknown.'
    row = next((row for row in coverage.get('resource_types', []) if row['resource'] == plural), {})
    status = row.get('status', 'unknown')
    if status == 'read':
        return 'not_in_list', 'The complete target list did not contain this object at scan time.'
    return status, 'This scan cannot determine whether the expected target exists.'


def operator_spec(obj):
    spec = obj.get('spec')
    return spec if isinstance(spec, dict) else {}


def inspect_operator_references(docs, graph, findings, coverage):
    inventory = {}
    for obj in docs:
        api_version = obj.get('apiVersion') or ''
        group = api_version.partition('/')[0]
        if api_version in VERSIONS.get((group, obj['kind']), ()):
            inventory[oid(obj)] = obj
    links = []
    for source, obj in inventory.items():
        rule = RULES.get(obj['kind'])
        if rule is None:
            continue
        group, field, local_kind, cluster_kind, documentation = rule
        reference = operator_spec(obj).get(field)
        if not isinstance(reference, dict) or not isinstance(reference.get('name'), str) or not reference['name']:
            continue
        kind = reference.get('kind') or local_kind
        requested_group = (reference.get('group') or group) if group == CERT_MANAGER else group
        source_namespace = namespace(obj)
        supported = requested_group == group and kind in (local_kind, cluster_kind)
        cluster_scoped = kind == cluster_kind
        scope = 'cluster' if cluster_scoped else source_namespace
        expected = f'{kind}/{scope}/{reference["name"]}' if supported else None
        target = inventory.get(expected)
        record = {
            'source': source, 'source_api_version': obj['apiVersion'], 'source_namespace': source_namespace,
            'reference_field': f'spec.{field}', 'kind': kind if isinstance(kind, str) else 'Unknown',
            'name': reference['name'], 'target_group': requested_group if isinstance(requested_group, str) else None,
            'target_scope': ('cluster' if cluster_scoped else 'namespace') if supported else None,
            'target_namespace': source_namespace if supported and not cluster_scoped else None,
            'expected_target': expected, 'target': expected if target else None,
            'target_api_version': target['apiVersion'] if target else None,
            'target_api_versions': list(VERSIONS[(group, kind)]) if supported else [],
            'status': 'resolved' if target else 'unresolved',
            'cross_scope': bool(target and cluster_scoped), 'documentation_url': documentation,
        }
        links.append(record)
        if not supported:
            record.update(outcome='unresolved', target_visibility='unsupported',
                          reason='The requested target kind or API group is outside the supported reference types.')
            continue
        if target is None:
            visibility, reason = unresolved_target(coverage, TARGET_LISTS[(group, kind)])
            record.update(outcome='unresolved', target_visibility=visibility, reason=reason)
            continue

        record.update(outcome='expected', target_visibility='observed',
                      reason='The visible target matches the documented reference kind and scope.')
        if kind == 'ClusterSecretStore':
            conditions = namespace_conditions(operator_spec(target).get('conditions'))
            if conditions is not None:
                allowed = sorted({name for condition in conditions for name in condition['namespaces']})
                if source_namespace not in allowed:
                    record.update(
                        outcome='configuration_concern',
                        reason=f'The store’s explicit namespace conditions exclude {source_namespace}.',
                        condition_evidence={'field': 'spec.conditions[].namespaces', 'allowed_namespaces': allowed},
                        documentation_url=STORE_V1BETA1_DOC if target['apiVersion'].endswith('/v1beta1') else STORE_DOC,
                    )
                    add_finding(findings, 'CLUSTER_SECRET_STORE_NAMESPACE_EXCLUDED', 'medium', source,
                                record['reason'], record, 'reference')
        graph.add_edge(source, expected, relation='operator_reference', field=record['reference_field'],
                       cross_namespace=record['cross_scope'], confidence='verified_object_reference',
                       reference_outcome=record['outcome'])
    return links
