"""Local static indicators with traceable upstream benchmark context."""

BENCHMARK = 'CIS Kubernetes Benchmark'
CURRENT_EDITION = '2.1.0'
REFERENCE_EDITION = '2.0.1'
SOURCE = 'https://www.cisecurity.org/benchmark/kubernetes'
REFERENCE_SOURCE = 'https://www.cisecurity.org/insights/blog/cis-benchmarks-june-2026-update'

RBAC_LIMITS = 'Assessment requires the applicable audit procedure, complete RBAC visibility, and context for required privileges.'
ADMISSION_LIMITS = 'Assessment requires the applicable audit procedure and effective admission policy, including namespace settings and exemptions.'

LOCAL_TOPICS = {
    'secrets_access': ('Kubernetes Secret access',
                       'The collected rule allows broad Secret reads within its declared scope.', RBAC_LIMITS),
    'rbac_wildcards': ('Wildcard RBAC permissions',
                       'The collected rule uses a wildcard in its API groups, resources, or verbs.', RBAC_LIMITS),
    'privileged': ('Privileged container settings',
                   'The scanner checks the explicit privileged setting on containers in the snapshot.', ADMISSION_LIMITS),
    'host_pid': ('Host process namespace sharing',
                 'The scanner checks the explicit hostPID setting in the supplied Pod spec.', ADMISSION_LIMITS),
    'host_ipc': ('Host IPC namespace sharing',
                 'The scanner checks the explicit hostIPC setting in the supplied Pod spec.', ADMISSION_LIMITS),
    'host_network': ('Host network namespace sharing',
                     'The scanner checks the explicit hostNetwork setting in the supplied Pod spec.', ADMISSION_LIMITS),
    'privilege_escalation': ('Container privilege escalation settings',
                             'The scanner checks allowPrivilegeEscalation on containers in the snapshot.', ADMISSION_LIMITS),
    'token_mount': ('ServiceAccount token automount',
                    'The snapshot explicitly requests token automount for this workload.',
                    'Assessment requires workload credential needs, effective configuration, and credential mount evidence.'),
}

RULE_TOPICS = {
    'EFFECTIVE_SECRET_READ': 'secrets_access', 'RBAC_SECRET_READ': 'secrets_access',
    'RBAC_WILDCARD': 'rbac_wildcards',
    'EFFECTIVE_RBAC_WILDCARD': 'rbac_wildcards', 'PRIVILEGED_CONTAINER': 'privileged',
    'POD_HOSTPID': 'host_pid', 'POD_HOSTIPC': 'host_ipc', 'POD_HOSTNETWORK': 'host_network',
    'PRIVILEGE_ESCALATION_ALLOWED': 'privilege_escalation', 'POD_TOKEN_AUTOMOUNT': 'token_mount',
}

CHECK_TOPICS = {
    'K8SG-CIS-PRIVILEGED': 'privileged', 'K8SG-CIS-ESCALATION': 'privilege_escalation',
    'K8SG-CIS-HOSTPID': 'host_pid', 'K8SG-CIS-HOSTIPC': 'host_ipc',
    'K8SG-CIS-HOSTNETWORK': 'host_network',
}


def reference_scope():
    return {
        'benchmark': BENCHMARK,
        'reference_edition': REFERENCE_EDITION,
        'reference_distribution': 'Upstream Kubernetes',
        'reference_versions': ['1.34', '1.35'],
        'reference_scope_url': REFERENCE_SOURCE,
        'benchmark_version': None,
        'assessment_status': 'unassessed',
        'sources': [REFERENCE_SOURCE, SOURCE],
    }


def local_indicator(key):
    if key not in LOCAL_TOPICS:
        return None
    topic, rationale, limits = LOCAL_TOPICS[key]
    return {
        **reference_scope(),
        'topic': topic,
        'rationale': rationale,
        'limits': limits,
        'current_upstream_edition': CURRENT_EDITION,
        'control_id': None,
        'mapping_status': 'local_static_indicator',
        'assessment_type': 'local_static_indicator_not_cis_compliance',
    }
