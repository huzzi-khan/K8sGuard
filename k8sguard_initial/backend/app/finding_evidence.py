"""Source evidence for the first two rule explanations."""
from .rbac import normalized_rule

SECRET_RULE_FIELDS = ('apiGroups', 'resources', 'verbs', 'resourceNames')


def secret_read_explanation(finding, objects):
    evidence = finding['evidence']
    subject, binding, role = finding['resource'], evidence['binding'], evidence['role']
    namespace, subject_name = subject.split('/')[1:]
    binding_spec = objects.get(binding, {})
    # A detected grant names these sources. Report the allowlisted evidence only.
    role_ref = binding_spec.get('roleRef') or {}
    subjects = binding_spec.get('subjects') or []
    subject_index = next((i for i, entry in enumerate(subjects)
                          if entry.get('kind') == 'ServiceAccount' and entry.get('name') == subject_name
                          and (entry.get('namespace') or binding.split('/')[1]) == namespace), None)
    binding_matches = (subject_index is not None and role_ref.get('apiGroup') == 'rbac.authorization.k8s.io'
                       and role_ref.get('kind') == role.split('/')[0] and role_ref.get('name') == role.split('/')[-1])
    matched_rule = {key: evidence[key] for key in SECRET_RULE_FIELDS}
    rule_path = 'Resolved effective rule'
    for i, declared in enumerate(objects.get(role, {}).get('rules') or []):
        normalized = normalized_rule(declared, evidence['scope'])
        if all(normalized[key] == matched_rule[key] for key in SECRET_RULE_FIELDS):
            rule_path = f'rules[{i}]'
            break
    notes = []
    if subject not in objects:
        notes.append('The binding names a ServiceAccount outside the scan inventory. Its identity remains unresolved.')
    if not binding_matches:
        notes.append('The collected binding fields do not confirm the expected RBAC role reference and subject.')
    return {
        'confidence': 'conditional' if notes else 'configuration_evidence',
        'severity_reason': 'Broad Secret reads can expose sensitive material within the granted scope.',
        'scope': evidence['scope'],
        'sources': [
            {'object': binding, 'field': 'roleRef', 'observed': binding in objects,
             'value': {key: role_ref[key] for key in ('apiGroup', 'kind', 'name') if key in role_ref}},
            {'object': binding, 'field': f'subjects[{subject_index}]' if subject_index is not None else 'subjects',
             'observed': subject_index is not None,
             'value': {'kind': 'ServiceAccount', 'namespace': namespace, 'name': subject_name}},
            {'object': role, 'field': rule_path, 'observed': role in objects, 'value': matched_rule},
            {'object': subject, 'field': 'metadata.name', 'observed': subject in objects, 'value': subject_name},
        ],
        'limits': [*notes, 'The scan does not establish credential use or actual Secret reads.'],
    }


def explain_findings(findings, docs, object_id):
    objects = {object_id(obj): obj for obj in docs}
    for finding in findings:
        rule = finding['rule']
        if rule == 'EFFECTIVE_SECRET_READ':
            finding['explanation'] = secret_read_explanation(finding, objects)
        elif rule == 'PRIVILEGED_CONTAINER':
            evidence = finding['evidence']
            finding['explanation'] = {
                'confidence': 'configuration_evidence',
                'severity_reason': 'Privileged mode removes important container isolation and raises the impact of workload compromise on the node.',
                'sources': [{
                    'object': finding['resource'], 'field': evidence['field'], 'observed': True,
                    'value': True, 'container': evidence['container'],
                }],
                'limits': ['The scan establishes the configured setting. Activity on the node remains unverified.'],
            }
