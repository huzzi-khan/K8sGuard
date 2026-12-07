"""Contextual ATT&CK references and local CIS indicators for Module A."""
from .cis_catalogue import CURRENT_EDITION, RULE_TOPICS, local_indicator, reference_scope

MITRE = {
    'T1609': {
        'name': 'Container Administration Command',
        'tactic': 'Execution',
        'relationship': 'potential_behavior',
        'rationale': 'The resolved grant explicitly permits creating requests to the core pods/exec subresource.',
        'limits': 'The scan establishes permission. Container command execution, credential use, and runtime authorization remain unobserved.',
    },
    'T1611': {
        'name': 'Escape to Host',
        'tactic': 'Privilege Escalation',
        'relationship': 'relevant_condition',
        'rationale': 'The container explicitly requests privileged mode, a condition relevant to host escape.',
        'limits': 'The scan establishes the setting. Container runtime activity and host access remain unobserved.',
    },
}


def technique_for(rule, evidence):
    if rule == 'EFFECTIVE_POD_EXEC' and (
        '' in evidence.get('apiGroups', ()) and
        'pods/exec' in evidence.get('resources', ()) and 'create' in evidence.get('verbs', ())
    ):
        return 'T1609'
    if rule == 'PRIVILEGED_CONTAINER' and evidence.get('value') is True:
        if evidence.get('field', '').endswith('.securityContext.privileged'):
            return 'T1611'
    return None


def tag(rule: str, evidence: dict | None = None) -> dict:
    technique = technique_for(rule, evidence or {})
    indicator = local_indicator(RULE_TOPICS.get(rule))
    return {
        'mitre_attack': ([{'technique_id': technique, **MITRE[technique],
                          'url': f'https://attack.mitre.org/techniques/{technique}/'}] if technique else []),
        'cis_kubernetes': [indicator] if indicator else [],
    }


def annotate(result: dict) -> dict:
    for key in ('findings', 'attack_paths'):
        for item in result.get(key, []):
            item.update(tag(item.get('rule', ''), item.get('evidence')))
    # Technique edges are semantic annotations. The assessment engine uses finding evidence.
    used = sorted({mapping['technique_id'] for item in result.get('findings', []) + result.get('attack_paths', [])
                   for mapping in item['mitre_attack']})
    for technique in used:
        result['nodes'].append({
            'id': f'MITRE/{technique}', 'kind': 'MitreTechnique',
            'label': f'{technique}: {MITRE[technique]["name"]}', 'namespace': 'framework',
        })
    for item in result.get('findings', []):
        for mapping in item['mitre_attack']:
            result['edges'].append({
                'source': item['resource'], 'target': f'MITRE/{mapping["technique_id"]}',
                'relation': 'potential_attack_technique', 'finding_id': item['id'], 'semantic_only': True,
            })
    result['frameworks'] = {
        'mitre_attack': {'matrix': 'Enterprise ATT&CK / Containers', 'techniques_used': used},
        'cis_kubernetes': {
            **reference_scope(), 'latest_upstream_edition': CURRENT_EDITION, 'status': 'local_indicators_only',
        },
    }
    result['limitations'].append('ATT&CK references describe potential behavior or relevant conditions. Runtime activity remains unobserved.')
    result['limitations'].append('CIS assessment remains unassessed. Local indicators describe supplied configuration fields.')
    return result
