const clusterKinds = new Set([
  'Namespace', 'ClusterRole', 'ClusterRoleBinding', 'CustomResourceDefinition', 'Node',
  'PersistentVolume', 'StorageClass', 'ClusterIssuer', 'ClusterSecretStore',
]);
const workloadKinds = new Set(['Pod', 'Deployment', 'DaemonSet', 'StatefulSet', 'Job', 'CronJob', 'ReplicaSet']);

export const kind = node => node.kind || node.id.split('/')[0];
export const name = node => node.label || node.id.split('/').at(-1);
export const relation = edge => edge.relation || edge.type || 'related';
export const edgeKey = edge => JSON.stringify([edge.source, edge.target, relation(edge)]);
export const isWorkload = node => workloadKinds.has(kind(node));
export const accessRelations = new Set(['uses_service_account', 'bound_by', 'grants_role']);

export function groupOf(node) {
  const namespace = node.namespace || node.id.split('/')[1] || 'default';
  if (clusterKinds.has(node.id.split('/')[0]) && (namespace === 'cluster' || !Object.hasOwn(node, 'api_group'))) {
    return 'cluster';
  }
  return 'namespace:' + namespace;
}

export const groupLabel = group => group === 'cluster' ? 'Cluster-scoped' : group.slice('namespace:'.length);

export function collected(node, isSample) {
  // Analyzer input objects carry api_group, including an empty string for the core API.
  return isSample ? Boolean(node.kind && node.id.split('/').length === 3) : Object.hasOwn(node, 'api_group');
}

export function inventory(nodes, isSample) {
  const groups = new Map([['cluster', []]]);
  for (const node of nodes) {
    if (!collected(node, isSample)) continue;
    if (kind(node) === 'Namespace' && groupOf(node) === 'cluster') {
      const group = 'namespace:' + name(node);
      if (!groups.has(group)) groups.set(group, []);
    }
    const group = groupOf(node);
    if (!groups.has(group)) groups.set(group, []);
    groups.get(group).push(node);
  }
  for (const members of groups.values()) {
    members.sort((a, b) => kind(a).localeCompare(kind(b)) || name(a).localeCompare(name(b)) || a.id.localeCompare(b.id));
  }
  return new Map([...groups].sort(([a], [b]) => a.localeCompare(b)));
}

export function workloadNeighborhood(id, outgoing, incoming) {
  const nearby = new Set([id]);
  const attachments = [...(outgoing.get(id) || []), ...(incoming.get(id) || [])];
  for (const edge of attachments) {
    nearby.add(edge.source === id ? edge.target : edge.source);
    if (edge.source !== id || relation(edge) !== 'uses_service_account') continue;
    for (const binding of outgoing.get(edge.target) || []) {
      if (relation(binding) !== 'bound_by') continue;
      nearby.add(binding.target);
      for (const role of outgoing.get(binding.target) || []) {
        if (relation(role) === 'grants_role') nearby.add(role.target);
      }
    }
  }
  return nearby;
}

export function coverageStatus(row) {
  const labels = {
    read: row.count === 0 ? 'Read empty' : 'Read',
    denied: 'Denied',
    unavailable: 'Unavailable',
    incomplete: 'Incomplete',
    not_requested: 'Not requested',
    provided: 'Provided',
  };
  return labels[row.status] || 'Unknown';
}

export function policyVisibility(coverage) {
  if (coverage?.source === 'manifest_upload') return 'Network evidence is limited to the submitted manifests.';
  const row = coverage?.resource_types?.find(item => item.resource === 'networkpolicies');
  if (!row) return 'NetworkPolicy collection visibility is unknown.';
  if (row.status === 'read') return row.count === 0
    ? 'NetworkPolicy list read successfully and returned no objects.'
    : 'NetworkPolicy list read successfully. Matches reflect the scanned Pod metadata.';
  const messages = {
    denied: 'NetworkPolicy reads were denied.',
    unavailable: 'The NetworkPolicy list was unavailable.',
    incomplete: 'The NetworkPolicy list was incomplete.',
    not_requested: 'NetworkPolicy reads were not requested.',
  };
  return `${messages[row.status] || 'NetworkPolicy collection visibility is unknown.'} This scan cannot determine the full set of policies that apply.`;
}
