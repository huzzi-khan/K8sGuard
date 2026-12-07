import {isWorkload, kind} from './clusterGraph.js';

const RBAC_KINDS = new Set(['Role', 'ClusterRole', 'RoleBinding', 'ClusterRoleBinding', 'ServiceAccount']);
const WORKLOAD_KINDS = ['Pod', 'Deployment', 'DaemonSet', 'StatefulSet', 'Job', 'CronJob', 'ReplicaSet'];

export function findingHighlight(element, hasFinding = false) {
  if (['risk', 'review'].includes(element.security_state)) return element.security_state;
  return hasFinding ? 'finding' : 'unflagged';
}

export function findingCoverageGaps(coverage, selection) {
  if (coverage?.source !== 'live_cluster') return [];
  const kinds = new Set(selection.map(kind));
  if (!selection.length || selection.some(isWorkload) || [...kinds].some(k => RBAC_KINDS.has(k))) {
    for (const value of RBAC_KINDS) kinds.add(value);
  }
  if (!selection.length) for (const value of WORKLOAD_KINDS) kinds.add(value);
  return (coverage.resource_types || []).filter(row => kinds.has(row.kind) && row.status !== 'read');
}

export function isRbacInput(objectId) {
  return RBAC_KINDS.has(objectId.split('/')[0]);
}
