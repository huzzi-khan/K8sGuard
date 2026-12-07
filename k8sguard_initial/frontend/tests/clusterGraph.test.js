import assert from 'node:assert/strict';
import test from 'node:test';
import {coverageStatus, inventory, policyVisibility, workloadNeighborhood} from '../src/clusterGraph.js';

test('inventory distinguishes scopes, empty named namespaces, and reference-only nodes', () => {
  const objects = [
    {id: 'Namespace/cluster/empty', kind: 'Namespace', namespace: 'cluster', api_group: ''},
    {id: 'ClusterRole/cluster/reader', kind: 'ClusterRole', namespace: 'cluster', api_group: 'rbac.authorization.k8s.io'},
    {id: 'Pod/cluster/echo', kind: 'Pod', namespace: 'cluster', api_group: ''},
    {id: 'ClusterRole.example.com/cluster/custom', kind: 'ClusterRole', namespace: 'cluster', api_group: 'example.com'},
    {id: 'Pod/demo/app', kind: 'Pod', namespace: 'demo', api_group: ''},
    {id: 'ServiceAccount/demo/default', kind: 'ServiceAccount', namespace: 'demo'},
  ];
  const groups = inventory(objects, false);
  assert.deepEqual([...groups.keys()], ['cluster', 'namespace:cluster', 'namespace:demo', 'namespace:empty']);
  assert.deepEqual(groups.get('cluster').map(node => node.id), [objects[1].id, objects[0].id]);
  assert.deepEqual(groups.get('namespace:cluster').map(node => node.id), [objects[3].id, objects[2].id]);
  assert.deepEqual(groups.get('namespace:demo').map(node => node.id), [objects[4].id]);
  assert.deepEqual(groups.get('namespace:empty'), []);
});

test('workload expansion follows the service account, binding and granting role', () => {
  const pod = 'Pod/demo/app', sa = 'ServiceAccount/demo/client';
  const binding = 'RoleBinding/demo/read', role = 'ClusterRole/cluster/read';
  const policy = 'NetworkPolicy/demo/selects-client', unrelated = 'Pod/demo/other';
  const outgoing = new Map([
    [pod, [{source: pod, target: sa, relation: 'uses_service_account'}]],
    [sa, [{source: sa, target: binding, relation: 'bound_by'}]],
    [binding, [{source: binding, target: role, relation: 'grants_role'}]],
    [policy, [{source: policy, target: pod, relation: 'selects_pod'},
      {source: policy, target: unrelated, relation: 'selects_pod'}]],
  ]);
  const incoming = new Map([[pod, [outgoing.get(policy)[0]]]]);
  assert.deepEqual([...workloadNeighborhood(pod, outgoing, incoming)], [pod, sa, binding, role, policy]);
});

test('coverage distinguishes a successful empty list from all gap states', () => {
  assert.equal(coverageStatus({status: 'read', count: 0}), 'Read empty');
  assert.equal(coverageStatus({status: 'read', count: 1}), 'Read');
  for (const [status, label] of Object.entries({
    denied: 'Denied', unavailable: 'Unavailable', incomplete: 'Incomplete',
    not_requested: 'Not requested', provided: 'Provided',
  })) assert.equal(coverageStatus({status, count: 0}), label);
});

test('network messaging treats denied lists and offline uploads as bounded evidence', () => {
  const visibility = (status, count) => policyVisibility({
    source: 'live_cluster', resource_types: [{resource: 'networkpolicies', status, count}],
  });
  assert.match(visibility('denied', 0), /reads were denied.*cannot determine/);
  assert.match(visibility('incomplete', 1), /list was incomplete.*cannot determine/);
  assert.match(visibility('read', 0), /read successfully and returned no objects/);
  assert.match(policyVisibility({source: 'manifest_upload'}), /limited to the submitted manifests/);
});
