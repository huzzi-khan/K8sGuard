import assert from 'node:assert/strict';
import test from 'node:test';
import {findingCoverageGaps, findingHighlight} from '../src/findingPresentation.js';

test('finding highlights come from the assessment state of the selected object or edge', () => {
  assert.equal(findingHighlight({security_state: 'risk'}), 'risk');
  assert.equal(findingHighlight({security_state: 'review'}, true), 'review');
  assert.equal(findingHighlight({security_state: 'unassessed'}, true), 'finding');
  assert.equal(findingHighlight({security_state: 'unassessed'}), 'unflagged');
});

test('workload finding coverage shows relevant RBAC list gaps separately', () => {
  const rows = [
    {kind: 'Pod', status: 'read'},
    {kind: 'Role', status: 'denied'},
    {kind: 'ClusterRoleBinding', status: 'incomplete'},
    {kind: 'NetworkPolicy', status: 'denied'},
  ];
  const pod = {id: 'Pod/demo/echo', kind: 'Pod'};
  assert.deepEqual(findingCoverageGaps({source: 'live_cluster', resource_types: rows}, [pod]), rows.slice(1, 3));
  assert.deepEqual(findingCoverageGaps({source: 'manifest_upload', resource_types: rows}, [pod]), []);
});
