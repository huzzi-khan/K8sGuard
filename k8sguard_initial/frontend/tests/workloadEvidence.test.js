import assert from 'node:assert/strict';
import test from 'node:test';
import {matchWorkload, workloadTarget} from '../src/workloadEvidence.js';

const pod = {kind: 'Pod', namespace: 'lab', name: 'reader', uid: 'pod-uid'};
const account = 'system:serviceaccount:lab:shared';
const timestamp = '2026-12-05T12:01:20Z';
const use = {
  event: {timestamp, username: account, outcome: 'allowed'},
  attribution: {status: 'uncertain', reason: 'no_controller', pod},
  counts_as_permission_use: true,
};
const denied = {...use, event: {...use.event, outcome: 'denied'}, counts_as_permission_use: false};
const shared = {...use, attribution: {status: 'uncertain', reason: 'shared_service_account'}};
const report = {
  observation_window: {start_inclusive: '2026-12-05T12:01:00Z', end_exclusive: '2026-12-05T12:02:00Z'},
  workloads: [{workload: pod, service_accounts: [account], audit: [use, denied]}],
  unattributed_audit: [shared],
  unattributed_falco: [],
};

test('scan target uses native workload identity and the existing ServiceAccount edge', () => {
  const id = 'Pod/lab/reader';
  const node = {...pod, id, label: pod.name, api_group: ''};
  const scan = {edges: [{source: id, target: 'ServiceAccount/lab/shared', relation: 'uses_service_account'}]};
  assert.deepEqual(workloadTarget(scan, node), {...pod, account});
  assert.equal(workloadTarget(scan, {...node, api_group: 'example.test'}), null);
  assert.equal(workloadTarget(scan, {...node, kind: 'Deployment', api_group: 'apps'}), null);
});

test('confirmed and denied Pod requests remain distinct from shared identity requests', () => {
  const result = matchWorkload(report, pod);
  assert.equal(result.entry.workload, pod);
  assert.equal(result.confirmed, 1);
  assert.equal(result.denied, 1);
  assert.deepEqual(result.nonScheduled, [use, denied]);
  assert.deepEqual(result.scheduled, []);
  assert.deepEqual(result.uncertainAudit, [shared]);
});

test('same-name workloads with missing or changed UIDs never inherit confirmed requests', () => {
  for (const uid of [undefined, 'replacement']) {
    const result = matchWorkload(report, {...pod, uid, account});
    assert.equal(result.entry, undefined);
    assert.equal(result.confirmed, 0);
    assert.equal(result.denied, 0);
    assert.deepEqual(result.candidates, report.workloads);
    assert.deepEqual(result.uncertainAudit, [shared]);
  }
});

test('CronJob activity comes from its attribution chain and is bounded by its window', () => {
  const cronjob = {kind: 'CronJob', namespace: 'lab', name: 'nightly', uid: 'cron-uid'};
  const attributed = {...use, attribution: {status: 'verified', pod, cronjob}};
  const end = '2026-12-05T12:01:20.000002Z';
  const inside = {...attributed, event: {...use.event, timestamp: '2026-12-05T12:01:20.000001Z'}};
  const outside = {...attributed, event: {...use.event, timestamp: end}};
  const result = matchWorkload({
    ...report,
    observation_window: {...report.observation_window, end_exclusive: end},
    workloads: [{workload: cronjob, service_accounts: [account], audit: [inside, outside]}],
  }, cronjob);
  assert.equal(result.confirmed, 1);
  assert.deepEqual(result.scheduled, [inside]);
  assert.deepEqual(result.nonScheduled, []);
});
