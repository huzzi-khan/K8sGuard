const groups = {Pod: '', Job: 'batch', CronJob: 'batch'};

export function workloadTarget(scan, node) {
  if (!node || !Object.hasOwn(groups, node.kind) || node.api_group !== groups[node.kind]) return null;
  const account = scan.edges.find(edge => edge.source === node.id && edge.relation === 'uses_service_account');
  return {
    kind: node.kind,
    namespace: node.namespace,
    name: node.label,
    uid: node.uid,
    account: account && 'system:serviceaccount:' + account.target.split('/').slice(1).join(':'),
  };
}

function sameName(left, right) {
  return left.kind === right.kind && left.namespace === right.namespace && left.name === right.name;
}

function eventTime(timestamp) {
  // Date.parse drops the sub-millisecond precision retained by the audit API.
  const fraction = timestamp.match(/\.(\d{1,6})/)?.[1] || '';
  return Date.parse(timestamp) * 1000 + Number(fraction.padEnd(6, '0').slice(3));
}

export function matchWorkload(report, target) {
  const candidates = report.workloads.filter(row => sameName(row.workload, target));
  const entry = target.uid ? candidates.find(row => row.workload.uid === target.uid) : undefined;
  const accounts = new Set([target.account, ...(entry?.service_accounts || [])].filter(Boolean));
  const start = eventTime(report.observation_window.start_inclusive);
  const end = eventTime(report.observation_window.end_exclusive);
  const inWindow = timestamp => {
    const time = eventTime(timestamp);
    return time >= start && time < end;
  };
  const refersToWorkload = identity => identity && target.uid &&
    identity.uid === target.uid && sameName(identity, target);

  const audit = (entry?.audit || []).filter(row => inWindow(row.event.timestamp));
  const uncertainAudit = report.unattributed_audit.filter(({event, attribution}) =>
    inWindow(event.timestamp) && (accounts.has(event.username) ||
      [attribution.pod, attribution.job, attribution.cronjob].some(refersToWorkload)));
  const uncertainFalco = report.unattributed_falco.filter(event => inWindow(event.timestamp) &&
    ([event.attribution.workload, event.attribution.pod].some(refersToWorkload) ||
      (target.kind === 'Pod' && event.namespace === target.namespace && event.pod_name === target.name)));

  return {
    entry,
    candidates,
    nonScheduled: audit.filter(row => !row.attribution.cronjob),
    scheduled: audit.filter(row => row.attribution.cronjob),
    uncertainAudit,
    uncertainFalco,
    confirmed: audit.filter(row => row.counts_as_permission_use).length,
    denied: audit.filter(row => row.event.outcome === 'denied').length,
    process: (entry?.process || []).filter(event => inWindow(event.timestamp)),
    tcp: (entry?.tcp || []).filter(event => inWindow(event.timestamp)),
  };
}
