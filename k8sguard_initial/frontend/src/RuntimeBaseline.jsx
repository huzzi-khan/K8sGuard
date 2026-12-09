import React, {useEffect, useRef, useState} from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import {ObservationWindow, Status, requestJson, words} from './ReviewUI.jsx';
import {matchWorkload} from './workloadEvidence.js';
import './runtime-baseline.scss';

function EvidenceList({items, empty, render}) {
  return items.length ? <ul className="baseline-evidence">{items.map(render)}</ul> : <p>{empty}</p>;
}

function EvidenceDisclosure({title, count, children}) {
  return <details className="runtime-evidence-card">
    <summary><strong>{title}</strong><span>{count}</span></summary>
    <div className="runtime-evidence-content">{children}</div>
  </details>;
}

function AuditList({items}) {
  return <EvidenceList items={items} empty="No API requests observed in this window."
    render={({event, attribution, counts_as_permission_use: counted}) => {
      const identities = [attribution.pod, attribution.job, attribution.cronjob].filter(Boolean);
      const outcome = counted ? 'Confirmed use' : event.outcome === 'denied' ? 'Denied' :
        event.outcome === 'allowed' ? 'Allowed' : 'Unknown outcome';
      return <li key={event.audit_id + event.stage}>
        <div className="runtime-event-heading">
          <strong>{[event.verb, event.resource, event.subresource, event.name].filter(Boolean).join(' / ') || 'API request'}</strong>
          <Status tone={counted ? 'retain' : event.outcome === 'denied' ? 'defer' : 'neutral'}>
            {outcome}{event.status_code ? ` · HTTP ${event.status_code}` : ''}
          </Status>
        </div>
        <time dateTime={event.timestamp}>{event.timestamp}</time>
        <details className="runtime-event-meta"><summary>Identity and attribution</summary>
          <div>{event.username || 'Identity unavailable'}</div>
          {identities.map(item => <div key={item.uid}>{item.kind} {item.namespace}/{item.name} · <code>{item.uid}</code></div>)}
          <div>{words(attribution.status)} · {words(attribution.reason)}</div>
        </details>
      </li>;
    }}/>;
}

function FalcoList({items, empty}) {
  return <EvidenceList items={items} empty={empty} render={(event, index) => {
    const process = event.type === 'process_exec';
    const endpoint = [event.destination_ip, event.destination_port].filter(Boolean).join(':');
    return <li key={index}>
      <div className="runtime-event-heading">
        <strong>{process ? event.process_name || 'Process name unavailable' : endpoint || 'Destination unavailable'}</strong>
        <Status tone={event.attribution.status === 'verified' ? 'retain' : 'defer'}>
          {process ? event.syscall || 'Process execution' : `TCP connect · ${event.result || 'result unavailable'}`}
        </Status>
      </div>
      <time dateTime={event.timestamp}>{event.timestamp}</time>
      <details className="runtime-event-meta"><summary>Attribution</summary>
        <div>{words(event.attribution.status)} · {words(event.attribution.reason)}</div>
        {event.container_id && <div>Container <code>{event.container_id}</code></div>}
        {!!event.missing_fields.length && <div>Missing fields: {event.missing_fields.join(', ')}</div>}
      </details>
    </li>;
  }}/>;
}

function ScheduleEvidence({schedule, runs}) {
  return <>
    {schedule && <p><code>{schedule.schedule}</code> · {schedule.time_zone || 'Time zone unavailable'}
      {schedule.suspended_at_capture ? ' · Suspended' : ''}</p>}
    {schedule && schedule.opportunity_status !== 'evaluated' && <p className="warning-line">{words(schedule.opportunity_status)}</p>}
    <EvidenceList items={schedule?.scheduled_opportunities || []} empty="No scheduled opportunities recorded."
      render={slot => <li key={slot.time}><strong>{slot.time}</strong>
        <span>{slot.run_observed ? 'Matching run observed' : 'No matching run observed'}</span></li>}/>
    {!!runs.length && <EvidenceList items={runs}
      render={run => <li key={run.job.uid}><strong>{run.job.name}</strong><span>Started {run.started_at}</span></li>}/>}
  </>;
}

const ACTIVITY_LANES = [
  ['API requests', 'audit', '#3567d4'],
  ['Processes', 'process', '#7851ae'],
  ['TCP connections', 'tcp', '#0d8577'],
];

function ActivityTimeline({window, audit, process, tcp}) {
  const start = Date.parse(window.start_inclusive);
  const end = Date.parse(window.end_exclusive);
  const samples = {audit: audit.map(row => row.event), process, tcp};
  return <section className="console-card runtime-timeline" aria-labelledby="runtime-timeline-title">
    <div className="runtime-timeline-header">
      <h3 id="runtime-timeline-title">Activity timeline</h3>
      <span>{Number(((end - start) / 1000).toFixed(1))} s window</span>
    </div>
    {ACTIVITY_LANES.map(([label, key, color]) => <div className="runtime-lane" key={key}>
      <span>{label}</span>
      <div className="runtime-lane-track" aria-hidden="true">
        {samples[key].map((event, index) => {
          const percent = (Date.parse(event.timestamp) - start) / (end - start) * 100;
          return Number.isFinite(percent) && percent >= 0 && percent <= 100 &&
            <span className="runtime-event-marker" key={index}
              title={event.timestamp} style={{left: `${percent}%`, background: color}}/>;
        })}
      </div>
      <strong>{samples[key].length}</strong>
    </div>)}
    <div className="runtime-timeline-labels"><span>Window start</span><span>Window end</span></div>
  </section>;
}

function ActivitySummary({window, entry, audit = entry.audit, process = entry.process, tcp = entry.tcp, confirmed = entry.api_permission_uses, denied = entry.api_denied_requests}) {
  const {configuration, observed_runs: runs} = entry.scheduling;
  const opportunities = configuration?.scheduled_opportunities || [];
  const cards = [
    ['Confirmed API uses', confirmed, denied ? `${denied} denied` : '', 'audit'],
    ['Job runs', runs.length, configuration?.opportunity_status === 'evaluated' ? `${opportunities.length} scheduled` : '', 'schedule'],
    ['Process observations', process.length, '', 'process'],
    ['TCP connections', tcp.length, '', 'tcp'],
  ];
  return <>
    <dl className="runtime-activity-counts">
      {cards.map(([title, count, context, kind]) => <div className="console-card" data-tone={kind} key={kind}>
        <dt>{title}</dt><dd><strong>{count}</strong>{context && <span>{context}</span>}</dd>
      </div>)}
    </dl>
    <ActivityTimeline window={window} audit={audit} process={process} tcp={tcp}/>
    <section className="runtime-findings" aria-labelledby="runtime-findings-title">
      <h3 id="runtime-findings-title">Workload evidence</h3>
      <div className="runtime-evidence-grid">
        <EvidenceDisclosure title="API requests" count={audit.length}><AuditList items={audit}/></EvidenceDisclosure>
        <EvidenceDisclosure title="Scheduling" count={runs.length}><ScheduleEvidence schedule={configuration} runs={runs}/></EvidenceDisclosure>
        <EvidenceDisclosure title="Processes" count={process.length}><FalcoList items={process} empty="No process observations in this window."/></EvidenceDisclosure>
        <EvidenceDisclosure title="TCP connections" count={tcp.length}><FalcoList items={tcp} empty="No TCP connections observed in this window."/></EvidenceDisclosure>
      </div>
    </section>
  </>;
}

function LinkedWorkload({report, target}) {
  const match = matchWorkload(report, target);
  const uncertainCount = match.uncertainAudit.length + match.uncertainFalco.length;
  return <>
    <div className="runtime-match" aria-label="Workload identity">
      {match.entry ? <strong>Workload UID matched.</strong> :
        !target.uid ? <strong className="warning-line">Workload UID unavailable.</strong> :
        match.candidates.length ? <strong className="warning-line">Workload UID did not match.</strong> :
        <strong>No matching workload in this window.</strong>}
      {target.uid && <code>{target.uid}</code>}
    </div>
    {match.entry && <ActivitySummary window={report.observation_window} entry={match.entry}
      audit={match.entry.workload.kind === 'CronJob' ? match.scheduled : match.nonScheduled}
      confirmed={match.confirmed} denied={match.denied} process={match.process} tcp={match.tcp}/>}
    {uncertainCount > 0 && <EvidenceDisclosure title="Uncertain attribution" count={uncertainCount}>
      {!!match.uncertainAudit.length && <AuditList items={match.uncertainAudit}/>}
      {!!match.uncertainFalco.length && <FalcoList items={match.uncertainFalco}/>}
    </EvidenceDisclosure>}
  </>;
}

const measures = [
  ['api_permission_uses', 'API permission uses'],
  ['api_denied_requests', 'Denied requests'],
  ['process_observations', 'Process alerts'],
  ['tcp_connect_observations', 'TCP connects'],
];

function WindowOptions({snapshots}) {
  return snapshots.map(({id, observation_window: window, audit_source}) => <option key={id} value={id}>
    {window.start_inclusive} → {window.end_exclusive} · {audit_source} · {id.slice(0, 8)}
  </option>);
}

function Comparison({route, snapshots}) {
  const [reference, setReference] = useState('');
  const [observed, setObserved] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');

  function change(setValue, value) {
    setValue(value);
    setResult(null);
    setError('');
  }

  async function compare(event) {
    event.preventDefault();
    setError('');
    setResult(null);
    setBusy(true);
    try {
      const query = new URLSearchParams({reference, observed});
      setResult(await requestJson(`${route}/deviations?${query}`));
    } catch (error) {
      setError(error.message);
    } finally {
      setBusy(false);
    }
  }

  if (snapshots.length < 2) return <p>Save two baselines to compare observation windows.</p>;
  return <div className="runtime-compare">
    <p>Use two equal-length, nonoverlapping windows from the same sources.</p>
    <form onSubmit={compare}>
      <label>Reference baseline<select name="reference" value={reference} onChange={e => change(setReference, e.target.value)} required disabled={busy}>
        <option value="">Select a baseline</option><WindowOptions snapshots={snapshots}/>
      </select></label>
      <label>Observed baseline<select name="observed" value={observed} onChange={e => change(setObserved, e.target.value)} required disabled={busy}>
        <option value="">Select a baseline</option><WindowOptions snapshots={snapshots}/>
      </select></label>
      <button className="btn-primary" disabled={busy || !reference || !observed}>Compare windows</button>
    </form>
    {busy && <p role="status">Comparing observation windows…</p>}
    {error && <p className="error" role="alert">{error}</p>}
    {result && <div className="runtime-deltas">
      <h3>Observed count changes</h3>
      {result.workloads.length ? <div className="pr-table-scroll"><table className="pr-table">
        <caption className="pr-visually-hidden">Workload evidence differences across saved baselines</caption>
        <thead><tr><th scope="col">Workload</th>{measures.map(([key, label]) => <th scope="col" key={key}>{label}</th>)}
          <th scope="col">Nominal slots without a retained run</th></tr></thead>
        <tbody>{result.workloads.map(row => <tr key={row.workload.uid}>
          <th scope="row">{row.workload.kind} · {row.workload.namespace}/{row.workload.name}<small>UID {row.workload.uid}</small></th>
          {measures.map(([key]) => <td key={key}>{row.count_deltas ? <span className="runtime-delta" data-direction={Math.sign(row.count_deltas[key])}>{signed(row.count_deltas[key])}</span> : 'Unavailable'}</td>)}
          <td>{row.nominal_slots_without_retained_run.length ? row.nominal_slots_without_retained_run.map(time => <time key={time} dateTime={time}>{time}</time>) : 'None recorded'}</td>
        </tr>)}</tbody>
      </table></div> : <p>No workloads in the observed baseline.</p>}
    </div>}
  </div>;
}

const signed = value => value > 0 ? `+${value}` : value;

export default function RuntimeBaseline({api, target, onReturn}) {
  const route = `${api}/api/baselines`;
  const [report, setReport] = useState(null);
  const [selection, setSelection] = useState('');
  const [browsed, setBrowsed] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [snapshots, setSnapshots] = useState(null);
  const [historyError, setHistoryError] = useState(null);
  const [reload, setReload] = useState(0);
  const linkedHeading = useRef(null);
  const replayInput = useRef(null);
  const materializeInput = useRef(null);

  useEffect(() => {
    if (target) linkedHeading.current?.focus();
  }, [target]);

  function load(data, id = '') {
    setReport(data);
    setBrowsed(id);
    setSelection(data?.workloads[0]?.workload.uid || '');
  }

  useEffect(() => {
    const controller = new AbortController();
    const options = {signal: controller.signal};
    setLoading(true);
    setError('');
    requestJson(`${route}/current`, options).then(load)
      .catch(err => {if (!controller.signal.aborted) setError(err.message);})
      .finally(() => {if (!controller.signal.aborted) setLoading(false);});
    return () => controller.abort();
  }, [route, reload]);

  useEffect(() => {
    const controller = new AbortController();
    setHistoryError(null);
    requestJson(`${route}/history`, {signal: controller.signal})
      .then(data => setSnapshots(data.baselines))
      .catch(err => {if (!controller.signal.aborted) setHistoryError(err);});
    return () => controller.abort();
  }, [route, reload]);

  async function upload(event, materialize) {
    const file = event.target.files?.[0];
    if (!file) return;
    event.target.value = '';
    setError('');
    setLoading(true);
    const body = new FormData();
    body.append(materialize ? 'snapshot' : 'file', file);
    try {
      load(await requestJson(materialize ? `${route}/materialize` : route, {method: 'POST', body}));
      setReload(value => value + 1);
    } catch (error) {
      setError(error.message);
    } finally {
      setLoading(false);
    }
  }

  async function browse(id) {
    setError('');
    setLoading(true);
    try {
      load(await requestJson(id ? `${route}/history/${encodeURIComponent(id)}` : `${route}/current`), id);
    } catch (error) {
      setError(error.message);
    } finally {
      setLoading(false);
    }
  }

  const selected = report?.workloads.find(row => row.workload.uid === selection);
  const disabled = historyError?.status === 503;
  return <div className="review-workbench runtime-baseline">
    <section className="console-card runtime-overview" aria-labelledby="runtime-overview-title">
      <div className="runtime-overview-heading">
        <h2 id="runtime-overview-title" ref={linkedHeading} tabIndex={target ? -1 : undefined}>
          {target ? `Runtime evidence for ${target.kind} ${target.namespace}/${target.name}` : 'Runtime overview'}
        </h2>
        <div className="runtime-overview-actions">
          {target && <button className="btn-outline" onClick={onReturn}>Return to {target.returnPage}</button>}
          <button type="button" className="btn-outline" disabled={loading} onClick={() => replayInput.current?.click()}>Import replay</button>
          {!disabled && <button type="button" className="btn-outline" disabled={loading}
            onClick={() => materializeInput.current?.click()}>Materialize live evidence</button>}
          <input ref={replayInput} hidden name="replay" type="file" accept=".json,application/json" onChange={event => upload(event, false)} disabled={loading}/>
          <input ref={materializeInput} hidden name="snapshot" type="file" accept=".json,application/json" onChange={event => upload(event, true)} disabled={loading || disabled}/>
        </div>
      </div>
      {report && <div className="runtime-window">
        <div><span>Observation window</span><ObservationWindow window={report.observation_window}/></div>
        <Status>{browsed ? 'Saved snapshot' : 'Current baseline'}</Status>
      </div>}
      {report && !target && report.workloads.length > 0 && <label className="runtime-workload-picker">Workload
        <select name="workload" value={selection} onChange={event => setSelection(event.target.value)}>
          {report.workloads.map(({workload}) => <option value={workload.uid} key={workload.uid}>
            {workload.kind} · {workload.namespace}/{workload.name}
          </option>)}
        </select>
      </label>}
      {loading && <p role="status">Loading baseline…</p>}
      {error && <p className="error" role="alert">{error}</p>}
      {!report && !loading && <p>No baseline loaded.</p>}
      {report && !target && report.workloads.length === 0 && <p>No workload evidence in this window.</p>}
    </section>
    {target && report && <LinkedWorkload report={report} target={target}/>}
    {!target && selected && <ActivitySummary window={report.observation_window} entry={selected}/>}
    <section className="console-card pr-inspector" aria-labelledby="history-heading">
      <header><h2 id="history-heading">Baseline history</h2></header>
      <Tabs.Root defaultValue="snapshots">
        <Tabs.List className="pr-tabs" aria-label="Baseline history views">
          <Tabs.Trigger value="snapshots">Snapshots</Tabs.Trigger>
          <Tabs.Trigger value="comparison">Compare windows</Tabs.Trigger>
        </Tabs.List>
        {!disabled && historyError && <div className="pr-tab-content"><p role="alert" className="error">{historyError.message}</p>
          <button className="btn-outline" onClick={() => setReload(value => value + 1)}>Reload baselines</button></div>}
        <Tabs.Content value="snapshots" className="pr-tab-content">
          {disabled ? <p>Saved history requires persistent evidence storage.</p>
            : snapshots === null ? (!historyError && <p role="status">Loading saved snapshots…</p>)
            : !snapshots.length ? <p>No retained snapshots.</p>
            : <><label>View baseline<select name="history" value={browsed} disabled={loading} onChange={event => browse(event.target.value)}>
              <option value="">Current baseline used by reviews</option><WindowOptions snapshots={snapshots}/>
            </select></label></>}
        </Tabs.Content>
        <Tabs.Content value="comparison" className="pr-tab-content">
          {disabled ? <p>Window comparisons require persistent evidence storage.</p>
            : snapshots !== null && <Comparison route={route} snapshots={snapshots}/>}
        </Tabs.Content>
      </Tabs.Root>
    </section>
  </div>;
}
