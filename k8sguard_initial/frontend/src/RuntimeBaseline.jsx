import React, {useEffect, useState} from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import {ObservationWindow, Status, requestJson, words} from './ReviewUI.jsx';
import './runtime-baseline.scss';

function EvidenceList({items, empty, render}) {
  return items.length ? <ul className="baseline-evidence">{items.map(render)}</ul> : <p>{empty}</p>;
}

function Attribution({value}) {
  return <span className="baseline-detail">{value.status} · {value.reason.replaceAll('_', ' ')}</span>;
}

function AuditItem({row}) {
  const {event, attribution, counts_as_permission_use: counted} = row;
  return <li>
    <strong>{[event.verb, event.resource, event.subresource, event.name].filter(Boolean).join(' / ') || 'API request'}</strong>
    <span>{event.outcome}{event.status_code ? ` · HTTP ${event.status_code}` : ''}{counted ? ' · counted as permission use' : ''}</span>
    <small>{event.username || 'Identity unavailable'} · {event.timestamp}</small>
    <Attribution value={attribution}/>
  </li>;
}

function FalcoItem({event}) {
  const endpoint = [event.destination_ip, event.destination_port].filter(Boolean).join(':');
  return <li>
    <strong>{event.type === 'process_exec' ? event.process_name || 'Process name unavailable' : endpoint || 'Destination unavailable'}</strong>
    <span>{event.type === 'process_exec' ? event.syscall || 'Process execution' : `TCP connect · ${event.result || 'result unavailable'}`}</span>
    <small>{event.timestamp}{event.container_id ? ` · container ${event.container_id}` : ''}</small>
    <Attribution value={event.attribution}/>
    {!!event.missing_fields.length && <span className="warning-line">Missing fields · {event.missing_fields.join(', ')}</span>}
  </li>;
}

function WorkloadEvidence({entry}) {
  const schedule = entry.scheduling.configuration;
  const opportunities = schedule?.scheduled_opportunities || [];
  const runs = entry.scheduling.observed_runs;
  return <div className="baseline-workload">
    <div>
      <h2>{entry.workload.name}</h2>
      <p>{entry.workload.kind} · {entry.workload.namespace} · UID <code>{entry.workload.uid}</code></p>
      {entry.service_accounts.map(account => <div key={account}><code>{account}</code></div>)}
    </div>
    <dl className="baseline-counts">
      <div><dt>API permission uses</dt><dd data-count="audit">{entry.api_permission_uses}</dd></div>
      <div><dt>Scheduled opportunities</dt><dd data-count="opportunities">{schedule?.opportunity_status === 'evaluated' ? opportunities.length : '—'}</dd></div>
      <div><dt>Observed Job runs</dt><dd data-count="runs">{runs.length}</dd></div>
      <div><dt>Process observations</dt><dd data-count="process">{entry.process_observations}</dd></div>
      <div><dt>TCP connect observations</dt><dd data-count="tcp">{entry.tcp_connect_observations}</dd></div>
    </dl>
    <div className="baseline-sections">
      <section className="console-card"><h3>API audit</h3>
        <EvidenceList items={entry.audit} empty="No attributed API requests in this window."
          render={row => <AuditItem key={row.event.audit_id + row.event.stage} row={row}/>}/>
      </section>
      <section className="console-card"><h3>Scheduling</h3>
        {schedule && <p><code>{schedule.schedule}</code> · {schedule.time_zone || 'Time zone unavailable'}{schedule.suspended_at_capture ? ' · suspended at capture' : ''}</p>}
        {schedule && schedule.opportunity_status !== 'evaluated' && <p className="warning-line">{schedule.opportunity_status.replaceAll('_', ' ')}</p>}
        <EvidenceList items={opportunities} empty="No scheduled opportunities recorded."
          render={slot => <li key={slot.time}><strong>{slot.time}</strong><span>{slot.run_observed ? 'Matching run observed' : 'No matching run observed'}</span></li>}/>
        <EvidenceList items={runs} empty="No retained Job start in this window."
          render={run => <li key={run.job.uid}><strong>{run.job.name}</strong><span>Started {run.started_at}</span></li>}/>
      </section>
      <section className="console-card"><h3>Processes</h3>
        <EvidenceList items={entry.process} empty="No attributed process alerts in this window."
          render={(event, i) => <FalcoItem key={i} event={event}/>}/>
      </section>
      <section className="console-card"><h3>TCP connections</h3>
        <EvidenceList items={entry.tcp} empty="No attributed TCP alerts in this window."
          render={(event, i) => <FalcoItem key={i} event={event}/>}/>
      </section>
    </div>
  </div>;
}

const measures = [
  ['api_permission_uses', 'API permission uses'],
  ['api_denied_requests', 'Denied requests'],
  ['process_observations', 'Process alerts'],
  ['tcp_connect_observations', 'TCP connects'],
];

const coverageTerms = {
  status: 'Input status', ingestion_status: 'Ingestion', last_poll: 'Last poll', cluster_capture_completeness: 'Capture completeness',
  capture_gaps: 'Capture gaps', retention_gap: 'Retention gap', expired_on_arrival: 'Expired on arrival',
  poll_before_window_end: 'Poll before window end', rejected_input_records: 'Rejected records',
  conflicting_event_stages: 'Conflicting stages', uncertain_attribution: 'Uncertain attribution',
  missing_permission_fields: 'Incomplete permission records', unknown_outcomes: 'Unknown outcomes',
  malformed_records: 'Malformed records', unsupported_records: 'Unsupported records', incomplete_events: 'Incomplete alerts',
};

function SourceHealth({title, source, coverage}) {
  const unavailable = coverage.ingestion_status && coverage.ingestion_status !== 'reading';
  const incomplete = ['capture_gaps', 'retention_gap', 'expired_on_arrival', 'poll_before_window_end',
    'rejected_input_records', 'conflicting_event_stages', 'missing_permission_fields', 'unknown_outcomes',
    'malformed_records', 'uncertain_attribution', 'incomplete_events'].some(key => coverage[key] > 0);
  const health = unavailable ? words(coverage.ingestion_status) : incomplete ? 'Evidence gaps'
    : coverage.ingestion_status === 'reading' ? 'Reading' : 'Replay input';
  return <section className="runtime-source-health">
    <div className="pr-inspector-title"><h3>{title}</h3><Status tone={unavailable || incomplete ? 'defer' : 'neutral'}>{health}</Status></div>
    {source && <p><code>{source}</code></p>}
    <dl className="pr-evidence">{Object.entries(coverageTerms).filter(([key]) => coverage[key] !== undefined).map(([key, label]) =>
      <div key={key}><dt>{label}</dt><dd>{typeof coverage[key] === 'number' ? coverage[key] : words(coverage[key])}</dd></div>)}</dl>
  </section>;
}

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
    <p>Choose an earlier reference and a later observation of equal duration from the same sources. The windows must not overlap.</p>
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
      <h3>Observed count changes</h3><p>{result.interpretation}</p>
      {result.workloads.length ? <div className="pr-table-scroll"><table className="pr-table">
        <caption className="pr-visually-hidden">Workload evidence differences across saved baselines</caption>
        <thead><tr><th scope="col">Workload</th>{measures.map(([key, label]) => <th scope="col" key={key}>{label}</th>)}
          <th scope="col">Nominal slots without a retained run</th></tr></thead>
        <tbody>{result.workloads.map(row => <tr key={row.workload.uid}>
          <th scope="row">{row.workload.kind} · {row.workload.namespace}/{row.workload.name}<small>UID {row.workload.uid}</small></th>
          {measures.map(([key]) => <td key={key}>{row.count_deltas ? signed(row.count_deltas[key]) : 'Unavailable'}</td>)}
          <td>{row.nominal_slots_without_retained_run.length ? row.nominal_slots_without_retained_run.map(time => <time key={time} dateTime={time}>{time}</time>) : 'None recorded'}</td>
        </tr>)}</tbody>
      </table></div> : <p>No workloads in the observed baseline.</p>}
      <details><summary>Compare source health</summary>
        <div className="runtime-health-grid">
          <SourceHealth title="Reference audit" coverage={result.reference_coverage.audit}/>
          <SourceHealth title="Observed audit" coverage={result.observed_coverage.audit}/>
          <SourceHealth title="Reference Falco" coverage={result.reference_coverage.falco}/>
          <SourceHealth title="Observed Falco" coverage={result.observed_coverage.falco}/>
        </div>
      </details>
    </div>}
  </div>;
}

const signed = value => value > 0 ? `+${value}` : value;

export default function RuntimeBaseline({api}) {
  const route = `${api}/api/baselines`;
  const [report, setReport] = useState(null);
  const [selection, setSelection] = useState('');
  const [browsed, setBrowsed] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [snapshots, setSnapshots] = useState(null);
  const [historyError, setHistoryError] = useState(null);
  const [reload, setReload] = useState(0);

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
    <section className="console-card pr-inputs" aria-labelledby="baseline-inputs">
      <h2 id="baseline-inputs">Baseline inputs</h2>
      <div className="runtime-input-grid">
        <label>Import replay report<input name="replay" type="file" accept=".json,application/json" onChange={uploadEvent => upload(uploadEvent, false)} disabled={loading}/></label>
        <label>Materialize live evidence<input name="snapshot" type="file" accept=".json,application/json" onChange={uploadEvent => upload(uploadEvent, true)} disabled={loading || disabled}/></label>
      </div>
      {disabled && <p className="pr-muted">Persistent evidence storage is disabled. Replay import is available for this session.</p>}
      {loading && <p role="status">Loading runtime baseline…</p>}
      {error && <p className="error" role="alert">{error}</p>}
      {!report && !loading && <p>No baseline loaded. Import a replay report or materialize a live snapshot.</p>}
    </section>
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
            </select></label><p>Viewing a retained snapshot leaves the current baseline used by reviews unchanged.</p></>}
        </Tabs.Content>
        <Tabs.Content value="comparison" className="pr-tab-content">
          {disabled ? <p>Window comparisons require persistent evidence storage.</p>
            : snapshots !== null && <Comparison route={route} snapshots={snapshots}/>}
        </Tabs.Content>
      </Tabs.Root>
    </section>
    {report && <section className="console-card pr-inputs">
      <div className="pr-inspector-title"><h2>Baseline evidence</h2><Status>{browsed ? 'Retained snapshot' : 'Current baseline'}</Status></div>
      <dl className="baseline-source">
        <div><dt>Observation window</dt><dd><ObservationWindow window={report.observation_window}/></dd></div>
        <div><dt>Metadata snapshot</dt><dd>{report.snapshot_captured_at} · {words(report.snapshot_coverage)}</dd></div>
      </dl>
      {report.workloads.length ? <label>Workload
        <select name="workload" value={selection} onChange={event => setSelection(event.target.value)}>
          {report.workloads.map(({workload}) => <option value={workload.uid} key={workload.uid}>{workload.kind} · {workload.namespace}/{workload.name}</option>)}
        </select>
      </label> : <p>No workload evidence in this report.</p>}
    </section>}
    {selected && <WorkloadEvidence entry={selected}/>}
    {report && <section className="console-card pr-inputs">
      <h2>Source health and attribution</h2>
      <div className="runtime-health-grid">
        <SourceHealth title="Kubernetes audit" source={report.audit_source} coverage={report.audit_coverage}/>
        <SourceHealth title="Falco" source={report.falco_source} coverage={report.falco_coverage}/>
      </div>
      <ul>{report.coverage_limits.map(limit => <li key={limit}>{limit}</li>)}</ul>
      <h3>Unattributed API requests</h3>
      <EvidenceList items={report.unattributed_audit} empty="No unattributed API requests in this report."
        render={row => <AuditItem key={row.event.audit_id + row.event.stage} row={row}/>}/>
      <h3>Unattributed Falco alerts</h3>
      <EvidenceList items={report.unattributed_falco} empty="No unattributed Falco alerts in this report."
        render={(event, i) => <FalcoItem key={i} event={event}/>}/>
    </section>}
  </div>;
}
