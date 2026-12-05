import React, {useEffect, useState} from 'react';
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
      <div><dt>Scheduled opportunities</dt><dd data-count="opportunities">{schedule && schedule.opportunity_status !== 'evaluated' ? '—' : opportunities.length}</dd></div>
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

export default function RuntimeBaseline({api}) {
  const [report, setReport] = useState(null);
  const [selection, setSelection] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  function load(data) {
    setReport(data);
    setSelection(data?.workloads[0]?.workload.uid || '');
  }

  useEffect(() => {
    const controller = new AbortController();
    fetch(`${api}/api/baselines/current`, {signal: controller.signal})
      .then(response => {
        if (!response.ok) throw Error('Could not load the current baseline.');
        return response.json();
      })
      .then(load)
      .catch(() => {
        if (!controller.signal.aborted) setError('Could not load the current baseline.');
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [api]);

  async function importReport(event) {
    const file = event.target.files?.[0];
    if (!file) return;
    event.target.value = '';
    setError('');
    setLoading(true);
    try {
      const form = new FormData();
      form.append('file', file);
      const response = await fetch(`${api}/api/baselines`, {method: 'POST', body: form});
      const data = await response.json();
      if (!response.ok) throw Error(typeof data.detail === 'string' ? data.detail : 'Could not import the baseline.');
      load(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  const selected = report?.workloads.find(row => row.workload.uid === selection);
  return <div className="runtime-baseline">
    <section className="console-card">
      <div className="baseline-controls">
        <label className="file-trigger">
          Import replay report
          <input type="file" accept=".json,application/json" onChange={importReport} disabled={loading}/>
        </label>
        {!!report?.workloads.length && <label>Workload
          <select value={selection} onChange={event => setSelection(event.target.value)}>
            {report.workloads.map(({workload}) => <option value={workload.uid} key={workload.uid}>
              {workload.kind} · {workload.namespace}/{workload.name}
            </option>)}
          </select>
        </label>}
      </div>
      {loading && <p role="status">Loading runtime baseline…</p>}
      {error && <p className="error" role="alert">{error}</p>}
      {!report && !loading && <p>No baseline loaded. Import a normalized JSON report from Falco replay.</p>}
      {report && <dl className="baseline-source">
        <div><dt>API audit source</dt><dd>{report.audit_source}</dd></div>
        <div><dt>Falco source</dt><dd>{report.falco_source}</dd></div>
        <div><dt>Observation window</dt><dd>{report.observation_window.start_inclusive} to {report.observation_window.end_exclusive}</dd></div>
        <div><dt>Metadata snapshot</dt><dd>{report.snapshot_captured_at} · {report.snapshot_coverage.replaceAll('_', ' ')}</dd></div>
      </dl>}
    </section>
    {selected && <WorkloadEvidence entry={selected}/>}
    {report && !selected && <p>No workload evidence in this report.</p>}
    {report && <section className="console-card">
      <h2>Coverage and attribution</h2>
      <ul>{report.coverage_limits.map(limit => <li key={limit}>{limit}</li>)}</ul>
      <dl className="baseline-source">
        <div><dt>Rejected audit records</dt><dd>{report.audit_coverage.rejected_input_records ?? 'Unknown'}</dd></div>
        <div><dt>Conflicting audit stages</dt><dd>{report.audit_coverage.conflicting_event_stages ?? 'Unknown'}</dd></div>
        <div><dt>Audit events with missing permission fields</dt><dd>{report.audit_coverage.missing_permission_fields ?? 'Unknown'}</dd></div>
        <div><dt>Malformed Falco records</dt><dd>{report.falco_coverage.malformed_records ?? 'Unknown'}</dd></div>
        <div><dt>Unsupported Falco records</dt><dd>{report.falco_coverage.unsupported_records ?? 'Unknown'}</dd></div>
        <div><dt>Incomplete Falco alerts</dt><dd>{report.falco_coverage.incomplete_events ?? 'Unknown'}</dd></div>
      </dl>
      <h3>Unattributed API requests</h3>
      <EvidenceList items={report.unattributed_audit} empty="No unattributed API requests in this report."
        render={row => <AuditItem key={row.event.audit_id + row.event.stage} row={row}/>}/>
      <h3>Unattributed Falco alerts</h3>
      <EvidenceList items={report.unattributed_falco} empty="No unattributed Falco alerts in this report."
        render={(event, i) => <FalcoItem key={i} event={event}/>}/>
    </section>}
  </div>;
}
