import React, {useEffect, useState} from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import './policy-review.scss';

const decisions = {propose_removal: 'Propose removal', defer: 'Defer', retain: 'Retain'};
const filters = [['all', 'All'], ['propose_removal', 'Propose'], ['defer', 'Defer'], ['retain', 'Retain']];
const confidence = {observed_use: 'Observed use', sufficient_for_review: 'Sufficient for review', insufficient: 'Insufficient'};
const explanations = {
  matching_read_observed: 'A matching API read was observed in the window.',
  in_scope_audit_and_scheduled_activity_without_matching_read: 'The declared audit scope covered the read and the scheduled work was observed. The window contains no matching read.',
  scheduled_work_outside_window: 'The CronJob had no scheduled opportunity during this observation window.',
  no_confirmed_workload_api_activity: 'The window contains no confirmed API activity for this workload.',
  named_read_coverage_unconfirmed: 'Audit coverage for this exact read is unconfirmed.',
  audit_coverage_gaps: 'The audit input has missing or incomplete evidence.',
  live_audit_ingestion_incomplete: 'The collector reported incomplete delivery for this window.',
  workload_snapshot_coverage_unconfirmed: 'The workload snapshot does not confirm coverage of this window.',
  workload_attribution_ambiguous_or_missing: 'Workload attribution is missing or ambiguous.',
  static_workload_missing_or_shared: 'The static workload is missing or uses a shared identity.',
  static_references_unresolved: 'The snapshot has unresolved resource references.',
  schedule_coverage_unconfirmed: 'Schedule coverage is unconfirmed.',
  scheduled_runs_not_all_observed: 'The snapshot did not show all scheduled runs.',
  matching_denied_attempt_observed: 'A matching denied request was observed.',
  unsupported_grant_shape: 'This grant is outside the supported removal scope.',
  shared_or_overlapping_grant_or_unverified_diff: 'A shared or overlapping grant, or an unverified diff, prevents a proposal.',
};
const coverageWarnings = {
  capture_gaps: 'Capture gaps',
  retention_gap: 'Retention gap',
  expired_on_arrival: 'Events expired on arrival',
  poll_before_window_end: 'Last poll preceded window end',
  rejected_input_records: 'Rejected records',
  conflicting_event_stages: 'Conflicting event stages',
  uncertain_attribution: 'Uncertain attribution',
  unknown_outcomes: 'Unknown outcomes',
  missing_permission_fields: 'Incomplete permission records',
};
const words = value => value?.replaceAll('_', ' ') || 'Unknown';
const displayName = grant => grant.resource_names.join(', ') || grant.resource;
const requestMessage = error => error instanceof TypeError ? 'Could not reach the Policy Review API.' : error.message;

async function readResponse(response) {
  const data = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new Error(typeof data?.detail === 'string' ? data.detail : `Policy Review request failed (HTTP ${response.status}).`);
  }
  if (data === undefined) throw new Error('The API returned an unreadable Policy Review response.');
  return data;
}

function Status({tone = 'neutral', children}) {
  return <span className="pr-status" data-tone={tone}>{children}</span>;
}

function ObservationWindow({window}) {
  const stamp = value => value.replace('T', ' ').replace(/(?:Z|\+00:00)$/, ' UTC');
  return <span className="pr-window">
    <time dateTime={window.start_inclusive}>{stamp(window.start_inclusive)}</time>
    <span aria-hidden="true">→</span><span className="pr-visually-hidden">to</span>
    <time dateTime={window.end_exclusive}>{stamp(window.end_exclusive)}</time>
  </span>;
}

function Evidence({row, review}) {
  const {evidence, confidence_signals: signals} = row;
  const audit = review.audit_input_coverage ?? {};
  const warnings = Object.entries(coverageWarnings).filter(([key]) => audit[key] > 0);
  const unavailable = audit.ingestion_status && audit.ingestion_status !== 'reading';
  return <>
    <section>
      <h3>Decision rationale</h3>
      <ul className="pr-reasons">
        {row.reasons.map(reason => <li key={reason}>{explanations[reason] || words(reason)}</li>)}
      </ul>
    </section>
    <section>
      <h3>Observation window</h3>
      <ObservationWindow window={review.observation_window}/>
      <dl className="pr-evidence">
        <div><dt>Audit source</dt><dd><code>{review.audit_source}</code></dd></div>
        <div><dt>Named read coverage</dt><dd>{evidence.coverage === 'declared_for_exact_scope' ? 'Declared for this scope' : 'Unconfirmed'}</dd></div>
        <div><dt>Matching API reads</dt><dd>{evidence.observed_use_ids.length}</dd></div>
        <div><dt>Matching denied attempts</dt><dd>{evidence.denied_request_ids.length}</dd></div>
        {signals?.schedule_coverage && <div><dt>Scheduled runs observed</dt><dd>{signals.schedule_coverage.slots_with_retained_run} of {signals.schedule_coverage.nominal_slots} slots</dd></div>}
        {signals?.permission_coverage && <div><dt>Modeled grants exercised</dt><dd>{signals.permission_coverage.exercised_grants} of {signals.permission_coverage.modeled_grants}</dd></div>}
      </dl>
      {evidence.coverage_basis && <p>{evidence.coverage_basis}</p>}
      {(warnings.length > 0 || unavailable || evidence.ambiguous_audit_ids?.length > 0 || evidence.incomplete_audit_ids?.length > 0) &&
        <div className="pr-notice">
          <strong>Evidence gaps</strong>
          <ul className="pr-reasons">
            {unavailable && <li>Audit ingestion {words(audit.ingestion_status)}.</li>}
            {warnings.map(([key, label]) => <li key={key}>{label} ({audit[key]})</li>)}
            {evidence.ambiguous_audit_ids?.length > 0 && <li>Ambiguous audit events ({evidence.ambiguous_audit_ids.length})</li>}
            {evidence.incomplete_audit_ids?.length > 0 && <li>Incomplete events for this grant ({evidence.incomplete_audit_ids.length})</li>}
          </ul>
        </div>}
      {audit.cluster_capture_completeness === 'unknown' && <p className="pr-muted">Cluster capture completeness is unknown.</p>}
    </section>
  </>;
}

function Diff({proposal}) {
  if (!proposal) return <p>No policy change is proposed for this grant.</p>;
  return <section>
    <h3>Proposed RBAC diff</h3>
    <p className="pr-muted"><code>{proposal.role}</code></p>
    <pre className="pr-diff" tabIndex={0} aria-label="Unified RBAC diff"><code>
      {proposal.unified_diff.trimEnd().split('\n').map((line, index) => {
        const kind = line.startsWith('---') || line.startsWith('+++') || line.startsWith('@@') ? 'context'
          : line.startsWith('-') ? 'removed' : line.startsWith('+') ? 'added' : 'unchanged';
        return <span key={index} data-diff={kind}>{line}{'\n'}</span>;
      })}
    </code></pre>
  </section>;
}

function Validation({proposal, outcome, checking, disabled, onValidate}) {
  const verdict = {accepted: 'Accepted', rejected: 'Rejected', unavailable: 'Unavailable'};
  const tone = {accepted: 'retain', rejected: 'failure', unavailable: 'defer'};
  return <ol className="pr-validation">
    <li>
      <h3>Offline reanalysis</h3>
      {proposal?.validation ? <>
        <Status tone="retain">Modeled</Status>
        <p>Removed one modeled grant. Preserved {proposal.validation.other_modeled_grants_preserved} other modeled grants.</p>
      </> : <p>No proposed change to reanalyze.</p>}
    </li>
    <li>
      <h3>Server-side admission</h3>
      {proposal ? <>
        <div className="pr-admission" role="status">
          <Status tone={tone[outcome?.status]}>{checking ? 'Checking…' : verdict[outcome?.status] ?? 'Pending'}</Status>
          {outcome?.operation && !checking && <span>dry-run {outcome.operation}</span>}
          {outcome?.detail && !checking && <p>{outcome.detail}</p>}
        </div>
        <button type="button" className="btn-outline" disabled={disabled} onClick={onValidate}>Validate in kind lab</button>
      </> : <p>No proposed change to send for dry-run admission.</p>}
    </li>
    <li>
      <h3>Live verification</h3>
      <Status>Not available in this review</Status>
      <p>Workload access results are recorded separately after an approved lab apply or rollback.</p>
    </li>
  </ol>;
}

function Inspector({row, review, outcome, checking, disabled, onValidate}) {
  const {grant, proposal} = row;
  return <aside className="console-card pr-inspector" id="policy-inspector" aria-labelledby="policy-grant-heading">
    <header>
      <div className="pr-inspector-title">
        <h2 id="policy-grant-heading">{displayName(grant)}</h2>
        <Status tone={row.decision}>{decisions[row.decision]}</Status>
      </div>
      <p className="pr-muted"><code>{grant.role}</code> through <code>{grant.binding}</code></p>
      <dl className="pr-assessment">
        <div><dt>Risk of retaining</dt><dd>{words(row.risk_of_retaining.level)}</dd></div>
        <div><dt>Change confidence</dt><dd>{confidence[row.change_confidence] || words(row.change_confidence)}</dd></div>
      </dl>
      <p className="pr-risk-reason">{row.risk_of_retaining.reason}</p>
    </header>
    <Tabs.Root defaultValue="evidence">
      <Tabs.List className="pr-tabs" aria-label="Recommendation details">
        <Tabs.Trigger value="evidence">Evidence</Tabs.Trigger>
        <Tabs.Trigger value="diff">Proposed diff</Tabs.Trigger>
        <Tabs.Trigger value="validation">Validation</Tabs.Trigger>
      </Tabs.List>
      <Tabs.Content value="evidence" className="pr-tab-content"><Evidence row={row} review={review}/></Tabs.Content>
      <Tabs.Content value="diff" className="pr-tab-content"><Diff proposal={proposal}/></Tabs.Content>
      <Tabs.Content value="validation" className="pr-tab-content">
        <Validation proposal={proposal} outcome={outcome} checking={checking} disabled={disabled} onValidate={onValidate}/>
      </Tabs.Content>
    </Tabs.Root>
  </aside>;
}

function Queue({rows, selected, onSelect, filter, onFilter}) {
  const counts = rows.reduce((result, row) => {
    result[row.decision] = (result[row.decision] ?? 0) + 1;
    return result;
  }, {});
  const visible = filter === 'all' ? rows : rows.filter(row => row.decision === filter);
  return <section className="console-card pr-queue" aria-labelledby="policy-queue-heading">
    <header className="pr-queue-header">
      <h2 id="policy-queue-heading">Recommendations</h2>
      <div className="pr-filters" role="group" aria-label="Filter recommendations by decision">
        {filters.map(([value, label]) => <button type="button" key={value} aria-pressed={filter === value}
          onClick={() => onFilter(value)}>{label}<span>{value === 'all' ? rows.length : counts[value] ?? 0}</span></button>)}
      </div>
    </header>
    {visible.length ? <div className="pr-table-scroll">
      <table className="pr-table">
        <caption className="pr-visually-hidden">RBAC recommendation queue</caption>
        <thead><tr><th scope="col">Grant</th><th scope="col">Decision</th><th scope="col">Risk</th><th scope="col">Confidence</th></tr></thead>
        <tbody>{visible.map(row => <tr key={row.grant.grant_id} data-decision={row.decision}
          data-selected={selected === row.grant.grant_id}>
          <th scope="row">
            <button type="button" className="pr-grant" aria-controls="policy-inspector"
              aria-pressed={selected === row.grant.grant_id} onClick={() => onSelect(row.grant.grant_id)}>
              {displayName(row.grant)}
            </button>
            <small>{row.grant.verb} {row.grant.resource} · {row.grant.scope}</small>
            <small>{row.grant.subject}</small>
          </th>
          <td><Status tone={row.decision}>{decisions[row.decision] || words(row.decision)}</Status></td>
          <td>{words(row.risk_of_retaining.level)}</td>
          <td>{confidence[row.change_confidence] || words(row.change_confidence)}</td>
        </tr>)}</tbody>
      </table>
    </div> : <p className="pr-empty" role="status">{rows.length ? 'No recommendations match this filter.' : 'No modeled grants in this snapshot.'}</p>}
  </section>;
}

export default function PolicyReview({api, onOpenBaseline}) {
  const [review, setReview] = useState(null);
  const [phase, setPhase] = useState('loading');
  const [loadAttempt, setLoadAttempt] = useState(0);
  const [error, setError] = useState('');
  const [admission, setAdmission] = useState({});
  const [validating, setValidating] = useState(null);
  const [filter, setFilter] = useState('all');
  const [selectedId, setSelectedId] = useState(null);

  useEffect(() => {
    const controller = new AbortController();
    fetch(`${api}/api/policy-reviews/current`, {signal: controller.signal})
      .then(readResponse)
      .then(result => {if (!controller.signal.aborted) setReview(result);})
      .catch(err => {if (!controller.signal.aborted) setError(requestMessage(err));})
      .finally(() => {if (!controller.signal.aborted) setPhase('idle');});
    return () => controller.abort();
  }, [api, loadAttempt]);

  const rows = review?.recommendations ?? [];
  const visible = filter === 'all' ? rows : rows.filter(row => row.decision === filter);
  const selected = visible.find(row => row.grant.grant_id === selectedId)
    ?? visible.find(row => row.decision === 'propose_removal') ?? visible[0];
  const grantId = selected?.grant.grant_id;

  async function generate(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    if (!form.get('coverage')?.size) form.delete('coverage');
    setPhase('generating');
    setError('');
    try {
      const response = await fetch(`${api}/api/policy-reviews`, {method: 'POST', body: form});
      setReview(await readResponse(response));
      setAdmission({});
      setSelectedId(null);
      setFilter('all');
    } catch (err) {
      setError(requestMessage(err));
    } finally {
      setPhase('idle');
    }
  }

  async function validate() {
    const key = `${review.review_id}/grants/${grantId}`;
    setValidating(grantId);
    try {
      const response = await fetch(`${api}/api/policy-reviews/${key}/admission`, {method: 'POST'});
      const outcome = await readResponse(response);
      setAdmission(previous => ({...previous, [grantId]: outcome}));
    } catch (err) {
      setAdmission(previous => ({...previous, [grantId]: {status: 'unavailable', detail: requestMessage(err)}}));
    } finally {
      setValidating(null);
    }
  }

  const busy = phase !== 'idle';
  return <div className="policy-review">
    <section className="console-card pr-inputs" aria-labelledby="policy-input-heading" aria-busy={busy}>
      <div className="pr-input-heading">
        <h2 id="policy-input-heading">Review inputs</h2>
        {onOpenBaseline && <button type="button" className="text-link" onClick={onOpenBaseline}>Open Runtime Baseline →</button>}
      </div>
      <form onSubmit={generate}>
        <label>RBAC manifests <input name="manifests" type="file" accept=".yaml,.yml,.json" required disabled={busy}/></label>
        <label>Audit coverage <span className="pr-muted">optional</span><input name="coverage" type="file" accept=".json" disabled={busy}/></label>
        <button className="btn-primary" disabled={busy || validating !== null}>Generate review</button>
      </form>
      {review && <div className="pr-review-meta"><strong>Review window</strong><ObservationWindow window={review.observation_window}/></div>}
    </section>
    {busy && <p className="pr-feedback" role="status">{phase === 'loading' ? 'Loading policy review…' : 'Generating policy review…'}</p>}
    {error && <div className="pr-feedback error" role="alert">
      <span>{error}</span>
      {!review && <button type="button" className="btn-outline" onClick={() => {
        setError('');
        setPhase('loading');
        setLoadAttempt(value => value + 1);
      }}>Reload review</button>}
    </div>}
    {!busy && !review && !error && <section className="console-card pr-empty">
      <h2>No policy review loaded</h2>
      <p>Import a report in Runtime Baseline, then choose the RBAC files to generate a review.</p>
    </section>}
    {review && <div className="pr-review-grid">
      <Queue rows={rows} selected={grantId} filter={filter} onFilter={setFilter} onSelect={setSelectedId}/>
      {selected && <Inspector key={`${review.review_id}/${grantId}`} row={selected} review={review} outcome={admission[grantId]}
        checking={validating === grantId} disabled={busy || validating !== null} onValidate={validate}/>}
    </div>}
  </div>;
}
