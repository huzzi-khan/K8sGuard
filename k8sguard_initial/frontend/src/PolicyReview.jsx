import React, {useEffect, useState} from 'react';

const decisions = {retain: 'Retain', propose_removal: 'Propose removal', defer: 'Defer'};
const explanations = {
  matching_read_observed: 'A matching API read was observed in the window.',
  in_scope_audit_and_scheduled_activity_without_matching_read: 'The declared audit scope covered the read and the scheduled work was observed. The window contains no matching read.',
  scheduled_work_outside_window: 'The CronJob had no scheduled opportunity during this observation window.',
  no_confirmed_workload_api_activity: 'The window contains no confirmed API activity for this workload.',
  named_read_coverage_unconfirmed: 'Audit coverage for this exact read is unconfirmed.',
  audit_coverage_gaps: 'The audit input has missing or incomplete evidence.',
  workload_attribution_ambiguous_or_missing: 'Workload attribution is missing or ambiguous.',
  schedule_coverage_unconfirmed: 'Schedule coverage is unconfirmed.',
  scheduled_runs_not_all_observed: 'The snapshot did not show all scheduled runs.',
};
const words = value => value.replaceAll('_', ' ');

async function readResponse(response) {
  const data = await response.json();
  if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'Policy review request failed.');
  return data;
}

function ReviewCard({row, admission, validating, canValidate, onValidate}) {
  const {grant, decision, reasons, proposal} = row;
  return <article className="console-card" data-decision={decision}>
    <h2>{grant.resource_names.join(', ') || grant.resource}</h2>
    <p><strong>{decisions[decision]}</strong> · {grant.verb} {grant.resource} · {grant.scope}</p>
    <p><code>{grant.subject}</code> through <code>{grant.binding}</code></p>
    <dl className="baseline-source">
      <div><dt>Risk of retaining</dt><dd>{words(row.risk_of_retaining.level)}</dd></div>
      <div><dt>Change confidence</dt><dd>{words(row.change_confidence)}</dd></div>
      <div><dt>Named read coverage</dt><dd>{words(row.evidence.coverage)}</dd></div>
    </dl>
    <p>{row.risk_of_retaining.reason}</p>
    <ul>{reasons.map(reason => <li key={reason}>{explanations[reason] || words(reason)}</li>)}</ul>
    {proposal && <>
      <h3>Proposed RBAC diff</h3>
      <pre style={{overflowX: 'auto'}}>{proposal.unified_diff}</pre>
      <h3>Offline reanalysis</h3>
      <p>Removed one modeled grant. Preserved {proposal.validation.other_modeled_grants_preserved} other modeled grants.</p>
      <h3>Server-side admission</h3>
      <button type="button" className="btn-outline" disabled={!canValidate} onClick={onValidate}>Validate in kind lab</button>
      <p role="status">{validating ? 'Checking admission…' :
        admission ? <><strong>{admission.status}</strong>{admission.operation && ` · dry-run ${admission.operation}`} · {admission.detail}</> :
          'Admission check pending.'}</p>
    </>}
  </article>;
}

export default function PolicyReview({api}) {
  const [review, setReview] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [admission, setAdmission] = useState({});
  const [validating, setValidating] = useState(null);

  useEffect(() => {
    const controller = new AbortController();
    fetch(`${api}/api/policy-reviews/current`, {signal: controller.signal})
      .then(readResponse).then(setReview)
      .catch(err => {if (!controller.signal.aborted) setError(err.message);})
      .finally(() => {if (!controller.signal.aborted) setLoading(false);});
    return () => controller.abort();
  }, [api]);

  async function generate(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    if (!form.get('coverage')?.size) form.delete('coverage');
    setLoading(true);
    setError('');
    try {
      const response = await fetch(`${api}/api/policy-reviews`, {method: 'POST', body: form});
      setReview(await readResponse(response));
      setAdmission({});
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function validate(grant) {
    setValidating(grant);
    try {
      const response = await fetch(`${api}/api/policy-reviews/${review.review_id}/grants/${grant}/admission`, {method: 'POST'});
      const outcome = await readResponse(response);
      setAdmission(previous => ({...previous, [grant]: outcome}));
    } catch (err) {
      setAdmission(previous => ({...previous, [grant]: {status: 'unavailable', detail: err.message}}));
    } finally {
      setValidating(null);
    }
  }

  return <div className="runtime-baseline policy-review">
    <section className="console-card">
      <p>Import the replay report in Runtime Baseline, then provide the RBAC snapshot and optional audit coverage declaration here.</p>
      <form className="baseline-controls" onSubmit={generate}>
        <label>RBAC manifests <input name="manifests" type="file" accept=".yaml,.yml,.json" required/></label>
        <label>Audit coverage <input name="coverage" type="file" accept=".json"/></label>
        <button className="btn-primary" disabled={loading || validating !== null}>Generate review</button>
      </form>
      {loading && <p role="status">Loading policy review…</p>}
      {error && <p className="error" role="alert">{error}</p>}
      {review && <dl className="baseline-source">
        <div><dt>Audit source</dt><dd>{review.audit_source}</dd></div>
        <div><dt>Observation window</dt><dd>{review.observation_window.start_inclusive} to {review.observation_window.end_exclusive}</dd></div>
      </dl>}
      {!loading && !review && <p>No policy review loaded.</p>}
      {review && review.recommendations.length === 0 && <p>No modeled grants in this snapshot.</p>}
    </section>
    {review?.recommendations.map(row => <ReviewCard key={row.grant.grant_id} row={row}
      admission={admission[row.grant.grant_id]} validating={validating === row.grant.grant_id}
      canValidate={!loading && validating === null}
      onValidate={() => validate(row.grant.grant_id)}/>)}
  </div>;
}
