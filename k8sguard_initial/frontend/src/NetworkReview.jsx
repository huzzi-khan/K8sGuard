import React, {useEffect, useRef, useState} from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import {ObservationWindow, Status, UnifiedDiff, requestJson, words} from './ReviewUI.jsx';

const reasons = {
  verified_required_connections_and_declared_peer_inventory: 'Falco verified the required connections, and the declared peer inventory supports the change.',
  flow_source_window_or_snapshot_unverified: 'The baseline source, observation window, or workload snapshot could not be confirmed.',
  flow_capture_has_visible_gaps: 'Falco evidence has collection, attribution, or completeness gaps. Inspect the matching baseline for source health.',
  duplicate_manifest_identity: 'The inventory contains duplicate Kubernetes object identities.',
  unsupported_ingress_inventory: 'Use a supported inventory of Pods, Namespaces, and NetworkPolicies.',
  peer_inventory_is_incomplete_or_unsupported: 'The declared peer inventory does not match the same-namespace Pods in the snapshot.',
  destination_ip_unverified: 'The destination Pod has no verified IPv4 address in the snapshot.',
  destination_ip_ambiguous: 'More than one Pod has the destination IPv4 address.',
  pod_labels_do_not_select_exactly_the_reviewed_peers: 'The Pod labels do not uniquely select the reviewed Pods.',
  a_flow_source_does_not_match_the_reviewed_pod_inventory: 'An observed flow source does not match the reviewed Pod identity.',
  destination_pod_did_not_exist_at_flow_time: 'The destination Pod did not exist when this flow was observed.',
  required_connections_lack_verified_tcp_evidence: 'One or more required connections lack verified TCP evidence for this window.',
  a_connection_outside_the_declared_required_peers_was_observed: 'Falco observed a connection from outside the declared required peers.',
  candidate_policy_already_exists: 'The proposed policy name already exists in the supplied inventory.',
  existing_policy_union_or_egress_does_not_support_the_intended_change: 'The combined existing policies or source egress prevent the intended allow/deny change.',
};

const tones = {accepted: 'retain', rejected: 'failure', unavailable: 'defer', allowed: 'retain', denied: 'failure'};
const labels = {accepted: 'Accepted', rejected: 'Rejected', unavailable: 'Unavailable', allowed: 'Allowed', denied: 'Denied', unknown: 'Unknown'};

function FlowEvidence({review}) {
  const {coverage, observed_connections: flows, modeled_reachability: model} = review;
  const name = uid => model.find(row => row.source_uid === uid)?.before.source || uid;
  return <>
    <section>
      <h3>Flow evidence</h3>
      {flows.length ? <ul className="pr-reasons">{flows.map((flow, i) => <li key={i}>
        <code>{name(flow.source_uid)}</code> → <code>{model[0]?.before.target || flow.destination_uid}</code>
        <br/>{flow.protocol} {flow.port} · {words(flow.direction)} · <time dateTime={flow.timestamp}>{flow.timestamp}</time>
      </li>)}</ul> : <p>No verified connections were returned for this review.</p>}
    </section>
    <section>
      <h3>Declared coverage</h3>
      <dl className="pr-evidence">
        <div><dt>Falco source</dt><dd><code>{coverage.source}</code></dd></div>
        <div><dt>Required peers</dt><dd>{coverage.required_peer_uids.length}</dd></div>
        <div><dt>Unnecessary peers</dt><dd>{coverage.unnecessary_peer_uids.length}</dd></div>
      </dl>
      <p>{coverage.basis}</p>
      <p className="pr-muted">This review covers same-namespace IPv4 TCP 8080 ingress. Falco connect alerts do not establish complete traffic coverage.</p>
    </section>
  </>;
}

function Reachability({model}) {
  return <section>
    <h3>Modeled connectivity</h3>
    {model.length ? <div className="pr-table-scroll"><table className="pr-table">
      <caption className="pr-visually-hidden">Modeled connectivity before and after the proposed ingress policy</caption>
      <thead><tr><th scope="col">Peer and destination</th><th scope="col">Before</th><th scope="col">After</th></tr></thead>
      <tbody>{model.map(({source_uid, required, before, after}) => <tr key={source_uid}>
        <th scope="row"><code>{before.source}</code><small>→ {before.target} · {required ? 'Required' : 'Unnecessary'}</small></th>
        {[before, after].map((row, i) => <td key={i}>
          <Status tone={tones[row.policy_result]}>{labels[row.policy_result] || words(row.policy_result)}</Status>
          <small>Egress {direction(row.source_egress)} · ingress {direction(row.destination_ingress)}</small>
        </td>)}
      </tr>)}</tbody>
    </table></div> : <p>The review did not reach before-and-after modeling.</p>}
    <p className="pr-muted">The model evaluates the supplied policies and Pod selectors. Live connectivity is checked separately.</p>
  </section>;
}

function direction(allowed) {
  return allowed === true ? 'allowed' : allowed === false ? 'denied' : 'unknown';
}

export default function NetworkReview({api, reviewId, onReviewed, onOpenBaseline}) {
  const initialId = useRef(reviewId);
  const [review, setReview] = useState(null);
  const [busy, setBusy] = useState(Boolean(reviewId));
  const [error, setError] = useState('');
  const [verdict, setVerdict] = useState(null);
  const [checking, setChecking] = useState(false);
  const route = `${api}/api/network-reviews`;

  useEffect(() => {
    const id = initialId.current;
    if (!id) return;
    const controller = new AbortController();
    requestJson(`${route}/${encodeURIComponent(id)}`, {signal: controller.signal})
      .then(setReview)
      .catch(error => {if (!controller.signal.aborted) setError(error.message);})
      .finally(() => {if (!controller.signal.aborted) setBusy(false);});
    return () => controller.abort();
  }, [route]);

  async function generate(event) {
    event.preventDefault();
    const body = new FormData(event.currentTarget);
    setError('');
    setBusy(true);
    try {
      const result = await requestJson(route, {method: 'POST', body});
      setReview(result);
      setVerdict(null);
      onReviewed(result.review_id);
    } catch (error) {
      setError(error.message);
    } finally {
      setBusy(false);
    }
  }

  async function validate() {
    setChecking(true);
    try {
      setVerdict(await requestJson(`${route}/${encodeURIComponent(review.review_id)}/admission`, {method: 'POST'}));
    } catch (error) {
      setVerdict({status: 'unavailable', detail: error.message});
    } finally {
      setChecking(false);
    }
  }

  return <div className="review-workbench network-review">
    <section className="console-card pr-inputs" aria-labelledby="network-inputs" aria-busy={busy}>
      <div className="pr-input-heading"><h2 id="network-inputs">Review inputs</h2><button type="button" className="text-link" onClick={onOpenBaseline}>Open Runtime Baseline →</button></div>
      <form onSubmit={generate}>
        <label>Pod and policy inventory <input name="manifests" type="file" accept=".yaml,.yml,.json" required disabled={busy}/></label>
        <label>Flow coverage declaration <input name="coverage" type="file" accept=".json" required disabled={busy}/></label>
        <button className="btn-primary" disabled={busy || checking}>Review ingress</button>
      </form>
      {review && <div className="pr-review-meta"><strong>Review window</strong><ObservationWindow window={review.observation_window}/></div>}
    </section>
    {busy && <p role="status" className="pr-feedback">Loading NetworkPolicy review…</p>}
    {error && <p role="alert" className="error pr-feedback">{error}</p>}
    {!busy && !review && <section className="console-card pr-empty">
      <h2>No NetworkPolicy review loaded</h2><p>Load a Runtime Baseline and provide the matching Pod inventory and flow coverage declaration.</p>
    </section>}
    {review && <div className="pr-review-grid">
      <section className="console-card pr-inspector" aria-labelledby="network-model">
        <header><div className="pr-inspector-title"><h2 id="network-model">Ingress recommendation</h2>
          <Status tone={review.decision === 'propose' ? 'propose_removal' : 'defer'}>{review.decision === 'propose' ? 'Propose' : 'Defer'}</Status>
        </div><p className="pr-muted"><code>{review.coverage.namespace}</code> · {review.coverage.protocol} {review.coverage.port} · ingress</p></header>
        <div className="pr-tab-content">
          <section className={review.decision === 'defer' ? 'pr-notice' : ''}>
            <h3>{review.decision === 'defer' ? 'Reason for deferral' : 'Decision rationale'}</h3>
            <ul className="pr-reasons">{review.reasons.map(reason => <li key={reason}>{reasons[reason] || words(reason)}</li>)}</ul>
          </section>
          <Reachability model={review.modeled_reachability}/>
        </div>
      </section>
      <aside className="console-card pr-inspector" aria-labelledby="network-detail">
        <header><h2 id="network-detail">Policy evidence</h2></header>
        <Tabs.Root defaultValue="evidence" key={review.review_id}>
          <Tabs.List className="pr-tabs" aria-label="NetworkPolicy details">
            <Tabs.Trigger value="evidence">Evidence</Tabs.Trigger>
            <Tabs.Trigger value="diff">Proposed diff</Tabs.Trigger>
            <Tabs.Trigger value="admission">Validation</Tabs.Trigger>
          </Tabs.List>
          <Tabs.Content value="evidence" className="pr-tab-content"><FlowEvidence review={review}/></Tabs.Content>
          <Tabs.Content value="diff" className="pr-tab-content">{review.proposal ? <>
            <p>{review.proposal.dependency_impact}</p><UnifiedDiff text={review.proposal.unified_diff} label="Unified NetworkPolicy diff"/>
          </> : <p>No NetworkPolicy change is proposed.</p>}</Tabs.Content>
          <Tabs.Content value="admission" className="pr-tab-content">
            <ol className="pr-validation">
              <li><h3>Server-side admission</h3>{review.proposal ? <>
                <div className="pr-admission" role="status">
                  <Status tone={tones[verdict?.status]}>{checking ? 'Checking…' : labels[verdict?.status] || 'Unchecked'}</Status>
                  {!checking && verdict?.operation && <span>dry-run {verdict.operation}</span>}
                  {!checking && verdict?.detail && <p>{verdict.detail}</p>}
                </div><button className="btn-outline" disabled={checking || busy} onClick={validate}>Validate in kind lab</button>
              </> : <p>No proposed NetworkPolicy to validate.</p>}</li>
              <li><h3>Independent lab connectivity</h3><Status>{review.live_connectivity === 'unverified' ? 'Unverified for this review' : words(review.live_connectivity)}</Status>
                <p>Calico connectivity probes run independently of the dry run.</p>
                <a href="https://github.com/huzzi-khan/K8sGuard/blob/main/lab/milestone-0/README.md#verify-backend-acceptance-in-kind">Lab connectivity check</a>
              </li>
            </ol>
          </Tabs.Content>
        </Tabs.Root>
      </aside>
    </div>}
  </div>;
}
