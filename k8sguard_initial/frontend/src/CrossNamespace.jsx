import React from 'react';
import './cross-namespace.scss';

function ResourceLabel({id, empty}) {
  if (!id) return <span className="relationship-object relationship-object-empty">{empty}</span>;
  const [kind, namespace, name] = id.split('/');
  return <span className="relationship-object">
    <span className="relationship-object-kind">{kind}</span>
    <strong>{name || id}</strong>
    {namespace && <span className="relationship-object-scope">
      {namespace === 'cluster' ? 'Cluster scoped' : namespace}
    </span>}
  </span>;
}

function Connection({label}) {
  return <span className="relationship-link">
    <span>{label}</span>
    <span className="relationship-arrow" aria-hidden="true"/>
  </span>;
}

function Relationship({source, target, targetFallback, label, status, tone, more = 0, children}) {
  return <details className="relationship">
    <summary className="relationship-summary">
      <span className="relationship-route">
        <ResourceLabel id={source}/>
        <Connection label={label}/>
        <span className="relationship-target">
          <ResourceLabel id={target} empty={targetFallback}/>
          {more > 0 && <span className="relationship-more">+{more} {more === 1 ? 'pod' : 'pods'}</span>}
        </span>
      </span>
      <span className="relationship-controls">
        {status && <span className={`relationship-status relationship-status-${tone}`}>{status}</span>}
        <span className="relationship-chevron" aria-hidden="true"/>
      </span>
    </summary>
    <div className="relationship-evidence">{children}</div>
  </details>;
}

function OperatorReference({reference}) {
  const concern = reference.outcome === 'configuration_concern';
  const resolved = reference.status === 'resolved';
  return <Relationship source={reference.source} target={reference.target || reference.expected_target}
    targetFallback={reference.name || 'Target unavailable'} label="References"
    status={concern ? 'Review' : resolved ? 'Resolved' : 'Unresolved'}
    tone={concern ? 'warning' : resolved ? 'positive' : 'warning'}>
    <dl>
      <div><dt>Reference field</dt><dd><code>{reference.reference_field}</code></dd></div>
      {reference.target_visibility && <div><dt>Target visibility</dt><dd>{reference.target_visibility.replaceAll('_', ' ')}</dd></div>}
    </dl>
    {reference.reason && <p>{reference.reason}</p>}
  </Relationship>;
}

function NetworkPolicyRelationship({policy}) {
  const pods = policy.selected_pods ?? [];
  return <Relationship source={policy.resource} target={pods[0]} targetFallback="No selected pods"
    label="Selects" more={Math.max(0, pods.length - 1)}>
    <dl>
      <div><dt>Policy types</dt><dd>{policy.policy_types?.join(', ') || 'Unspecified'}</dd></div>
      <div><dt>Ingress rules</dt><dd>{policy.ingress_rules ?? '—'}</dd></div>
      <div><dt>Egress rules</dt><dd>{policy.egress_rules ?? '—'}</dd></div>
    </dl>
    {pods.length > 1 && <div>
      <h3>Selected pods</h3>
      <ul className="relationship-pods">{pods.map(pod => <li key={pod}><code>{pod}</code></li>)}</ul>
    </div>}
    <details className="relationship-selector">
      <summary>Pod selector</summary>
      <pre>{JSON.stringify(policy.pod_selector ?? {}, null, 2)}</pre>
    </details>
  </Relationship>;
}

export default function CrossNamespace({scan, onOpenScans}) {
  if (!scan) return <section className="console-card relationship-empty">
    <p>Run a scan to see cross-namespace relationships.</p>
    <button type="button" className="btn-outline" onClick={onOpenScans}>Open scan inputs</button>
  </section>;

  const references = scan.operator_references ?? [];
  const policies = scan.network_policies ?? [];
  return <div className="relationship-page">
    <section className="console-card relationship-section" aria-labelledby="operator-relationships">
      <div className="card-heading"><h2 id="operator-relationships">Operator references</h2></div>
      {references.length > 0
        ? <div className="relationship-list">{references.map(reference =>
          <OperatorReference key={`${reference.source}/${reference.reference_field}`} reference={reference}/>)}</div>
        : <p className="relationship-empty">No operator references in this scan.</p>}
    </section>
    <section className="console-card relationship-section" aria-labelledby="network-relationships">
      <div className="card-heading"><h2 id="network-relationships">Network policies</h2></div>
      {policies.length > 0
        ? <div className="relationship-list">{policies.map(policy =>
          <NetworkPolicyRelationship key={policy.resource} policy={policy}/>)}</div>
        : <p className="relationship-empty">No network policies in this scan.</p>}
    </section>
  </div>;
}
