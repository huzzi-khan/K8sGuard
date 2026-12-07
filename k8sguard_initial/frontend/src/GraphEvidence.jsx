import React from 'react';
import {coverageStatus, policyVisibility} from './clusterGraph.js';

export function Explanation({assessment,grants=[]}){
 const a=assessment, evidence=a.evidence||{}, isReview=a.classification==='conditional_review';
 const facts=[a.description, evidence.binding&&`Binding: ${evidence.binding}`,evidence.role&&`Role: ${evidence.role}`, evidence.scope&&`Effective scope: ${evidence.scope}`].filter(Boolean);
 const unknowns=isReview?['The cross-scope reference alone does not establish an authorization bypass.','Effective access and runtime behavior require additional evidence.']:['An attacker foothold has not been observed.','Runtime credential use, reachability, and successful exploitation have not been verified.'];
 return <article className={'hg-explain '+(isReview?'hg-explain-review':'')}>
  <div className="hg-explain-head"><b>{a.rule||'Security assessment'}</b><span>{a.severity||'unclassified'} · {isReview?'Review required':'Risk indicator'}</span></div>
  <div className="hg-explain-section"><strong>01 · Verified configuration evidence</strong>{facts.map((x,i)=><p key={i}>{x}</p>)}{Object.keys(evidence).length>0&&<details><summary>View exact collected evidence</summary><pre>{JSON.stringify(evidence,null,2)}</pre></details>}</div>
  <div className="hg-explain-section"><strong>02 · Security interpretation</strong><p>{a.interpretation||'This finding describes a static configuration condition, not observed exploitation.'}</p></div>
  <div className="hg-explain-section"><strong>03 · Prerequisites and unknowns</strong>{unknowns.map((x,i)=><p key={i}>• {x}</p>)}</div>
  {grants.length>0&&<div className="hg-explain-section"><strong>04 · Effective authorization grants ({grants.length})</strong>{grants.map(g=><details key={g.grant_id}><summary>{g.verb} · {g.resource} · {g.scope}</summary><pre>{JSON.stringify(g,null,2)}</pre></details>)}</div>}
  <div className="hg-explain-section"><strong>Framework mapping · context, not exploit proof</strong>{(a.mitre_attack||[]).length===0&&(a.cis_kubernetes||[]).length===0&&<p>No framework mapping supplied for this assessment.</p>}{(a.mitre_attack||[]).map((m,i)=><p key={'m'+i}>MITRE ATT&amp;CK · {m.technique_id||m.id||'unverified'} · {m.name||m.technique||'Technique reference'} (detection context)</p>)}{(a.cis_kubernetes||[]).map((c,i)=><p key={'c'+i}>CIS upstream candidate · {c.control_id||c.topic||'unverified'} · exact v2.1.0 control applicability pending primary-source verification</p>)}</div>
 </article>
}
export function TransitionExplanation({path}){const x=path.explainability||{};return <div className="hg-transition"><h3>Configuration fact</h3><p>{x.configuration_fact||'Supporting Kubernetes artifact relationships are derived from static input.'}</p><h3>Hypothesized consequence</h3><p>{x.hypothesis||path.possible_effect||path.description||'Conditional capability'}</p><h3>Required preconditions</h3>{(path.preconditions||[]).map((x,i)=><p key={i}>• {x}</p>)}<h3>Not verified</h3>{(x.unknowns||[]).map((u,i)=><p key={i}>• {u}</p>)}{path.credential_evidence&&<details><summary>ServiceAccount credential evidence</summary><pre>{JSON.stringify(path.credential_evidence,null,2)}</pre></details>}<p className="hg-caveat">This is a potential transition. K8sGuard has not observed an exploit.</p></div>}

const words = value => value.replaceAll('_', ' ');

export function CoverageEvidence({coverage, warnings, selectedKind}) {
  if (!coverage) return <p>Resource-type coverage is unavailable for this result.</p>;
  const rows = coverage.resource_types || [];
  const offline = coverage.source === 'manifest_upload';
  const sorted = [...rows].sort((a, b) => {
    const priority = row => {
      if (row.resource === 'networkpolicies') return -2;
      if (row.kind === selectedKind) return -1;
      if (['denied', 'unavailable', 'incomplete'].includes(row.status)) return 0;
      return row.status === 'not_requested' ? 2 : 1;
    };
    return priority(a) - priority(b) || a.kind.localeCompare(b.kind);
  });
  return <section className="hg-coverage" aria-label="Scan coverage">
    <h3>Scan coverage</h3>
    <dl className="hg-provenance">
      <div><dt>Source</dt><dd>{offline ? 'Manifest upload' : 'Live cluster'}</dd></div>
      <div><dt>Scope</dt><dd>{offline ? 'Submitted manifests' : 'Cluster'}</dd></div>
      {coverage.context && <div><dt>Context</dt><dd>{coverage.context}</dd></div>}
      {coverage.scanned_at && <div><dt>Scan start</dt><dd><time dateTime={coverage.scanned_at}>
        {coverage.scanned_at.replace('T', ' ').replace(/\.\d+/, '').replace(/(?:\+00:00|Z)$/, ' UTC')}
      </time></dd></div>}
    </dl>
    {offline ? <p>Coverage reflects the submitted manifests only.</p> : <p className="hg-coverage-note">{policyVisibility(coverage)}</p>}
    <table className="hg-coverage-table">
      <thead><tr><th scope="col">Resource type</th><th scope="col">Visibility</th></tr></thead>
      <tbody>{sorted.map(row => <tr key={`${row.api_version}/${row.kind}`} data-resource-type={row.kind}>
        <th scope="row">{row.kind}<small>{row.api_version}{row.scope && ` · ${words(row.scope)}`}</small></th>
        <td><span className="hg-visibility" data-status={row.status}>{coverageStatus(row)}</span>
          {['read', 'provided', 'incomplete'].includes(row.status) && <small>{row.count} {row.count === 1 ? 'object' : 'objects'}</small>}
        </td>
      </tr>)}</tbody>
    </table>
    {!!warnings?.length && <details><summary>Collection warnings ({warnings.length})</summary>
      <ul>{warnings.map(warning => <li key={warning}>{warning}</li>)}</ul>
    </details>}
  </section>;
}

export function GrantEvidence({grant, rules, objectLink}) {
  const ruleFields = ['apiGroups', 'resources', 'verbs', 'resourceNames', 'nonResourceURLs'];
  const evidence = rules.length ? rules.map(rule => Object.fromEntries(ruleFields.map(field => [field, rule[field]]))) : grant;
  return <details className="hg-grant">
    <summary>{grant.verb} {grant.resource} · {grant.scope === '*' ? 'all namespaces' : grant.scope}</summary>
    <dl className="hg-grant-objects">
      <div><dt>Service account</dt><dd>{objectLink(grant.subject)}</dd></div>
      <div><dt>Binding</dt><dd>{objectLink(grant.binding)}</dd></div>
      <div><dt>Granting role</dt><dd>{objectLink(grant.role)}</dd></div>
    </dl>
    <h4>Collected rule evidence</h4>
    <pre>{JSON.stringify(evidence, null, 2)}</pre>
  </details>;
}
