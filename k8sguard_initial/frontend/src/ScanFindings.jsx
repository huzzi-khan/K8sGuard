import {workloadTarget} from './workloadEvidence.js';
import React from 'react';
import {Status, words} from './ReviewUI.jsx';
import FrameworkReferences from './FrameworkReferences.jsx';

const tones = {critical: 'failure', high: 'failure', medium: 'defer'};

function evidenceStrings(value) {
  if (typeof value === 'string') return [value];
  return value && typeof value === 'object' ? Object.values(value).flatMap(evidenceStrings) : [];
}

export function sourceObjects(finding) {
  const refs = [finding.resource, ...evidenceStrings(finding.evidence)];
  return [...new Set(refs.filter(ref => typeof ref === 'string' && /^[A-Za-z][\w.-]*\/[^/]+\/[^/]+$/.test(ref)))];
}

export function CollectionWarnings({scan}) {
  if (!scan?.collection_partial) return null;
  return <section className="scan-collection-warning console-card" aria-label="Scan coverage">
    <p role="status"><strong>Partial collection</strong> · Some Kubernetes objects could not be listed.</p>
    {!!scan.collection_errors?.length && <details><summary>{scan.collection_errors.length} collection warnings</summary>
      <ul>{scan.collection_errors.map((message, i) => <li key={i}>{message}</li>)}</ul>
    </details>}
  </section>;
}

export default function ScanFindings({scan, selectedId, onSelect, onOpenGraph, onOpenBaseline, onOpenScans}) {
  const rows = scan?.findings || [];
  const selected = rows.find(row => row.id === selectedId) || rows[0];
  const objects = selected ? sourceObjects(selected) : [];
  const nodes = new Map(scan?.nodes.map(node => [node.id, node]));
  const runtimeTargets = objects.map(id => workloadTarget(scan, nodes.get(id))).filter(Boolean);
  return <div className="review-workbench scan-findings">
    <CollectionWarnings scan={scan}/>
    {!selected ? <section className="console-card pr-empty">
      <h2>{scan ? 'No findings in this scan' : 'No scan loaded'}</h2>
      <button className="btn-outline" onClick={onOpenScans}>{scan ? 'Open scan summary' : 'Open scan inputs'}</button>
    </section> : <div className="pr-review-grid">
      <section className="console-card pr-queue" aria-labelledby="scan-finding-queue">
        <header className="pr-queue-header"><h2 id="scan-finding-queue">Findings · {rows.length}</h2></header>
        <div className="pr-table-scroll"><table className="pr-table">
          <caption className="pr-visually-hidden">Findings from the current security scan</caption>
          <thead><tr><th scope="col">Finding</th><th scope="col">Severity</th></tr></thead>
          <tbody>{rows.map(row => <tr key={row.id} data-selected={selected.id === row.id}>
            <th scope="row"><button className="pr-grant" onClick={() => onSelect(row.id)}
              aria-controls="scan-finding-inspector" aria-pressed={selected.id === row.id}>{words(row.rule)}</button>
              <small>{row.resource}</small></th>
            <td><Status tone={tones[row.severity]}>{row.severity}</Status></td>
          </tr>)}</tbody>
        </table></div>
      </section>
      <aside className="console-card pr-inspector" id="scan-finding-inspector" aria-labelledby="scan-finding-title">
        <header><div className="pr-inspector-title"><h2 id="scan-finding-title">{words(selected.rule)}</h2>
          <Status tone={tones[selected.severity]}>{selected.severity}</Status></div>
          <p>{selected.description}</p>
        </header>
        <div className="pr-tab-content">
          <section><h3>Source Kubernetes objects</h3>
            {objects.length ? <ul className="pr-object-list">{objects.map(id => <li key={id}>
              {nodes.has(id) ? <button className="btn-outline" onClick={() => onOpenGraph(id, selected.id)}>
                <code>{id}</code> <span>↗</span>
              </button> : <><code>{id}</code><small> · Graph node unavailable</small></>}
            </li>)}</ul> : <p>No object reference in this finding.</p>}
          </section>
          {runtimeTargets.map(target => <section key={target.uid || JSON.stringify(target)}>
            <button className="btn-outline" onClick={() => onOpenBaseline(target)}>
              Open runtime evidence for {target.kind} {target.namespace}/{target.name}
            </button>
          </section>)}
          {selected.evidence && <section><h3>Collected evidence</h3><pre className="pr-diff" tabIndex={0}><code>{JSON.stringify(selected.evidence, null, 2)}</code></pre></section>}
          <section>
            <h3>Framework references</h3>
            <FrameworkReferences item={selected}/>
          </section>
        </div>
      </aside>
    </div>}
  </div>;
}
