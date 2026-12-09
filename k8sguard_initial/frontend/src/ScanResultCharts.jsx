import React from 'react';
import './scan-result-charts.scss';

const SEVERITIES = [
  ['critical', 'Critical', '#9f2454'],
  ['high', 'High', '#ce4b49'],
  ['medium', 'Medium', '#b97018'],
  ['low', 'Low', '#148577'],
  ['info', 'Info', '#4277d2'],
  ['unknown', 'Unclassified', '#697c94'],
];
const KIND_COLORS = ['#3567d4', '#247f9d', '#138472', '#7360b5', '#7c8fa8'];
const number = new Intl.NumberFormat();

function FindingsRing({findings, onOpenFindings}) {
  const counts = new Map(SEVERITIES.map(([key]) => [key, 0]));
  for (const finding of findings) {
    const key = counts.has(finding.severity) ? finding.severity : 'unknown';
    counts.set(key, counts.get(key) + 1);
  }
  let offset = 0;
  const segments = SEVERITIES.flatMap(([key, label, color]) => {
    const count = counts.get(key);
    if (!count) return [];
    const length = count / findings.length * 100;
    const segment = {key, label, color, count, length, offset};
    offset += length;
    return [segment];
  });

  return <section className="console-card scan-chart" aria-labelledby="findings-chart-heading">
    <div className="scan-chart-heading">
      <h3 id="findings-chart-heading">Findings by severity</h3>
      <button className="text-link" onClick={() => onOpenFindings()}>View findings</button>
    </div>
    <div className="scan-ring-body">
      <div className="scan-ring">
        <svg viewBox="0 0 144 144" aria-hidden="true" focusable="false">
          <circle cx="72" cy="72" r="58" fill="none" stroke="#eaf0f8" strokeWidth="12"/>
          {segments.map(({key, color, length, offset: start}) => <circle key={key}
            cx="72" cy="72" r="58" fill="none" stroke={color} strokeWidth="12" pathLength="100"
            strokeDasharray={`${length} ${100 - length}`} strokeDashoffset={-start}
            transform="rotate(-90 72 72)"/>)}
        </svg>
        <div className="scan-ring-total"><strong>{number.format(findings.length)}</strong><span>findings</span></div>
      </div>
      {segments.length > 0 ? <dl className="scan-severity-list">
        {segments.map(({key, label, color, count}) => <div key={key}>
          <dt><span style={{backgroundColor: color}} aria-hidden="true"/>{label}</dt>
          <dd>{number.format(count)}</dd>
        </div>)}
      </dl> : <p className="scan-chart-empty">No findings in this scan.</p>}
    </div>
  </section>;
}

function ObjectInventory({scan, onOpenGraph}) {
  const counts = new Map();
  for (const node of scan.nodes) {
    const kind = node.kind || 'Unknown kind';
    counts.set(kind, (counts.get(kind) ?? 0) + 1);
  }
  const sorted = [...counts].sort(([kindA, countA], [kindB, countB]) =>
    countB - countA || kindA.localeCompare(kindB));
  const groups = sorted.slice(0, 4);
  if (sorted.length > 4) groups.push(['Other kinds', sorted.slice(4).reduce((sum, [, count]) => sum + count, 0)]);
  const max = Math.max(1, ...groups.map(([, count]) => count));

  return <section className="console-card scan-chart" aria-labelledby="objects-chart-heading">
    <div className="scan-chart-heading">
      <h3 id="objects-chart-heading">Graph objects by kind</h3>
      <button className="text-link" onClick={onOpenGraph}>Explore graph</button>
    </div>
    {groups.length > 0 ? <dl className="scan-kind-list">
      {groups.map(([kind, count], i) => <div key={kind}>
        <dt>{kind}</dt>
        <dd>
          <span className="scan-kind-track" aria-hidden="true">
            <span style={{width: `${count / max * 100}%`, backgroundColor: KIND_COLORS[i]}}/>
          </span>
          <strong>{number.format(count)}</strong>
        </dd>
      </div>)}
    </dl> : <p className="scan-chart-empty">No graph objects in this scan.</p>}
    <dl className="scan-inventory-totals">
      <div><dt>Resources analyzed</dt><dd>{number.format(scan.resources)}</dd></div>
      <div><dt>Graph objects</dt><dd>{number.format(scan.nodes.length)}</dd></div>
      <div><dt>Relationships</dt><dd>{number.format(scan.edges.length)}</dd></div>
    </dl>
  </section>;
}

export default function ScanResultCharts({scan, findings, onOpenGraph, onOpenFindings}) {
  return <div className="scan-result-charts">
    <FindingsRing findings={findings} onOpenFindings={onOpenFindings}/>
    <ObjectInventory scan={scan} onOpenGraph={onOpenGraph}/>
  </div>;
}
