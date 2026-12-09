import React, {useEffect, useRef, useState} from 'react';
import {collected, edgeKey, groupLabel, groupOf, kind, name, relation} from './clusterGraph.js';
import {findingHighlight} from './findingPresentation.js';

const KIND = {
  ServiceAccount: ['circle', '#dce7fd', '#326ce5'], Pod: ['circle', '#dce7fd', '#326ce5'],
  Deployment: ['circle', '#dce7fd', '#326ce5'], Role: ['square', '#e4ecfb', '#2557c4'],
  ClusterRole: ['square', '#e4ecfb', '#2557c4'], RoleBinding: ['diamond', '#f0f4fb', '#8393ad'],
  ClusterRoleBinding: ['diamond', '#f0f4fb', '#8393ad'], Secret: ['square', '#fff0d6', '#b97710'],
  ConfigMap: ['square', '#e4f6ec', '#16704f'], NetworkPolicy: ['hex', '#eee5ff', '#7751bb'],
  ClusterIssuer: ['hex', '#fdeaf0', '#a21b47'], CustomResourceDefinition: ['hex', '#def5f3', '#0b8585'],
};
const COLORS = {topology: '#617997', access: '#326ce5', network: '#0d8285', operators: '#7751bb'};
const HIGHLIGHTS = {risk: '#bd2547', review: '#986320', finding: '#526c98'};
const styles = {risk: 'Evidenced configuration', review: 'Conditional concern', finding: 'Finding', unflagged: 'Unflagged'};
const shorten = value => value.length > 24 ? value.slice(0, 23) + '…' : value;

function Shape({node}) {
  const [shape, fill, stroke] = KIND[kind(node)] || ['square', '#e9eef6', '#60748e'];
  return <g fill={fill} stroke={stroke} strokeWidth="2">
    {shape === 'circle' ? <circle r="18"/> : shape === 'diamond'
      ? <rect x="-13" y="-13" width="26" height="26" rx="2" transform="rotate(45)"/>
      : shape === 'hex' ? <polygon points="-17,-10 0,-20 17,-10 17,10 0,20 -17,10"/>
      : <rect x="-17" y="-14" width="34" height="28" rx="5"/>}
  </g>;
}

function activate(event, callback) {
  if (event.key === 'Enter' || event.key === ' ') {
    event.preventDefault();
    callback();
  }
}

export default function GraphDiagram({nodes, edges, layer, selection, onNode, onEdge, findingNodes, isSample}) {
  const host = useRef(null);
  const drag = useRef(null);
  const [width, setWidth] = useState(720);
  const [camera, setCamera] = useState({x: 0, y: 0, k: 1});
  useEffect(() => {
    const observer = new ResizeObserver(([entry]) => setWidth(entry.contentRect.width));
    observer.observe(host.current);
    return () => observer.disconnect();
  }, []);
  const targetColumns = layer === 'operators' && nodes.length <= 6 ? 2 : Math.ceil(Math.sqrt(nodes.length * 1.4));
  const columns = Math.max(1, Math.min(targetColumns, nodes.length, Math.max(2, Math.floor(width / 148))));
  const layoutWidth = Math.max(width, columns * 148);
  const rows = Math.ceil(nodes.length / columns);
  const height = Math.max(240, rows * 105 + 48);
  const coords = new Map(nodes.map((node, i) => [
    node.id, {x: layoutWidth * ((i % columns) + .5) / columns, y: Math.floor(i / columns) * 105 + 66},
  ]));
  const color = COLORS[layer] || COLORS.topology;
  const findingsLayer = layer === 'findings';
  function zoom(multiplier) {
    setCamera(previous => {
      const k = Math.max(.65, Math.min(2.5, previous.k * multiplier));
      return {x: layoutWidth / 2 + (previous.x - layoutWidth / 2) * k / previous.k,
        y: height / 2 + (previous.y - height / 2) * k / previous.k, k};
    });
  }

  return <div className="hg-canvas" ref={host}>
    <div className="hg-zoom">
      <button type="button" aria-label="Zoom in" onClick={() => zoom(1.25)}>+</button>
      <button type="button" aria-label="Zoom out" onClick={() => zoom(.8)}>−</button>
      <button type="button" onClick={() => setCamera({x: 0, y: 0, k: 1})}>Fit view</button>
    </div>
    <svg viewBox={`0 0 ${layoutWidth} ${height}`} width={layoutWidth} height={height} aria-label="Kubernetes resource relationships"
      onPointerDown={event => {
        if (event.target !== event.currentTarget || event.button !== 0) return;
        event.currentTarget.setPointerCapture(event.pointerId);
        const scale = event.currentTarget.getScreenCTM()?.a || 1;
        drag.current = {x: event.clientX / scale - camera.x, y: event.clientY / scale - camera.y, scale};
      }}
      onPointerMove={event => {
        if (drag.current) setCamera({...camera, x: event.clientX / drag.current.scale - drag.current.x, y: event.clientY / drag.current.scale - drag.current.y});
      }}
      onLostPointerCapture={() => { drag.current = null; }}>
      <defs>{Object.entries({default: color, ...HIGHLIGHTS}).map(([state, stroke]) =>
        <marker key={state} id={`hg-arrow-${state}`} markerWidth="9" markerHeight="9" refX="8" refY="4.5"
          orient="auto" markerUnits="userSpaceOnUse">
          <path d="M0 0 8 4.5 0 9" fill="none" stroke={stroke} strokeWidth="1.4"/>
        </marker>)}</defs>
      <g transform={`translate(${camera.x} ${camera.y}) scale(${camera.k})`}>
        {edges.map(edge => {
          const from = coords.get(edge.source), to = coords.get(edge.target);
          if (!from || !to || from === to) return null;
          const dx = to.x - from.x, dy = to.y - from.y;
          const distance = Math.hypot(dx, dy);
          const path = `M${from.x + dx / distance * 24} ${from.y + dy / distance * 24} L${to.x - dx / distance * 26} ${to.y - dy / distance * 26}`;
          const id = edgeKey(edge), label = relation(edge).replaceAll('_', ' ');
          const highlight = findingsLayer ? findingHighlight(edge)
            : layer === 'operators' && edge.reference_outcome === 'configuration_concern' ? 'review' : null;
          const marker = HIGHLIGHTS[highlight] ? highlight : 'default';
          return <g key={id} className="hg-edge" role="button" tabIndex={0}
            data-highlight={highlight || undefined} data-reference-outcome={edge.reference_outcome}
            aria-label={`${edge.source} ${label} ${edge.target}${highlight ? ' · ' + styles[highlight] : ''}`}
            aria-pressed={selection?.id === id} onClick={() => onEdge(edge)}
            onKeyDown={event => activate(event, () => onEdge(edge))}>
            <path d={path} fill="none" stroke={HIGHLIGHTS[highlight] || color}
              strokeWidth={selection?.id === id || HIGHLIGHTS[highlight] ? 3.5 : 2}
              markerEnd={`url(#hg-arrow-${marker})`}/>
            <path d={path} fill="none" stroke="transparent" strokeWidth="16"/>
            <title>{label}</title>
          </g>;
        })}
        {nodes.map(node => {
          const reference = !collected(node, isSample);
          const highlight = findingsLayer ? findingHighlight(node, findingNodes.has(node.id)) : null;
          const point = coords.get(node.id);
          return <g key={node.id} className="hg-node" data-reference={reference || undefined} transform={`translate(${point.x} ${point.y})`}
            role="button" tabIndex={0} aria-label={`${node.id}${highlight ? ' · ' + styles[highlight] : ''}`}
            data-highlight={highlight || undefined} aria-pressed={selection?.id === node.id}
            data-object-id={node.id} onClick={() => onNode(node)}
            onKeyDown={event => activate(event, () => onNode(node))}>
            <rect className="hg-node-hit" x="-64" y="-26" width="128" height="75" rx="8" fill="transparent"/>
            {selection?.id === node.id && <circle r="27" className="hg-selected"/>}
            {HIGHLIGHTS[highlight] && <circle r="23" fill="none" stroke={HIGHLIGHTS[highlight]} strokeWidth="2"/>}
            <Shape node={node}/>
            <text className="hg-node-text" y="36" textAnchor="middle">{shorten(name(node))}</text>
            <text className="hg-node-kind" y="51" textAnchor="middle">{shorten(kind(node))}</text>
            {(reference || layer === 'operators') && <text className="hg-node-kind" y="65" textAnchor="middle">
              {reference ? 'Reference only' : shorten(groupLabel(groupOf(node)))}
            </text>}
            <title>{node.id}</title>
          </g>;
        })}
      </g>
    </svg>
  </div>;
}
