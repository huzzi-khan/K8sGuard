import {workloadTarget} from './workloadEvidence.js';
import React, {useEffect, useMemo, useRef, useState} from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import {sourceObjects} from './ScanFindings.jsx';
import FrameworkReferences from './FrameworkReferences.jsx';
import GraphDiagram from './GraphDiagram.jsx';
import {CoverageEvidence, Explanation, FindingCoverage, FindingExplanation, GrantEvidence, OperatorReferenceEvidence, TransitionExplanation} from './GraphEvidence.jsx';
import {
  accessRelations, collected, edgeKey, groupLabel, groupOf, inventory, isWorkload, kind,
  name, policyVisibility, relation, workloadNeighborhood,
} from './clusterGraph.js';
import {isRbacInput} from './findingPresentation.js';
import './attack-graph.scss';

const LAYERS = [
  ['topology', 'Topology'], ['access', 'Access'], ['network', 'Network'],
  ['operators', 'Operator references'], ['findings', 'Findings'], ['coverage', 'Coverage'],
];
const LAYER_PROMPTS = {
  topology: 'Expand a namespace or the cluster-scoped group to inspect its resources and relationships.',
  access: 'Select a workload, service account, binding or role to inspect its grants.',
  operators: 'Select an object to inspect its Operator references, including unresolved targets.',
  findings: 'Select a resource or relationship to inspect its findings and supporting evidence.',
};
const PAGE_SIZE = 12;
const words = value => value.replaceAll('_', ' ');

function GroupButton({id, nodes, onOpen}) {
  const counts = new Map();
  for (const node of nodes) counts.set(kind(node), (counts.get(kind(node)) || 0) + 1);
  const types = [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  return <button type="button" className="hg-group" data-group={id} onClick={() => onOpen(id)}
    aria-label={`Expand ${id === 'cluster' ? 'cluster-scoped resources' : 'namespace ' + groupLabel(id)}`}>
    <span className="hg-group-title"><strong>{groupLabel(id)}</strong><span aria-hidden="true">↗</span></span>
    <span className="hg-group-count">{nodes.length} {nodes.length === 1 ? 'object' : 'objects'}</span>
    <span className="hg-group-types">{types.slice(0, 3).map(([type, count]) => `${count} ${type}`).join(' · ')}
      {types.length > 3 && ` · +${types.length - 3} types`}
    </span>
  </button>;
}

function matchingRules(rules, grant) {
  return rules.filter(rule =>
    rule.subject === grant.subject && rule.binding === grant.binding && rule.role === grant.role &&
    rule.scope === grant.scope && rule.apiGroups?.includes(grant.api_group) &&
    rule.resources?.includes(grant.resource) && rule.verbs?.includes(grant.verb) &&
    JSON.stringify(rule.resourceNames || []) === JSON.stringify(grant.resource_names || []));
}

function PageControls({page, count, onChange}) {
  return count > PAGE_SIZE && <div className="hg-pages" aria-label="Resource pages">
    <span>{page * PAGE_SIZE + 1}–{Math.min((page + 1) * PAGE_SIZE, count)} of {count} objects</span>
    <button type="button" disabled={page === 0} onClick={() => onChange(page - 1)}>Previous</button>
    <button type="button" disabled={(page + 1) * PAGE_SIZE >= count} onClick={() => onChange(page + 1)}>Next</button>
  </div>;
}

export default function AttackGraph({scan, focusTarget, isSample, onOpenBaseline}) {
  const {
    nodes, edges, coverage, findings = [], permission_grants: grants = [], effective_permissions: rules = [],
    graph_assessments: assessments = [], operator_references: references = [], network_policies: policies = [],
    attack_paths: paths = [], attack_transitions: transitions = [],
  } = scan;
  const [layer, setLayer] = useState('topology');
  const [group, setGroup] = useState(null);
  const [workload, setWorkload] = useState(null);
  const [selection, setSelection] = useState(null);
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(0);
  const [pathIndex, setPathIndex] = useState('');
  const heading = useRef(null);
  const inspector = useRef(null);
  const inventoryFocus = useRef(false);
  const focusPending = useRef(false);

  const groups = useMemo(() => inventory(nodes, isSample), [nodes, isSample]);
  const visibleCount = [...groups.values()].reduce((count, members) => count + members.length, 0);
  const nodeIndex = useMemo(() => new Map(nodes.map(node => [node.id, node])), [nodes]);
  const {connections, outgoing, incoming, edgeIndex} = useMemo(() => {
    const network = policies.flatMap(policy => (policy.selected_pods || []).map(pod => ({
      source: policy.resource, target: pod, relation: 'selects_pod', policy,
    })));
    const connections = [...edges, ...network].filter(edge =>
      edge.source.split('/').length === 3 && edge.target.split('/').length === 3);
    const outgoing = new Map(), incoming = new Map();
    for (const edge of connections) {
      if (!outgoing.has(edge.source)) outgoing.set(edge.source, []);
      if (!incoming.has(edge.target)) incoming.set(edge.target, []);
      outgoing.get(edge.source).push(edge);
      incoming.get(edge.target).push(edge);
    }
    return {connections, outgoing, incoming, edgeIndex: new Map(connections.map(edge => [edgeKey(edge), edge]))};
  }, [edges, policies]);

  const findingNodes = useMemo(() => new Set(findings.map(finding => finding.resource)), [findings]);
  const nearby = useMemo(() => workload ? workloadNeighborhood(workload, outgoing, incoming) : null,
    [workload, outgoing, incoming]);
  const chosen = selection?.type === 'node' ? nodeIndex.get(selection.id) : null;
  const runtimeTarget = !isSample && workloadTarget(scan, chosen);
  const chosenEdge = selection?.type === 'edge' ? edgeIndex.get(selection.id) : null;
  const related = chosen ? [...(outgoing.get(chosen.id) || []), ...(incoming.get(chosen.id) || [])] : [];
  const subjects = new Set(chosen && isWorkload(chosen) ? (outgoing.get(chosen.id) || [])
    .filter(edge => relation(edge) === 'uses_service_account').map(edge => edge.target) : []);
  const selectedGrants = chosen ? grants.filter(grant =>
    [grant.subject, grant.binding, grant.role].includes(chosen.id) || subjects.has(grant.subject))
    : chosenEdge ? grants.filter(grant =>
      (grant.binding === chosenEdge.source && grant.role === chosenEdge.target) ||
      (grant.subject === chosenEdge.source && grant.binding === chosenEdge.target)) : [];
  const selectedAssessments = assessments.filter(assessment =>
    (chosen || chosenEdge)?.assessment_ids?.includes(assessment.id));
  const assessedFindingIds = new Set(selectedAssessments.map(assessment => assessment.finding_id));
  const displayedFindings = findings.filter(finding => assessedFindingIds.has(finding.id) ||
    (chosen && sourceObjects(finding).includes(chosen.id)));
  const activeFinding = displayedFindings.find(finding => finding.id === focusTarget?.findingId);
  const explainedIds = new Set(displayedFindings.filter(finding => finding.explanation).map(finding => finding.id));
  const coverageSelection = chosen ? [chosen] : chosenEdge
    ? [nodeIndex.get(chosenEdge.source), nodeIndex.get(chosenEdge.target)].filter(Boolean) : [];
  const relevantIds = chosen && isWorkload(chosen) ? workloadNeighborhood(chosen.id, outgoing, incoming)
    : new Set([...coverageSelection.map(node => node.id),
      ...related.filter(edge => accessRelations.has(relation(edge))).flatMap(edge => [edge.source, edge.target])]);
  const unresolved = new Map((scan.unresolved_references || []).filter(item =>
    relevantIds.has(item.reference) && isRbacInput(item.reference)).map(item => [JSON.stringify(item), item]));
  const selectedReferences = references.filter(ref => chosen ? ref.source === chosen.id || ref.target === chosen.id
    : chosenEdge && ref.source === chosenEdge.source && ref.target === chosenEdge.target);
  const selectedPolicies = chosen ? policies.filter(policy => policy.resource === chosen.id ||
    policy.selected_pods?.includes(chosen.id)) : chosenEdge?.policy ? [chosenEdge.policy] : [];
  const candidatePaths = [...paths, ...transitions].filter(path => path.nodes?.length);
  const selectedPath = candidatePaths[pathIndex === '' ? -1 : Number(pathIndex)];

  const query = search.trim().toLowerCase();
  const groupNodes = groups.get(group) || [];
  const searchResult = query ? [...groups.values()].flat().filter(node => `${node.id} ${name(node)}`.toLowerCase().includes(query)) : null;
  const detailNodes = nearby ? [...nearby].map(id => nodeIndex.get(id)).filter(Boolean) : searchResult || groupNodes;
  function inLayer(edge) {
    return layer === 'access' ? accessRelations.has(relation(edge)) :
      layer === 'network' ? relation(edge) === 'selects_pod' :
        layer === 'operators' ? relation(edge) === 'operator_reference' :
          relation(edge) !== 'selects_pod';
  }

  const diagramNodes = new Map(detailNodes.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE).map(node => [node.id, node]));
  const anchors = chosenEdge ? [chosenEdge.source, chosenEdge.target]
    : chosen ? [chosen.id, ...related.filter(inLayer).map(edge => edge.source === chosen.id ? edge.target : edge.source)] : [];
  for (const id of (query ? [] : anchors).filter(id => !diagramNodes.has(id)).slice(0, 4)) {
    if (nodeIndex.has(id)) diagramNodes.set(id, nodeIndex.get(id));
  }
  const visibleEdges = connections.filter(edge => diagramNodes.has(edge.source) && diagramNodes.has(edge.target) && inLayer(edge));

  function openGroup(id) {
    inventoryFocus.current = true;
    setGroup(id);
    setWorkload(null);
    setSearch('');
    setPage(0);
    setSelection(null);
  }

  function openNode(node, reveal = false) {
    setSelection({type: 'node', id: node.id});
    if (!reveal) return;
    const targetGroup = groupOf(node);
    const members = nearby?.has(node.id) ? detailNodes : groups.get(targetGroup) || [];
    if (!nearby?.has(node.id)) {
      setWorkload(null);
      setGroup(targetGroup);
    }
    setSearch('');
    setPage(Math.floor(Math.max(0, members.findIndex(member => member.id === node.id)) / PAGE_SIZE));
  }

  function objectLink(id) {
    const node = nodeIndex.get(id);
    return node ? <button type="button" className="hg-link-node" onClick={() => openNode(node, true)}>{id}</button> : <code>{id}</code>;
  }

  useEffect(() => {
    if (!focusTarget) return;
    const edge = focusTarget.type === 'edge'
      ? edges.find(edge => edge.source === focusTarget.source && edge.target === focusTarget.target) : null;
    const node = nodeIndex.get(edge?.source || focusTarget.id);
    if (!node) return;
    const targetGroup = groupOf(node);
    const members = groups.get(targetGroup) || [];
    setGroup(targetGroup);
    setWorkload(null);
    setSearch('');
    setPage(Math.floor(Math.max(0, members.findIndex(member => member.id === node.id)) / PAGE_SIZE));
    setSelection(edge ? {type: 'edge', id: edgeKey(edge)} : {type: 'node', id: node.id});
    setLayer('findings');
    focusPending.current = true;
  }, [focusTarget, nodeIndex, groups, edges]);

  useEffect(() => {
    if (focusPending.current && selection && layer === 'findings') {
      inspector.current?.focus();
      focusPending.current = false;
    }
  }, [selection, layer]);

  useEffect(() => {
    if (inventoryFocus.current) {
      heading.current?.focus();
      inventoryFocus.current = false;
    }
  }, [group, workload, query]);

  function changeLayer(value) {
    setLayer(value);
    if (inspector.current) inspector.current.scrollTop = 0;
  }

  function expandWorkload() {
    setGroup(groupOf(chosen));
    setWorkload(chosen.id);
    setSearch('');
    setPage(0);
  }

  return <Tabs.Root className="hybrid-graph" value={layer} onValueChange={changeLayer}>
    <header className="hg-toolbar">
      <Tabs.List className="hg-modes" aria-label="Graph layers">
        {LAYERS.map(([id, label]) => <Tabs.Trigger key={id} value={id}>{label}</Tabs.Trigger>)}
      </Tabs.List>
      <label className="hg-search"><span>Find an object</span>
        <input type="search" value={search} placeholder="Name, kind or ID" onChange={event => {
          setSearch(event.target.value);
          setWorkload(null);
          setPage(0);
        }}/>
      </label>
    </header>
    <Tabs.Content value={layer} className="hg-body">
      <section className="hg-main" aria-label="Kubernetes graph inventory">
        {group || query ? <>
          <div className="hg-breadcrumb">
            <button type="button" onClick={() => openGroup(null)}>Inventory overview</button>
            {group && <> / <button type="button" onClick={() => openGroup(group)}>{groupLabel(group)}</button></>}
            {workload && <span> / {name(nodeIndex.get(workload))}</span>}
          </div>
          <div className="hg-detail-heading">
            <h2 ref={heading} tabIndex={-1}>{query ? 'Search results' : workload ? `${name(nodeIndex.get(workload))} relationships` : groupLabel(group)}</h2>
            <span>{detailNodes.length} {workload ? 'graph nodes' : detailNodes.length === 1 ? 'object' : 'objects'}</span>
          </div>
          {diagramNodes.size ? <GraphDiagram key={JSON.stringify([group, workload, page, query])}
            nodes={[...diagramNodes.values()]} edges={visibleEdges} layer={layer} selection={selection}
            findingNodes={findingNodes} isSample={isSample}
            onNode={openNode} onEdge={edge => setSelection({type: 'edge', id: edgeKey(edge)})}/>
            : <p className="hg-empty">{query ? 'No visible objects match this search.' : 'This group has no visible objects.'}</p>}
          <PageControls page={page} count={detailNodes.length} onChange={setPage}/>
        </> : <div className="hg-inventory">
          <div className="hg-detail-heading">
            <h2 ref={heading} tabIndex={-1}>Visible inventory</h2>
            <span>{visibleCount} {visibleCount === 1 ? 'object' : 'objects'}</span>
          </div>
          <div className="hg-cluster-group"><GroupButton id="cluster" nodes={groups.get('cluster')} onOpen={openGroup}/></div>
          <div className="hg-namespace-heading"><h3>Namespaces</h3><span>{groups.size - 1}</span></div>
          {groups.size > 1 ? <div className="hg-namespace-grid">
            {[...groups].filter(([id]) => id !== 'cluster').map(([id, members]) =>
              <GroupButton key={id} id={id} nodes={members} onOpen={openGroup}/>)}
          </div> : <p>No namespaces are visible in this scan.</p>}
        </div>}
      </section>

      <aside className="hg-inspector" ref={inspector} tabIndex={-1} aria-label="Graph evidence inspector">
        <header><strong>Evidence inspector</strong></header>
        {chosen && <div className="hg-selection">
          <h2>{name(chosen)}</h2>
          <span className="hg-pill">{kind(chosen)} · {groupLabel(groupOf(chosen))}</span>
          <code className="hg-object-id">{chosen.id}</code>
          {runtimeTarget && <button type="button" className="hg-action"
            onClick={() => onOpenBaseline(runtimeTarget, chosen.id, activeFinding?.id)}>Open workload runtime evidence</button>}
          {!collected(chosen, isSample) && <p>Reference only. This object was outside the collected inventory.</p>}
        </div>}
        {chosenEdge && <div className="hg-selection">
          <h2>{words(relation(chosenEdge))}</h2>
          {(layer !== 'findings' || !explainedIds.size) && (layer !== 'operators' || !selectedReferences.length) &&
            <div className="hg-link-stack"><b>Source</b>{objectLink(chosenEdge.source)}
              <b>Target</b>{objectLink(chosenEdge.target)}</div>}
        </div>}
        {layer === 'coverage' ? <CoverageEvidence coverage={coverage} warnings={scan.collection_errors} selectedKind={chosen && kind(chosen)}/> : <>
          {!chosen && !chosenEdge && LAYER_PROMPTS[layer] && <p className="hg-prompt">{LAYER_PROMPTS[layer]}</p>}
          {layer === 'topology' && <>
            {!chosen && !chosenEdge && <button type="button" className="hg-coverage-link" onClick={() => changeLayer('coverage')}>
              {scan.collection_partial ? 'Partial scan · Inspect coverage' : 'Inspect scan coverage'}
            </button>}
            {chosen && isWorkload(chosen) && <button type="button" className="hg-action"
              aria-pressed={workload === chosen.id} onClick={expandWorkload}>Expand workload</button>}
            {chosen && !!related.length && <><h3>Relationships</h3><div className="hg-link-stack">
              {related.map(edge => <div key={edgeKey(edge)}><small>{words(relation(edge))}</small>
                {objectLink(edge.source === chosen.id ? edge.target : edge.source)}</div>)}
            </div></>}
            {(chosen || chosenEdge) && <details className="hg-raw"><summary>{chosen ? 'Resource identity metadata' : 'Collected relationship evidence'}</summary>
              <pre>{JSON.stringify(chosen || chosenEdge, null, 2)}</pre>
            </details>}
          </>}
          {layer === 'access' && (chosen || chosenEdge) && <>
            {!!subjects.size && <div className="hg-link-stack"><h3>Workload service account</h3>{[...subjects].map(id =>
              <React.Fragment key={id}>{objectLink(id)}</React.Fragment>)}</div>}
            <h3>Authorization grants{selectedGrants.length ? ` (${selectedGrants.length})` : ''}</h3>
            {selectedGrants.length ? selectedGrants.map(grant => <GrantEvidence key={grant.grant_id} grant={grant}
              rules={matchingRules(rules, grant)} objectLink={objectLink}/>) : <p>No grants for this selection in the scan evidence.</p>}
          </>}
          {layer === 'network' && <>
            <p className="hg-coverage-note">{policyVisibility(coverage)}</p>
            {!!selectedPolicies.length && <h3>NetworkPolicy evidence</h3>}
            {selectedPolicies.map(policy => <details key={policy.resource} className="hg-raw">
              <summary>{policy.resource}</summary><pre>{JSON.stringify(policy, null, 2)}</pre>
            </details>)}
          </>}
          {layer === 'operators' && (chosen || chosenEdge) && (selectedReferences.length
            ? selectedReferences.map(ref => <OperatorReferenceEvidence
              key={JSON.stringify([ref.source, ref.reference_field])} reference={ref} objectLink={objectLink}
              onOpenCoverage={() => changeLayer('coverage')}/>)
            : <p>No supported Operator references in the scan evidence for this selection.</p>)}
          {layer === 'findings' && <>
            {!displayedFindings.length && !selectedAssessments.length && (chosen || chosenEdge) &&
              <p className="hg-unflagged">{chosenEdge ? 'No finding is attached to this relationship.'
                : 'No finding is attached to this object in the available evidence.'}</p>}
            {displayedFindings.map(finding => finding.explanation
              ? <FindingExplanation key={finding.id} finding={finding} coverage={coverage}
                active={finding === activeFinding} objectLink={objectLink}/>
              : finding === activeFinding
                ? <div className="hg-evidence" data-current-finding="true" key={finding.id}>
                  <b>{finding.rule}</b><small>{finding.severity} · {finding.description}</small>
                  <details><summary>Collected finding evidence</summary><pre>{JSON.stringify(finding.evidence, null, 2)}</pre></details>
                  {!assessedFindingIds.has(finding.id) && <details><summary>Framework references</summary><FrameworkReferences item={finding}/></details>}
                </div>
                : !assessedFindingIds.has(finding.id) && <details className="hg-raw" key={finding.id}>
                  <summary>{finding.rule} · {finding.severity}</summary><p>{finding.description}</p>
                  <pre>{JSON.stringify(finding.evidence, null, 2)}</pre>
                  <FrameworkReferences item={finding}/>
                </details>)}
            {selectedAssessments.filter(assessment => !explainedIds.has(assessment.finding_id))
              .map(assessment => <Explanation key={assessment.id} assessment={assessment}
                grants={grants.filter(grant => assessment.permission_grant_ids?.includes(grant.grant_id))}/>)}
            <FindingCoverage coverage={coverage} selection={coverageSelection}
              unresolved={[...unresolved.values()]}
              onOpenCoverage={() => changeLayer('coverage')}/>
            {!!candidatePaths.length && <label className="hg-path-select">Candidate path
              <select value={pathIndex} onChange={event => setPathIndex(event.target.value)}>
                <option value="">Select a path</option>
                {candidatePaths.map((path, index) => <option key={index} value={index}>{path.rule || path.description}</option>)}
              </select>
            </label>}
            {selectedPath && <><TransitionExplanation path={selectedPath}/>
              <div className="hg-link-stack">{selectedPath.nodes.map((id, index) =>
                <React.Fragment key={index}>{objectLink(id)}</React.Fragment>)}</div>
            </>}
          </>}
        </>}
      </aside>
    </Tabs.Content>
  </Tabs.Root>;
}
