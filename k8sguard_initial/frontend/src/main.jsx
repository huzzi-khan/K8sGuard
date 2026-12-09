import NetworkReview from './NetworkReview.jsx';
import CrossNamespace from './CrossNamespace.jsx';
import ScanFindings, {CollectionWarnings} from './ScanFindings.jsx';
import {requestJson, words} from './ReviewUI.jsx';
import PolicyReview from './PolicyReview.jsx';
import RuntimeBaseline from './RuntimeBaseline.jsx';
import React, {useState} from 'react';
import {createRoot} from 'react-dom/client';
import './style.scss';
import AttackGraph from './AttackGraph.jsx';
import ScanResultCharts from './ScanResultCharts.jsx';
import sampleGraph from './sample-graph.json';
const API = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000';
const DEFAULT_GRAPH_URL = import.meta.env.VITE_DEFAULT_GRAPH_URL;
function Mark({size=28}){return <svg width={size} height={size} viewBox="0 0 64 68" fill="none" aria-hidden="true"><path d="M32 3 57 12v20c0 15.5-10.6 26.4-25 30.6C17.6 58.4 7 47.5 7 32V12Z" stroke="currentColor" strokeWidth="3"/><path d="M32 17 42.16 21.9 44.67 32.89 37.64 41.71 26.36 41.71 19.33 32.89 21.84 21.9Z" stroke="currentColor" strokeWidth="2.6"/>{Array.from({length:7},(_,i)=>{let a=i*Math.PI*2/7;return <line key={i} x1="32" y1="30" x2={32+10*Math.cos(a)} y2={30+10*Math.sin(a)} stroke="currentColor" strokeWidth="2.2"/>})}<circle cx="32" cy="30" r="4" fill="currentColor"/></svg>}
const MENU=[{title:'OVERVIEW',pages:[['Overview','Command centre']]},{title:'MODULE A · STATIC ANALYSIS',pages:[['Attack Graph','Attack graph'],['Scans','Scans & sources'],['Cross-Namespace','Cross-namespace']]},{title:'MODULE B · RUNTIME',pages:[['Runtime Baseline','Runtime Baseline']]},{title:'MODULE C · LEAST PRIVILEGE',pages:[['Policy Review','Policy Review'],['NetworkPolicy Review','NetworkPolicy Review']]},{title:'EVIDENCE',pages:[['Findings','Findings & mappings']]}];
const slug=s=>String(s||'').replaceAll('_',' ');
function LaunchScreen({onFinish}){const [active,setActive]=React.useState(true);React.useEffect(()=>{const id=setTimeout(()=>{setActive(false);onFinish()},3100);return ()=>clearTimeout(id)},[onFinish]);return active?<div className="launch" role="status" aria-label="K8sGuard loading"><div className="launch-content"><div className="launch-emblem"><Mark size={172}/></div><div className="launch-word">K8s<span>Guard</span></div><div className="launch-sub">Attack paths · Runtime baseline · Least privilege</div><div className="launch-meta">FAST NUCES ISLAMABAD · FYP-1 · MODULE A</div></div><button className="launch-skip" onClick={()=>{setActive(false);onFinish()}}>Skip intro →</button></div>:null}
function CommandCentre({result, scanInputsVisible, scanToken, onTokenChange, loading, onLiveScan, onFile, onOpenGraph, onOpenFindings}) {
  const paths = result?.attack_paths ?? [];
  const findings = result?.findings ?? [];

  return <div className="command-centre">
    <CollectionWarnings scan={result}/>
    <section id="scan-inputs" className="console-card scan-card" aria-labelledby="scan-inputs-heading" hidden={!scanInputsVisible}>
      <div className="card-heading"><h2 id="scan-inputs-heading">Start a scan</h2></div>
      <div className="scan-options">
        <div className="scan-option">
          <h3>Live cluster</h3>
          <label htmlFor="scan-token">Local scan token</label>
          <input id="scan-token" type="password" autoComplete="off"
            value={scanToken} onChange={event => onTokenChange(event.target.value)}/>
          <button className="btn-primary" disabled={loading || !scanToken} onClick={onLiveScan}>
            {loading ? 'Scanning…' : 'Scan Live Cluster'}
          </button>
        </div>
        <div className="scan-option">
          <h3>Offline scan</h3>
          <label className="manifest-upload">
            <input name="scan-manifests" type="file" accept=".yaml,.yml,.json" onChange={onFile} disabled={loading}/>
            <span className="btn-outline">Upload Kubernetes manifests</span>
          </label>
        </div>
      </div>
    </section>
    {result && <section className="command-results" aria-labelledby="scan-results-heading">
      <h2 id="scan-results-heading">Scan results</h2>
      <ScanResultCharts scan={result} findings={findings} onOpenGraph={onOpenGraph} onOpenFindings={onOpenFindings}/>
      <div className="overview-bottom">
        <section className="console-card">
          <div className="card-heading">
            <h2>Potential attack paths</h2>
            <button className="text-link" onClick={onOpenGraph}>Explore graph</button>
          </div>
          {paths.length ? paths.slice(0, 4).map(path => <div className="overview-row" key={path.id}>
            <span className="path-dot" aria-hidden="true"/>
            <div>
              <b>{path.rule || 'Potential capability path'}</b>
              {(path.description || path.nodes?.length > 0) && <span className="result-detail">
                {path.description || path.nodes.join(' → ')}
              </span>}
            </div>
          </div>) : <p className="result-empty">No candidate paths found in this scan.</p>}
        </section>
        <section className="console-card">
          <div className="card-heading">
            <h2>Recent findings</h2>
            <button className="text-link" onClick={() => onOpenFindings()}>All findings</button>
          </div>
          {findings.length ? findings.slice(0, 4).map(finding => <button className="overview-row scan-recent-finding"
            key={finding.id} onClick={() => onOpenFindings(finding.id)}>
            <span className={'risk-pill '+(finding.severity || 'medium')}>{finding.severity}</span>
            <span><b>{words(finding.rule)}</b><span className="result-detail">{finding.resource}</span></span>
          </button>) : <p className="result-empty">No findings in this scan.</p>}
        </section>
      </div>
    </section>}
  </div>;
}
function App(){
 const [networkReviewId,setNetworkReviewId]=useState(null),[findingId,setFindingId]=useState(null);
 const [runtimeTarget,setRuntimeTarget]=useState(null);
 const [graphFocus,setGraphFocus]=useState(null); const [showIntro,setShowIntro]=useState(true),[page,setPage]=useState('Overview'),[result,setResult]=useState(null),[error,setError]=useState(''),[loading,setLoading]=useState(false),[scanToken,setScanToken]=useState('');
 const [savedGraph, setSavedGraph] = useState(null);
 const [scanInputsOpen, setScanInputsOpen] = useState(false);
 React.useEffect(() => {
   if (page !== 'Attack Graph' || result || savedGraph || !DEFAULT_GRAPH_URL) return;
   const abort = new AbortController();
   requestJson(DEFAULT_GRAPH_URL, {signal: abort.signal}).then(setSavedGraph).catch(() => {});
   return () => abort.abort();
 }, [page, result, savedGraph]);
 const activeGraph = result || savedGraph;
 const graphData = activeGraph || sampleGraph;
 async function scan(path, options){
  setError('');setLoading(true);
  try {
   const latest=await requestJson(`${API}/api/scans/${path}`,options);
   setResult(latest);setScanInputsOpen(false);setGraphFocus(null);setFindingId(null);setPage('Overview');
  } catch(error){setError(error.message)} finally{setLoading(false)}
 }
 function onFile(event){
  const file=event.target.files?.[0];
  if(!file)return;
  event.target.value='';
  const body=new FormData();body.append('file',file);
  return scan('manifests',{method:'POST',body});
 }
 async function onLiveScan(){
  const token=scanToken;setScanToken('');
  await scan('live',{method:'POST',headers:{'X-Local-Scan-Token':token}});
 }
 function openGraphOverview(){setGraphFocus(null);setPage('Attack Graph')}
 function openFindings(id=null){setFindingId(id);setPage('Findings')}
 function openFindingGraph(id,findingId){
  setGraphFocus({type:'node',id,findingId,nonce:Date.now()});
  setPage('Attack Graph');
 }
 function openBaseline(target = null, graphId, graphFindingId) {
  if(graphId)setGraphFocus({type:'node',id:graphId,findingId:graphFindingId,nonce:Date.now()});
  setRuntimeTarget(target ? {...target, returnPage:page} : null);
  setPage('Runtime Baseline');
 }
 function exportScan(){if(!result)return;const url=URL.createObjectURL(new Blob([JSON.stringify(result,null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download='k8sguard-scan.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)}
 const scanSource=result?.source==='live_cluster'?'Live cluster':result?'Manifest upload':'No scan loaded';
 const graphAssessments=graphData.graph_assessments||[];
 const groupedPaths=Object.values((graphData.attack_paths||[]).reduce((groups,p)=>{const signature=[p.rule||'Potential capability',p.description||''].join('|');if(!groups[signature])groups[signature]={key:signature,rule:p.rule||'Potential capability',description:p.description||'',items:[]};groups[signature].items.push(p);return groups},{}));
 const localCheckLabels={indicator_present:'Indicator present',indicator_absent:'Indicator absent in supplied field',unassessed:'Unassessed'};
 const groupedCis=Object.values((graphData.cis_checks||[]).reduce((groups,c)=>{const local=c.local_result||'unassessed';const signature=[c.rule_id||'Unknown check',local].join('|');if(!groups[signature])groups[signature]={key:signature,rule:c.rule_id||'Unknown check',status:localCheckLabels[local],items:[]};groups[signature].items.push(c);return groups},{}));
 function showAssessment(a){setGraphFocus({type:a.target_type,...a.target,nonce:Date.now()});setPage('Attack Graph');}
 return <><div className="console-shell"><div className="brandcell"><Mark size={29}/><span>K8s<span>Guard</span></span><small>FYP-1</small></div><div className="topbar"><div className="crumb"><span>K8sGuard / </span>{page==='Overview'?'Command centre':page}</div><div className="top-right">{page==='Runtime Baseline'?<span className="context-tag">Module B</span>:['Policy Review','NetworkPolicy Review'].includes(page)?<span className="context-tag">Module C</span>:<>{result&&<span className="status-tag status-ready">{scanSource}</span>}{page==='Attack Graph'&&!result&&savedGraph&&<span className="status-tag">Saved demo scan</span>}{result?.cluster_context&&<span className="context-tag">{result.cluster_context}</span>}</>}</div></div><aside className="rail">{MENU.map(section=><React.Fragment key={section.title}><div className="rail-group">{section.title}</div>{section.pages.map(([id,name])=><button key={id} className={'rail-item '+(page===id?'selected':'')} onClick={()=>id==='Attack Graph'?openGraphOverview():id==='Runtime Baseline'?openBaseline():setPage(id)} aria-current={page===id?'page':undefined} aria-label={name}><span aria-hidden="true" className="rail-glyph">{({'Overview':'▦','Attack Graph':'◇','Scans':'◎','Cross-Namespace':'⇄','Runtime Baseline':'∿','Policy Review':'▤','NetworkPolicy Review':'⌁','Findings':'◈'})[id]}</span><span>{name}</span></button>)}</React.Fragment>)}<div className="rail-foot">Kubernetes attack-path security analysis<br/>FAST NUCES Islamabad · 2026</div></aside><main className="workspace"><div className="page-heading"><div><h1>{page==='Overview'?'K8sGuard Command Centre':page}</h1></div>{result&&!['Runtime Baseline','Policy Review','NetworkPolicy Review'].includes(page)&&<div className="page-actions">
   {page==='Overview'&&<button className="btn-outline" type="button" aria-controls="scan-inputs"
     aria-expanded={scanInputsOpen} onClick={()=>setScanInputsOpen(open=>!open)}>
     {scanInputsOpen ? 'Hide scan options' : 'New scan'}
   </button>}
   <button className="btn-outline" onClick={exportScan}>↓ Export scan JSON</button>
 </div>}</div>
 {error&&<div className="error" role="alert">{error}</div>}
 {loading&&<p role="status">Scanning Kubernetes resources…</p>}
 {page==='Overview'&&<CommandCentre result={result} scanInputsVisible={!result || scanInputsOpen} scanToken={scanToken} onTokenChange={setScanToken}
   loading={loading} onLiveScan={onLiveScan} onFile={onFile} onOpenGraph={openGraphOverview}
   onOpenFindings={openFindings}/>}
 {page==='Policy Review'&&<PolicyReview api={API} onOpenBaseline={()=>openBaseline()}/>}
 {page==='NetworkPolicy Review'&&<NetworkReview api={API} reviewId={networkReviewId} onReviewed={setNetworkReviewId} onOpenBaseline={()=>openBaseline()}/>}
 {page==='Runtime Baseline'&&<RuntimeBaseline api={API} target={runtimeTarget} onReturn={()=>setPage(runtimeTarget.returnPage)}/>}
 {page==='Scans'&&<><CollectionWarnings scan={result}/><section className="console-card"><div className="card-heading"><h2>Latest scan</h2></div>{result?<div className="snapshot"><div className="snapshot-row"><span>Scan ID</span><code>{result.scan_id}</code></div><div className="snapshot-row"><span>Source</span><b>{scanSource}</b></div><div className="snapshot-row"><span>Resources</span><b>{result.resources}</b></div><div className="snapshot-row"><span>Collection warnings</span><b>{result.collection_errors?.length||0}</b></div><button className="btn-outline full" onClick={()=>openFindings()}>View findings →</button>
 </div>:<div className="no-record"><button className="btn-outline" onClick={()=>setPage('Overview')}>Open scan inputs →</button></div>}</section></>}
 {page==='Attack Graph'&&<AttackGraph key={graphData.scan_id || 'sample'} scan={graphData}
   focusTarget={graphFocus} isSample={!activeGraph} onOpenBaseline={openBaseline}
   analysisSummary={<details className="hg-analysis"><summary>Additional analysis</summary><div className="overview-bottom"><section className="console-card"><div className="card-heading"><h2>Candidate paths</h2></div>{groupedPaths.length?groupedPaths.map(g=><details key={g.key} className="investigate-group"><summary><b>{g.rule}</b><span>{g.items.length} candidate{g.items.length===1?'':'s'}</span></summary><p>{g.description}</p>{g.items.slice(0,30).map((item,i)=><button key={item.id||i} className="investigate-entry" onClick={()=>{setGraphFocus({type:'node',id:(item.nodes||[])[0],nonce:Date.now()});setPage('Attack Graph')}}>{(item.nodes||[]).join(' → ')||item.resource||`Candidate ${i+1}`} ↗</button>)}</details>):<div className="no-record">No candidate paths detected.</div>}</section><section className="console-card"><div className="card-heading"><h2>Security assessments & CIS checks</h2></div><div className="investigate-summary"><b>{graphAssessments.filter(a=>a.classification==='detected_risky_configuration').length} risky assessments</b><span>{graphAssessments.filter(a=>a.classification==='conditional_review').length} require review</span></div>{graphAssessments.slice(0,20).map(a=><button className="investigate-entry" key={a.id} onClick={()=>showAssessment(a)}><b>{a.rule}</b><small>{a.resource} · {a.severity} · inspect evidence ↗</small></button>)}<h3 className="investigate-subtitle">CIS checks (static)</h3>{groupedCis.slice(0,15).map(g=><details className="investigate-group" key={g.key}><summary><b>{g.rule}</b><span>{g.status} · {g.items.length} resources</span></summary>{g.items.slice(0,20).map((c,i)=><div className="investigate-entry" key={i}>{c.resource}</div>)}</details>)}</section></div></details>} />}
 {page==='Findings'&&<ScanFindings scan={result} selectedId={findingId} onSelect={setFindingId} onOpenGraph={openFindingGraph} onOpenBaseline={openBaseline} onOpenScans={()=>setPage(result?'Scans':'Overview')}/>}
 {page==='Cross-Namespace'&&<CrossNamespace scan={result} onOpenScans={()=>setPage('Overview')}/>}
 </main></div>{showIntro&&<LaunchScreen onFinish={()=>setShowIntro(false)}/>}</>
}
createRoot(document.getElementById('root')).render(<App/>);
