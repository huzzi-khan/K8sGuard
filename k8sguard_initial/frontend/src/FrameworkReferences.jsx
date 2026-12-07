import React from 'react';
import './framework-references.scss';

const relationships = {
  potential_behavior: 'Potential behavior',
  relevant_condition: 'Relevant condition',
};

export default function FrameworkReferences({item}) {
  const techniques = (item.mitre_attack || []).filter(mapping => relationships[mapping.relationship]);
  const indicators = (item.cis_kubernetes || []).filter(mapping => mapping.mapping_status === 'local_static_indicator');

  return <section className="framework-references" aria-label="Framework references">
    {!(techniques.length || indicators.length) && <p>No framework reference for this finding. Review the source evidence above.</p>}
    {techniques.map(mapping => <article key={mapping.technique_id} data-framework="attack">
      <div className="framework-reference-title">
        <strong>{mapping.technique_id} · {mapping.name}</strong>
        <span>{relationships[mapping.relationship]}</span>
      </div>
      <p>{mapping.rationale}</p>
      <p>{mapping.limits}</p>
      <a href={mapping.url} target="_blank" rel="noreferrer">MITRE ATT&amp;CK source</a>
    </article>)}
    {indicators.map(mapping => <article key={mapping.topic} data-framework="cis">
      <div className="framework-reference-title">
        <strong>{mapping.topic}</strong>
        <span>Local static indicator · CIS unassessed</span>
      </div>
      <p>{mapping.rationale}</p>
      <p>{mapping.limits}</p>
      <p>Lab reference edition {mapping.benchmark} v{mapping.reference_edition}, {mapping.reference_distribution}
        {' '}{mapping.reference_versions.join('–')}.</p>
      <a href={mapping.reference_scope_url} target="_blank" rel="noreferrer">CIS release and version scope</a>
    </article>)}
  </section>;
}
