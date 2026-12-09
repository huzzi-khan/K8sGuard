import React from 'react';
import './policy-review.scss';

export const words = value => value?.replaceAll('_', ' ') || 'Unknown';

export async function requestJson(url, options) {
  let response;
  try {
    response = await fetch(url, options);
  } catch (error) {
    if (error.name === 'AbortError') throw error;
    throw new Error('Could not reach the K8sGuard API.');
  }
  const data = await response.json().catch(() => undefined);
  if (!response.ok) {
    const error = new Error(typeof data?.detail === 'string' ? data.detail : `Request failed (HTTP ${response.status}).`);
    error.status = response.status;
    throw error;
  }
  if (data === undefined) throw new Error('The API returned an unreadable response.');
  return data;
}

export function Status({tone = 'neutral', children}) {
  return <span className="pr-status" data-tone={tone}>{children}</span>;
}

export function ObservationWindow({window}) {
  const stamp = value => value.replace('T', ' ').replace(/(?:Z|\+00:00)$/, ' UTC');
  return <span className="pr-window">
    <time dateTime={window.start_inclusive}>{stamp(window.start_inclusive)}</time>
    <span aria-hidden="true">→</span><span className="pr-visually-hidden">to</span>
    <time dateTime={window.end_exclusive}>{stamp(window.end_exclusive)}</time>
  </span>;
}

export function UnifiedDiff({text, label}) {
  return <pre className="pr-diff" tabIndex={0} aria-label={label}><code>
      {text.trimEnd().split('\n').map((line, index) => {
        const kind = line.startsWith('---') || line.startsWith('+++') || line.startsWith('@@') ? 'context'
          : line.startsWith('-') ? 'removed' : line.startsWith('+') ? 'added' : 'unchanged';
        return <span key={index} data-diff={kind}>{line}{'\n'}</span>;
      })}
    </code></pre>;
}

export function ReviewInputs({id, review, open, onToggle, busy, onOpenBaseline, onSubmit, children}) {
  return <section className="console-card pr-compact-inputs" aria-label="Review inputs" aria-busy={busy}>
    <div className="pr-compact-heading">
      {review ? <div className="pr-compact-window"><strong>Review window</strong>
        <ObservationWindow window={review.observation_window}/></div> : <h2>Start a review</h2>}
      <div className="pr-compact-actions">
        {onOpenBaseline && <button type="button" className="btn-outline" onClick={onOpenBaseline}>Runtime Baseline</button>}
        {review && <button type="button" className="btn-outline" aria-controls={id} aria-expanded={open}
          onClick={onToggle}>{open ? 'Hide inputs' : 'New review'}</button>}
      </div>
    </div>
    <form id={id} className="pr-compact-form" hidden={Boolean(review) && !open} onSubmit={onSubmit}>{children}</form>
  </section>;
}

export function ReviewCount({label, count, tone, selected, onClick}) {
  const content = <><strong>{count}</strong><span>{label}</span></>;
  return onClick
    ? <button type="button" className="pr-count" data-tone={tone} aria-pressed={selected} onClick={onClick}>{content}</button>
    : <div className="pr-count" data-tone={tone}>{content}</div>;
}
