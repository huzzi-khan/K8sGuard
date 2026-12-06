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
