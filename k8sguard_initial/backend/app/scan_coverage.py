"""Coverage metadata for Module A scan results."""
from collections import Counter
from datetime import datetime, timezone


def scan_started_at() -> str:
    return datetime.now(timezone.utc).isoformat()


def manifest_coverage(docs: list[dict], scanned_at: str) -> dict:
    counts = Counter((obj['apiVersion'], obj['kind']) for obj in docs)
    return {
        'source': 'manifest_upload',
        'scope': 'submitted_manifests',
        'scanned_at': scanned_at,
        'resource_types': [
            {'api_version': version, 'kind': kind, 'status': 'provided', 'count': count}
            for (version, kind), count in sorted(counts.items())
        ],
    }
