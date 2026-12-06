import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import live_ingest
from app.evidence_store import transaction
from app.main import app

FIXTURES = Path(__file__).resolve().parents[2] / 'fixtures'
START = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
END = START + timedelta(minutes=1)
SOURCE = 'live-fixture'


def audit_line(identifier):
    event = json.loads((FIXTURES / 'audit_replay.jsonl').read_text().splitlines()[0])
    event.update(auditID=identifier, stage='ResponseComplete', stageTimestamp=START.isoformat(),
                 responseStatus={'code': 200})
    return json.dumps(event).encode() + b'\n'


def test_restart_rotation_late_delivery_and_transaction_rollback(tmp_path, monkeypatch):
    db, active, rotated = (tmp_path / name for name in ('state.db', 'audit', 'audit.1'))
    first, late = audit_line('first'), audit_line('late')
    active.write_bytes(first + late[:-1])

    def poll():
        return live_ingest.poll(db, 'audit', SOURCE, active, [str(rotated)], now=END)

    assert poll()['malformed'] == 0
    with transaction(db) as conn:
        assert conn.execute('SELECT count(*) FROM events').fetchone()[0] == 1

    with active.open('ab') as stream:
        stream.write(b'\n')
    active.rename(rotated)
    active.write_bytes(first)
    with monkeypatch.context() as patch:
        original = live_ingest.save_event

        def interrupted(*args):
            original(*args)
            raise RuntimeError('interrupted')

        patch.setattr(live_ingest, 'save_event', interrupted)
        with pytest.raises(RuntimeError):
            poll()
    assert poll()['capture_gaps'] == 0
    assert poll()['capture_gaps'] == 0
    with transaction(db) as conn:
        assert conn.execute('SELECT count(*) FROM events').fetchone()[0] == 2
        assert conn.execute('PRAGMA user_version').fetchone()[0] == 1
    active.unlink()
    assert poll()['status'] == 'unavailable'
    active.write_bytes(b'broken\n')
    assert poll()['capture_gaps'] > 0
    assert poll()['malformed'] == 1
    live_ingest.poll(db, 'audit', SOURCE, active, now=END + timedelta(days=8))
    with transaction(db) as conn:
        assert conn.execute('SELECT count(*) FROM events').fetchone()[0] == 0


def test_materialized_baseline_survives_api_reopen_and_reports_missing_input(tmp_path, monkeypatch):
    db, active = tmp_path / 'state.db', tmp_path / 'audit'
    monkeypatch.setenv('K8SGUARD_STATE_DB', str(db))
    active.write_bytes(audit_line('first'))
    live_ingest.poll(db, 'audit', SOURCE, active, now=END)
    envelope = {'audit_source': SOURCE, 'falco_source': 'missing-falco',
                'window': {'start_inclusive': START.isoformat(), 'end_exclusive': END.isoformat()},
                'snapshot': {'source': SOURCE, 'captured_at': END.isoformat(), 'items': []}}
    with TestClient(app) as api:
        response = api.post('/api/baselines/materialize', files={'snapshot': ('window.json', json.dumps(envelope))})
    assert response.status_code == 200, response.text
    result = response.json()
    assert result['schema_version'] == 1
    assert result['audit_coverage']['ingestion_status'] == 'reading'
    assert result['falco_coverage']['ingestion_status'] == 'unconfigured'
    assert result['observed_permission_uses'] == 1
    with TestClient(app) as api:
        assert api.get('/api/baselines/current').json() == result
        earlier, = api.get('/api/baselines/history').json()['baselines']
        assert api.get(f"/api/baselines/history/{earlier['id']}").json() == result
        second_end = END + timedelta(minutes=1)
        envelope['window'] = {'start_inclusive': END.isoformat(), 'end_exclusive': second_end.isoformat()}
        envelope['snapshot']['captured_at'] = second_end.isoformat()
        later = api.post('/api/baselines/materialize', files={'snapshot': ('window.json', json.dumps(envelope))})
        assert later.status_code == 200
        newest = api.get('/api/baselines/history').json()['baselines'][0]
        response = api.get('/api/baselines/deviations', params={'reference': earlier['id'], 'observed': newest['id']})
        assert response.status_code == 200
        assert response.json()['observed_coverage']['audit']['poll_before_window_end'] == 1


def test_unsupported_schema_is_preserved(tmp_path):
    import sqlite3

    path = tmp_path / 'future.db'
    with sqlite3.connect(path) as connection:
        connection.execute('PRAGMA user_version = 99')
    with pytest.raises(ValueError, match='Unsupported'):
        with transaction(path):
            pytest.fail('Unsupported schemas must not be opened')
    with sqlite3.connect(path) as connection:
        assert connection.execute('PRAGMA user_version').fetchone()[0] == 99
