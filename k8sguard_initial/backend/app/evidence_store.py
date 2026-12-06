"""SQLite storage for normalized local evidence and immutable review artifacts."""
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

SCHEMA = (
    """CREATE TABLE events (
        kind TEXT, source TEXT, occurred TEXT, event_key TEXT, payload TEXT, hint TEXT,
        PRIMARY KEY(kind, source, event_key, payload, hint)
    ) WITHOUT ROWID""",
    'CREATE INDEX events_window ON events(kind, source, occurred)',
    """CREATE TABLE cursors (
        kind TEXT, source TEXT, device INTEGER, inode INTEGER, offset INTEGER, anchor TEXT,
        PRIMARY KEY(kind, source, device, inode)
    ) WITHOUT ROWID""",
    """CREATE TABLE sources (
        kind TEXT, source TEXT, payload TEXT, PRIMARY KEY(kind, source)
    ) WITHOUT ROWID""",
    """CREATE TABLE artifacts (
        seq INTEGER PRIMARY KEY, kind TEXT NOT NULL, id TEXT NOT NULL, payload TEXT NOT NULL,
        UNIQUE(kind, id)
    )""",
)


def encoded(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'))


@contextmanager
def transaction(path):
    path = Path(path)
    # Create privately before sqlite opens it, and do not follow a symlink.
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    connection = sqlite3.connect(path, timeout=10)
    try:
        with connection:
            connection.execute('BEGIN IMMEDIATE')
            version = connection.execute('PRAGMA user_version').fetchone()[0]
            if version == 0:
                for statement in SCHEMA:
                    connection.execute(statement)
                connection.execute('PRAGMA user_version = 1')
            elif version != 1:
                raise ValueError('Unsupported evidence database schema version')
            yield connection
    finally:
        connection.close()


def configured_path():
    return os.environ.get('K8SGUARD_STATE_DB') or None


def put(connection, kind, identifier, value):
    connection.execute('INSERT INTO artifacts(kind, id, payload) VALUES(?, ?, ?)',
                       (kind, identifier, encoded(value)))


def get(connection, kind, identifier=None):
    if identifier is None:
        row = connection.execute(
            'SELECT payload FROM artifacts WHERE kind = ? ORDER BY seq DESC LIMIT 1', (kind,),
        ).fetchone()
    else:
        row = connection.execute('SELECT payload FROM artifacts WHERE kind = ? AND id = ?',
                                 (kind, identifier)).fetchone()
    return json.loads(row[0]) if row else None
