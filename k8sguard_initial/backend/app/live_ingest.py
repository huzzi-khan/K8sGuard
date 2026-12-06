"""Follow private Kubernetes Metadata audit and Falco JSONL exports."""
import argparse
import glob
import gzip
import hashlib
import io
import json
import os
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import audit_replay, falco_baseline
from .evidence_store import encoded, transaction

MAX_LINE = 1024 * 1024
MAX_GENERATION = 64 * 1024 * 1024


def utc(instant):
    return instant.astimezone(timezone.utc).isoformat(timespec='microseconds')


def source_health(db, kind, source):
    row = db.execute('SELECT payload FROM sources WHERE kind = ? AND source = ?', (kind, source)).fetchone()
    if row is None:
        return {'status': 'unconfigured', 'capture_gaps': 0, 'malformed': 0, 'unsupported': 0,
                'expired_on_arrival': 0}
    return json.loads(row[0])


def anchor(stream, offset):
    stream.seek(max(0, offset - 256))
    return hashlib.sha256(stream.read(min(offset, 256))).hexdigest()


def read_record(stream):
    line = stream.readline(MAX_LINE + 1)
    if len(line) > MAX_LINE:
        while line and not line.endswith(b'\n'):
            line = stream.readline(MAX_LINE + 1)
        return line.endswith(b'\n'), None
    return line.endswith(b'\n'), line


def save_event(db, kind, source, line, health, cutoff, cri=False):
    try:
        if line is None:
            raise ValueError('Source record exceeds limit')
        if not line.strip():
            return
        if kind == 'audit':
            row, hint = audit_replay.normalize_line(line)
            instant = audit_replay.timestamp(row['timestamp'])
            key = encoded([row['audit_id'], row['stage']])
        else:
            if cri:
                _, channel, boundary, line = line.split(b' ', 3)
                if boundary == b'P' or b'syscall event drop' in line.lower():
                    health['capture_gaps'] += 1
                    return
                if boundary != b'F':
                    raise ValueError('Invalid CRI record boundary')
                if channel == b'stderr' and not line.startswith(b'{'):
                    health['unsupported'] += 1
                    return
                if line.startswith(b'{'):
                    document = json.loads(line)
                    if (isinstance(document, dict) and 'rule' not in document
                            and 'level' in document and ('msg' in document or 'message' in document)):
                        health['unsupported'] += 1
                        return
            normalized = falco_baseline.normalize_line(line, source)
            if normalized is None:
                health['unsupported'] += 1
                return
            instant, row = normalized
            key, hint = encoded(row), None
    except (ValueError, RecursionError):
        health['malformed'] += 1
        return
    if utc(instant) < cutoff:
        health['expired_on_arrival'] += 1
        return
    db.execute('INSERT OR IGNORE INTO events VALUES(?, ?, ?, ?, ?, ?)',
               (kind, source, utc(instant), key, encoded(row), encoded(hint)))


def poll(path, kind, source, active, rotations=(), *, retention=timedelta(days=7), now=None):
    """Follow local append-only JSONL files and retained siblings."""
    active = Path(active)
    candidates = {Path(p) for pattern in rotations for p in glob.glob(pattern)} | {active}

    def open_file(candidate):
        stream = candidate.open('rb')
        stat = os.fstat(stream.fileno())
        return stream, (stat.st_dev, stat.st_ino), stat.st_size

    return poll_files(path, kind, source, active, candidates, open_file, retention, now)


def poll_files(path, kind, source, active, candidates, open_file, retention, now=None, cri=False):
    """Read available generations and checkpoint complete lines in one commit."""
    if kind not in {'audit', 'falco'} or not source.strip() or retention <= timedelta():
        raise ValueError('Expected a configured source and positive retention')
    now = now or datetime.now(timezone.utc)
    with transaction(path) as db:
        health = source_health(db, kind, source)
        cutoff = max(utc(now - retention), health.get('retained_since', ''))
        current = None
        seen = set()
        unreadable = active is None
        for candidate in sorted(candidates):
            try:
                stream, file_id, size = open_file(candidate)
            except (OSError, subprocess.SubprocessError):
                unreadable = True
                continue
            with stream:
                if candidate == active:
                    current = list(file_id)
                if file_id in seen:
                    continue
                seen.add(file_id)
                cursor = db.execute('SELECT offset, anchor FROM cursors WHERE kind=? AND source=? AND device=? AND inode=?',
                                    (kind, source, *file_id)).fetchone()
                offset = cursor[0] if cursor else 0
                if cursor and (size < offset or anchor(stream, offset) != cursor[1]):
                    health['capture_gaps'] += 1
                    offset = 0
                stream.seek(offset)
                while True:
                    complete, line = read_record(stream)
                    if not complete:
                        if candidate != active and line != b'':
                            health['capture_gaps'] += 1
                        break
                    save_event(db, kind, source, line, health, cutoff, cri)
                    offset = stream.tell()
                db.execute('INSERT OR REPLACE INTO cursors VALUES(?, ?, ?, ?, ?, ?)',
                           (kind, source, *file_id, offset, anchor(stream, offset)))
        previous = health.get('active')
        if previous and tuple(previous) not in seen and current != previous:
            health['capture_gaps'] += 1
        if unreadable and health['status'] != 'unavailable':
            health['capture_gaps'] += 1
        if not unreadable:
            for device, inode in db.execute('SELECT device, inode FROM cursors WHERE kind=? AND source=?',
                                            (kind, source)).fetchall():
                if (device, inode) not in seen:
                    db.execute('DELETE FROM cursors WHERE kind=? AND source=? AND device=? AND inode=?',
                               (kind, source, device, inode))
        health.update(status='unavailable' if unreadable or current is None else 'reading',
                      active=current, polled_at=utc(now), retained_since=cutoff)
        db.execute('INSERT OR REPLACE INTO sources VALUES(?, ?, ?)', (kind, source, encoded(health)))
        db.execute('DELETE FROM events WHERE kind=? AND source=? AND occurred < ?', (kind, source, cutoff))
        return health


def kind_poll(path, kind, source, retention):
    """Follow the disposable kind node's audit or Falco CRI log generations."""
    from .rbac_admission import LAB_CLUSTER, lab_client

    def node(*args):
        return subprocess.run(
            ['docker', 'exec', f'{LAB_CLUSTER}-control-plane', *args], capture_output=True,
            check=True, timeout=15, env={**os.environ, 'DOCKER_HOST': 'unix:///var/run/docker.sock',
                                         'DOCKER_CONTEXT': ''},
        ).stdout

    paths = {}
    try:
        with lab_client():
            if kind == 'audit':
                glob_expr = 'for p in /var/log/k8sguard-audit/audit*.jsonl /var/log/k8sguard-audit/audit*.jsonl.gz'
            else:
                glob_expr = 'for p in /var/log/pods/falco_falco-*/falco/*.log*'
            listing = node('sh', '-ec', glob_expr + '; do '
                           'if test -f "$p"; then stat -Lc "%d %i %s %Y %n" "$p"; fi; done')
        for line in listing.decode().splitlines():
            dev, ino, size, modified, filename = line.split(' ', 4)
            paths[filename] = (int(dev), int(ino), int(size), int(modified))
    except (OSError, ValueError, subprocess.SubprocessError):
        paths.clear()
    if kind == 'audit':
        active = '/var/log/k8sguard-audit/audit.jsonl'
        active = active if active in paths else None
    else:
        # Kubernetes keeps prior container restart logs alongside the newest
        # stream. The newest unrotated file is the active source.
        active = max((name for name in paths if name.endswith('.log')),
                     key=lambda name: (paths[name][3], int(Path(name).stem)), default=None)

    def open_remote(candidate):
        dev, ino, size, _ = paths[candidate]
        if size > MAX_GENERATION:
            raise OSError('Lab log generation exceeds the collector limit')
        content = node('sh', '-ec', 'exec 3<"$1"; '
                       'test "$(stat -Lc "%d %i" /proc/self/fd/3)" = "$2"; '
                       'head -c "$3" <&3', 'read-log', candidate, f'{dev} {ino}', str(size))
        if len(content) != size:
            raise OSError('Lab log rotated during the read')
        if candidate.endswith('.gz'):
            try:
                with gzip.GzipFile(fileobj=io.BytesIO(content)) as archive:
                    content = archive.read(MAX_GENERATION + 1)
            except EOFError as exc:
                raise OSError('Lab log archive is incomplete') from exc
            if len(content) > MAX_GENERATION:
                raise OSError('Expanded log generation exceeds the collector limit')
        return io.BytesIO(content), (dev, ino), len(content)

    return poll_files(path, kind, source, active, paths, open_remote, retention, cri=kind == 'falco')


def materialize(db, audit_source, falco_source, start, end, snapshot):
    if start >= end or end - start > timedelta(days=7):
        raise ValueError('Provide an ordered observation window of at most seven days')

    def window_events(kind, source):
        return db.execute(
            'SELECT event_key, payload, hint FROM events WHERE kind=? AND source=? AND occurred>=? AND occurred<? '
            'ORDER BY occurred, event_key, payload, hint', (kind, source, utc(start), utc(end)),
        )

    def coverage(kind, source):
        health = source_health(db, kind, source)
        return {
            'ingestion_status': health['status'], 'capture_gaps': health['capture_gaps'],
            'expired_on_arrival': health['expired_on_arrival'],
            'retention_gap': int(health.get('retained_since', utc(end)) > utc(start)),
            'poll_before_window_end': int(health.get('polled_at', '') < utc(end)),
            'last_poll': health.get('polled_at', 'unknown'),
            'malformed_records': health['malformed'], 'unsupported_records': health['unsupported'],
            'cluster_capture_completeness': 'unknown',
        }

    records, hints, conflicts = {}, {}, set()
    for key, payload, hint in window_events('audit', audit_source):
        key = tuple(json.loads(key))
        row = json.loads(payload)
        if records.setdefault(key, row) != row:
            conflicts.add(key)
        hints.setdefault(key, set()).add(json.loads(hint))
    audit_health = coverage('audit', audit_source)
    audit = audit_replay.summarize(records, conflicts, hints, audit_health['malformed_records'],
                                  source=audit_source, start=start, end=end, workload_snapshot=snapshot)
    audit['coverage'].update(audit_health)
    runtime = sorted((json.loads(payload) for _, payload, _ in window_events('falco', falco_source)),
                     key=lambda row: (row['timestamp'], encoded(row)))
    return falco_baseline.correlate(audit, runtime, coverage('falco', falco_source), snapshot, falco_source, end)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', required=True, type=Path)
    for kind in ('audit', 'falco'):
        parser.add_argument(f'--{kind}', type=Path)
        parser.add_argument(f'--{kind}-source', required=True)
        parser.add_argument(f'--{kind}-rotation', action='append', default=[], help='Glob for retained siblings')
    parser.add_argument('--retention-hours', type=int, default=168)
    parser.add_argument('--interval', type=float, default=2)
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--kind', action='store_true', help='Follow verified kind node logs directly')
    args = parser.parse_args()
    if args.interval <= 0 or args.retention_hours <= 0:
        parser.error('Poll interval and retention must be positive')
    if (args.kind and (args.audit or args.falco)) or (not args.kind and not (args.audit and args.falco)):
        parser.error('Select either --kind or both local JSONL paths.')
    while True:
        for kind in ('audit', 'falco'):
            source = getattr(args, f'{kind}_source')
            retention = timedelta(hours=args.retention_hours)
            if args.kind:
                kind_poll(args.db, kind, source, retention)
            else:
                poll(args.db, kind, source, getattr(args, kind), getattr(args, f'{kind}_rotation'),
                     retention=retention)
        if args.once:
            break
        time.sleep(args.interval)


if __name__ == '__main__':
    main()
