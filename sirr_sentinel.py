"""Single-run, opt-in website monitoring and local incident journal."""
from __future__ import annotations

import argparse
import json
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import sirr_evidence as evidence
import sirr_intelligence as intelligence
import sirr_web_audit as audit

VERSION = '0.5.0'
MIN_INTERVAL = 900
GLOBAL_GAP = 120
MAX_TARGETS = 20
WORKER_TIMEOUT = 90
SCHEMA = (
    'CREATE TABLE sentinel_targets (url TEXT PRIMARY KEY, interval INTEGER NOT NULL, enabled INTEGER NOT NULL, policy TEXT NOT NULL)',
    'CREATE TABLE sentinel_attempts (id INTEGER PRIMARY KEY, url TEXT NOT NULL, started INTEGER NOT NULL, state TEXT NOT NULL, observation INTEGER)',
    'CREATE INDEX sentinel_attempt_url ON sentinel_attempts(url,id)',
    'CREATE TABLE sentinel_incidents (url TEXT NOT NULL, signal TEXT NOT NULL, PRIMARY KEY(url,signal))',
    'CREATE TABLE sentinel_events (id INTEGER PRIMARY KEY, attempt INTEGER NOT NULL, url TEXT NOT NULL, signal TEXT NOT NULL, transition TEXT NOT NULL, observed TEXT NOT NULL)',
)


def setup(db):
    for statement in SCHEMA:
        db.execute(statement)


def register(db, url, interval=3600, indexable=False, headers=(), bots=()):
    normalized = audit.target(url).geturl()
    if not normalized.startswith('https://'):
        raise ValueError('Monitoring requires HTTPS')
    if type(interval) is not int or not MIN_INTERVAL <= interval <= 604800:
        raise ValueError('Interval must be 900–604800 seconds')
    if not set(headers) <= set(evidence.HEADERS) or not set(bots) <= set(evidence.BOTS):
        raise ValueError('Unsupported policy signal')
    if db.execute('SELECT COUNT(*) FROM sentinel_targets').fetchone()[0] >= MAX_TARGETS:
        raise ValueError('Target limit reached')
    policy = {'indexable': bool(indexable), 'headers': sorted(set(headers)), 'bots': sorted(set(bots))}
    db.execute('INSERT INTO sentinel_targets VALUES(?,?,1,?)', (normalized, interval, json.dumps(policy)))
    return normalized


def enable(db, url, enabled):
    normalized = audit.target(url).geturl()
    if db.execute('UPDATE sentinel_targets SET enabled=? WHERE url=?', (int(enabled), normalized)).rowcount != 1:
        raise ValueError('Target not registered')


def due(db, now):
    last = db.execute('SELECT MAX(started) FROM sentinel_attempts').fetchone()[0]
    if last is not None and now < last + GLOBAL_GAP:
        return None
    return db.execute('''SELECT t.*, MAX(a.started) AS last_attempt FROM sentinel_targets t
        LEFT JOIN sentinel_attempts a ON a.url=t.url WHERE t.enabled=1 GROUP BY t.url
        HAVING last_attempt IS NULL OR last_attempt + t.interval <= ?
        ORDER BY COALESCE(last_attempt + t.interval,0), t.url LIMIT 1''', (now,)).fetchone()


def claim(db, now):
    intelligence.verify(db)
    row = due(db, now)
    if row is None:
        return None
    db.execute("UPDATE sentinel_attempts SET state='abandoned' WHERE state='started'")
    ident = db.execute("INSERT INTO sentinel_attempts(url,started,state) VALUES(?,?,'started')", (row['url'], now)).lastrowid
    return {'id': ident, 'url': row['url'], 'policy': json.loads(row['policy'])}


def transition(db, attempt, signal, result):
    url = attempt['url']
    opened = db.execute('SELECT 1 FROM sentinel_incidents WHERE url=? AND signal=?', (url, signal)).fetchone() is not None
    if result in ('fail', 'unknown') and not opened:
        db.execute('INSERT INTO sentinel_incidents VALUES(?,?)', (url, signal))
        event = 'opened'
    elif result == 'pass' and opened:
        db.execute('DELETE FROM sentinel_incidents WHERE url=? AND signal=?', (url, signal))
        event = 'resolved'
    else:
        return
    db.execute('INSERT INTO sentinel_events(attempt,url,signal,transition,observed) VALUES(?,?,?,?,?)',
               (attempt['id'], url, signal, event, result))


def capture(url):
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp) / 'capture.json'
        worker = Path(__file__).resolve().with_name('sirr_web_audit.py')
        proc = subprocess.run([sys.executable, '-I', str(worker), url, '--timeout', '8', '--output', str(output)],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=WORKER_TIMEOUT, check=False)
        if proc.returncode not in (0, 1):
            raise ValueError('Capture worker failed')
        return evidence.unpack(evidence.read_json(output))


def finish(db, attempt, report=None):
    row = db.execute('SELECT state,url FROM sentinel_attempts WHERE id=?', (attempt['id'],)).fetchone()
    if row is None or row['state'] != 'started' or row['url'] != attempt['url']:
        raise ValueError('Attempt no longer active; result discarded')
    if report is None:
        transition(db, attempt, 'capture.failure', 'fail')
        db.execute("UPDATE sentinel_attempts SET state='failed' WHERE id=?", (attempt['id'],))
        return {'attempt': attempt['id'], 'state': 'failed'}
    if evidence.validate(report)['requested_url'] != attempt['url']:
        raise ValueError('Capture target mismatch')
    policy = attempt['policy']
    gate = evidence.evaluate(report, policy['indexable'], policy['headers'], policy['bots'])
    observation = intelligence.ingest(db, report)
    transition(db, attempt, 'capture.failure', 'pass')
    for finding in gate['findings']:
        transition(db, attempt, finding['id'], finding['result'])
    db.execute("UPDATE sentinel_attempts SET state='completed',observation=? WHERE id=?", (observation['id'], attempt['id']))
    return {'attempt': attempt['id'], 'state': 'completed', 'observation': observation, 'policy': gate}


def run_once(path, capture_fn=capture, clock=time.time):
    with intelligence.connect(path, write=True) as db:
        attempt = claim(db, int(clock()))
    if attempt is None:
        return {'state': 'not_due'}
    try:
        report = evidence.validate(capture_fn(attempt['url']))
        if report['requested_url'] != attempt['url']:
            raise ValueError('Capture target mismatch')
    except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError, audit.AuditError):
        report = None
    with intelligence.connect(path, write=True) as db:
        return finish(db, attempt, report)


def status(db, now):
    candidate = due(db, now)
    return {'next_due_target': candidate['url'] if candidate else None,
            'targets': [dict(r) for r in db.execute('SELECT * FROM sentinel_targets ORDER BY url')],
            'attempt_counts': {r[0]: r[1] for r in db.execute('SELECT state,COUNT(*) FROM sentinel_attempts GROUP BY state')},
            'open_incidents': [dict(r) for r in db.execute('SELECT * FROM sentinel_incidents ORDER BY url,signal')]}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version', action='version', version=VERSION)
    p.add_argument('--db', type=Path, required=True)
    sub = p.add_subparsers(dest='command', required=True)
    sub.add_parser('setup')
    add = sub.add_parser('register'); add.add_argument('url'); add.add_argument('--interval', type=int, default=3600)
    add.add_argument('--indexable', action='store_true')
    add.add_argument('--require-header', choices=evidence.HEADERS, action='append', default=[])
    add.add_argument('--require-bot', choices=evidence.BOTS, action='append', default=[])
    for name in ('pause', 'resume'):
        sub.add_parser(name).add_argument('url')
    sub.add_parser('run').add_argument('--allow-network', action='store_true', required=True)
    sub.add_parser('status')
    sub.add_parser('alerts').add_argument('--limit', type=int, default=50)
    args = p.parse_args(argv)
    try:
        if args.command == 'run':
            result = run_once(args.db)
        else:
            with intelligence.connect(args.db, write=args.command in ('setup','register','pause','resume')) as db:
                if args.command == 'setup':
                    setup(db); result = {'initialized': True}
                elif args.command == 'register':
                    result = {'registered': register(db, args.url, args.interval, args.indexable, args.require_header, args.require_bot)}
                elif args.command in ('pause','resume'):
                    enable(db, args.url, args.command == 'resume'); result = {'updated': True}
                elif args.command == 'status':
                    result = status(db, int(time.time()))
                else:
                    if not 1 <= args.limit <= 500:
                        raise ValueError('Limit must be 1–500')
                    result = [dict(r) for r in db.execute('SELECT * FROM sentinel_events ORDER BY id DESC LIMIT ?', (args.limit,))]
        print(json.dumps(result, ensure_ascii=True, indent=2, allow_nan=False))
        return 1 if isinstance(result, dict) and result.get('state') == 'failed' else 0
    except (OSError, sqlite3.Error, ValueError, TypeError, RecursionError, audit.AuditError) as exc:
        print('Sentinel failed: '+str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
