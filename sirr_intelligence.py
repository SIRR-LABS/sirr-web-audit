"""Local SQLite history for SIRR WEB AUDIT evidence. No network operations."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sqlite3
import sys
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

import sirr_evidence as evidence

VERSION = '0.3.0'
APP_ID = 0x53495252
GENESIS = '0' * 64
SCHEMA = '''CREATE TABLE observations (
 id INTEGER PRIMARY KEY,
 imported_at TEXT NOT NULL,
 target TEXT NOT NULL,
 envelope TEXT NOT NULL,
 previous_hash TEXT NOT NULL,
 chain_hash TEXT NOT NULL UNIQUE
);
CREATE INDEX observations_target_id ON observations(target, id);'''


def init(path):
    path = Path(path)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript(SCHEMA)
        db.execute(f'PRAGMA application_id={APP_ID}')
        db.execute('PRAGMA user_version=1')


@contextmanager
def connect(path, write=False):
    uri = Path(path).resolve().as_uri() + ('?mode=rw' if write else '?mode=ro')
    db = sqlite3.connect(uri, uri=True, timeout=5)
    db.row_factory = sqlite3.Row
    try:
        db.execute('PRAGMA trusted_schema=OFF')
        if db.execute('PRAGMA application_id').fetchone()[0] != APP_ID or db.execute('PRAGMA user_version').fetchone()[0] != 1:
            raise ValueError('Not a supported SIRR INTELLIGENCE database')
        db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
        yield db
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()


def chain_hash(ident, timestamp, target, digest, previous):
    payload = ['sirr-history/1', ident, timestamp, target, digest, previous]
    return hashlib.sha256(evidence.canonical(payload)).hexdigest()


def decode(row):
    envelope = json.loads(row['envelope'], object_pairs_hook=evidence.unique_object,
                          parse_constant=evidence.reject_constant)
    if not isinstance(envelope, dict) or envelope.get('schema') != evidence.SCHEMA:
        raise ValueError('Stored evidence is not sealed')
    report = evidence.unpack(envelope)
    if report['requested_url'] != row['target']:
        raise ValueError('Stored target mismatch')
    calculated = chain_hash(row['id'], row['imported_at'], row['target'],
                            envelope['sha256'], row['previous_hash'])
    if not hmac.compare_digest(calculated, row['chain_hash']):
        raise ValueError(f'Chain hash mismatch at record {row["id"]}')
    return report, envelope


def verify(db):
    if [x[0] for x in db.execute('PRAGMA quick_check')] != ['ok']:
        raise ValueError('SQLite quick_check failed')
    previous = GENESIS
    count = 0
    for row in db.execute('SELECT * FROM observations ORDER BY id'):
        count += 1
        if row['id'] != count or row['previous_hash'] != previous:
            raise ValueError(f'Broken chain at record {row["id"]}')
        decode(row)
        previous = row['chain_hash']
    return {'verified': True, 'records': count, 'head_sha256': previous}


def ingest(db, value):
    report = evidence.unpack(value)
    envelope = evidence.seal(report)
    state = verify(db)
    target = report['requested_url']
    last = db.execute('SELECT * FROM observations WHERE target=? ORDER BY id DESC LIMIT 1', (target,)).fetchone()
    comparison = evidence.compare(decode(last)[0], report) if last else None
    ident = state['records'] + 1
    stamp = datetime.now(timezone.utc).isoformat(timespec='microseconds')
    previous = state['head_sha256']
    digest = chain_hash(ident, stamp, target, envelope['sha256'], previous)
    db.execute('INSERT INTO observations VALUES(?,?,?,?,?,?)',
               (ident, stamp, target, evidence.canonical(envelope).decode('ascii'), previous, digest))
    return {'id': ident, 'imported_at': stamp, 'target': target, 'chain_sha256': digest,
            'comparison': comparison}


def timeline(db, target, limit=50):
    if not 1 <= limit <= 500:
        raise ValueError('Limit must be 1–500')
    rows = db.execute('SELECT * FROM observations WHERE target=? ORDER BY id DESC LIMIT ?', (target, limit)).fetchall()
    result = []
    for row in rows:
        report, envelope = decode(row)
        last = db.execute('SELECT * FROM observations WHERE target=? AND id<? ORDER BY id DESC LIMIT 1', (target, row['id'])).fetchone()
        comparison = evidence.compare(decode(last)[0], report) if last else None
        result.append({'id': row['id'], 'imported_at': row['imported_at'], 'status': report.get('status'),
                       'sha256': envelope['sha256'], 'chain_sha256': row['chain_hash'],
                       'changes': comparison['counts'] if comparison else None})
    return result


def summary(db, limit=100):
    if not 1 <= limit <= 500:
        raise ValueError('Limit must be 1–500')
    state = verify(db)
    groups = db.execute('SELECT target, COUNT(*) AS records FROM observations GROUP BY target ORDER BY target LIMIT ?', (limit,)).fetchall()
    return {**state, 'target_count': db.execute('SELECT COUNT(DISTINCT target) FROM observations').fetchone()[0],
            'targets': [{'target': r['target'], 'records': r['records'], 'latest': timeline(db, r['target'], 1)[0]} for r in groups]}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version', action='version', version=VERSION)
    p.add_argument('--db', type=Path, required=True, help='Local database path in a trusted directory')
    sub = p.add_subparsers(dest='command', required=True)
    sub.add_parser('init')
    sub.add_parser('verify').add_argument('--expected-head', help='Independently retained chain head')
    sub.add_parser('ingest').add_argument('input', type=Path)
    for name in ('summary', 'timeline'):
        q = sub.add_parser(name)
        if name == 'timeline':
            q.add_argument('target')
        q.add_argument('--limit', type=int, default=50)
    sub.add_parser('export').add_argument('id', type=int)
    args = p.parse_args(argv)
    try:
        if args.command == 'init':
            init(args.db)
            result = {'initialized': True}
        else:
            with connect(args.db, write=args.command == 'ingest') as db:
                if args.command == 'ingest':
                    result = ingest(db, evidence.read_json(args.input))
                elif args.command == 'verify':
                    result = verify(db)
                    if args.expected_head is not None and result['head_sha256'] != args.expected_head:
                        raise ValueError('Chain head differs from expected checkpoint')
                elif args.command == 'summary':
                    result = summary(db, args.limit)
                elif args.command == 'timeline':
                    verify(db)
                    result = timeline(db, args.target, args.limit)
                else:
                    verify(db)
                    row = db.execute('SELECT * FROM observations WHERE id=?', (args.id,)).fetchone()
                    if row is None:
                        raise ValueError('Record not found')
                    result = decode(row)[1]
        print(json.dumps(result, ensure_ascii=True, indent=2, allow_nan=False))
        return 0
    except (OSError, sqlite3.Error, ValueError, TypeError, RecursionError) as exc:
        print('Intelligence failed: '+str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
