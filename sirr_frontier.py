"""Persistent, offline same-origin URL work queue; never performs HTTP requests."""
from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
import json
from pathlib import Path
import sqlite3
import sys
import time
import uuid

from sirr_crawl import safe_url
from sirr_discovery import origin

VERSION = '0.13.0'
CAPACITY = 100_000
MAX_BATCH = 1000
MAX_ATTEMPTS = 3


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f'Expected integer in [{low}, {high}]')
    return value


def initialize(path, root, capacity=CAPACITY):
    root = safe_url(root)
    integer(capacity, 1, CAPACITY)
    if not root:
        raise ValueError('Supported HTTPS root required')
    path = Path(path)
    with path.open('xb'):
        pass
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript('''CREATE TABLE project (root TEXT NOT NULL, capacity INTEGER NOT NULL);
CREATE TABLE queue (url TEXT PRIMARY KEY NOT NULL, state TEXT NOT NULL DEFAULT 'pending'
 CHECK(state IN ('pending','leased','done','failed')), attempts INTEGER NOT NULL DEFAULT 0,
 token TEXT, expires INTEGER);
CREATE INDEX queue_state ON queue(state, url);
CREATE INDEX queue_expiry ON queue(state, expires);
PRAGMA user_version=1;''')
        db.execute('INSERT INTO project VALUES (?,?)', (root, capacity))
        db.execute('INSERT INTO queue(url) VALUES (?)', (root,))


@contextmanager
def transaction(path):
    uri = Path(path).resolve().as_uri() + '?mode=rw'
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
        with db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('PRAGMA user_version').fetchone() != (1,):
                raise ValueError('Unsupported frontier schema')
            rows = db.execute('SELECT root,capacity FROM project LIMIT 2').fetchall()
            if len(rows) != 1 or safe_url(rows[0][0]) != rows[0][0]:
                raise ValueError('Invalid frontier project')
            root, capacity = rows[0]
            integer(capacity, 1, CAPACITY)
            yield db, root, capacity


def enqueue(path, urls):
    """Atomic bounded batch; reject invalid or cross-origin URLs, including duplicates."""
    with transaction(path) as (db, root, capacity):
        items = set()
        for i, value in enumerate(urls, 1):
            if i > MAX_BATCH:
                raise ValueError('Batch limit exceeded')
            address = safe_url(value)
            if not address or origin(address) != origin(root):
                raise ValueError('Unsupported or cross-origin URL')
            items.add(address)
        before = db.execute('SELECT count(*) FROM queue').fetchone()[0]
        db.executemany('INSERT OR IGNORE INTO queue(url) VALUES (?)', [(v,) for v in sorted(items)])
        after = db.execute('SELECT count(*) FROM queue').fetchone()[0]
        if after > capacity:
            raise ValueError('Project capacity exceeded; batch rolled back')
        return {'added': after-before, 'total': after}


def claim(path, limit=100, lease_seconds=300):
    """Reserve a bounded batch atomically; lease is local work ownership, not authorization."""
    integer(limit, 1, MAX_BATCH)
    integer(lease_seconds, 1, 3600)
    with transaction(path) as (db, _, _):
        now = int(time.time())
        db.execute("UPDATE queue SET state=CASE WHEN attempts>=? THEN 'failed' ELSE 'pending' END, token=NULL, expires=NULL WHERE state='leased' AND expires<=?", (MAX_ATTEMPTS, now))
        rows = db.execute("SELECT url FROM queue WHERE state='pending' ORDER BY url LIMIT ?", (limit,)).fetchall()
        token = uuid.uuid4().hex
        expires = now + lease_seconds
        db.executemany("UPDATE queue SET state='leased', attempts=attempts+1, token=?, expires=? WHERE url=?", [(token, expires, r[0]) for r in rows])
        return {'token': token if rows else None, 'expires': expires if rows else None, 'urls': [r[0] for r in rows]}


def settle(path, address, token, success):
    if not isinstance(token, str) or not token or type(success) is not bool:
        raise ValueError('Invalid settlement')
    with transaction(path) as (db, root, _):
        if safe_url(address) != address or origin(address) != origin(root):
            raise ValueError('Invalid scoped URL')
        cur = db.execute("UPDATE queue SET state=?, token=NULL, expires=NULL WHERE url=? AND state='leased' AND token=? AND expires>?", ('done' if success else 'failed', address, token, int(time.time())))
        if cur.rowcount != 1:
            raise ValueError('Unknown, stale or expired lease')


def status(path):
    with transaction(path) as (db, root, capacity):
        counts = dict.fromkeys(('pending', 'leased', 'done', 'failed'), 0)
        counts.update(db.execute('SELECT state,count(*) FROM queue GROUP BY state').fetchall())
        return {'schema': 'sirr-frontier/1', 'root': root, 'capacity': capacity, 'counts': counts, 'total': sum(counts.values())}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version', action='version', version=VERSION)
    p.add_argument('database', type=Path)
    sub = p.add_subparsers(dest='command', required=True)
    init = sub.add_parser('init'); init.add_argument('root'); init.add_argument('--capacity', type=int, default=CAPACITY)
    add = sub.add_parser('enqueue'); add.add_argument('urls', nargs='+')
    lease = sub.add_parser('claim'); lease.add_argument('--limit', type=int, default=100); lease.add_argument('--lease-seconds', type=int, default=300)
    finish = sub.add_parser('settle'); finish.add_argument('url'); finish.add_argument('token'); finish.add_argument('outcome', choices=('done','failed'))
    sub.add_parser('status')
    a = p.parse_args(argv)
    try:
        if a.command == 'init':
            initialize(a.database, a.root, a.capacity); result = status(a.database)
        elif a.command == 'enqueue':
            result = enqueue(a.database, a.urls)
        elif a.command == 'claim':
            result = claim(a.database, a.limit, a.lease_seconds)
        elif a.command == 'settle':
            settle(a.database, a.url, a.token, a.outcome == 'done'); result = status(a.database)
        else:
            result = status(a.database)
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0
    except (OSError, sqlite3.Error, ValueError) as exc:
        print('Frontier failed: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
