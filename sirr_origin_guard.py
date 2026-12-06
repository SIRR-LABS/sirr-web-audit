"""Opt-in local coordination of bounded ENGINE jobs for a single HTTPS origin."""
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3
import time
import uuid
from urllib.parse import urlsplit

import sirr_engine as e

CAP = 25
COOLDOWN = 30  # Maximum supported robots crawl-delay.


def origin(root):
    if not isinstance(root, str) or e.c.safe_url(root) != root:
        raise ValueError('Unsupported root')
    return 'https://' + urlsplit(root).netloc.rstrip('.')


def initialize(path, root):
    scope = origin(root)
    with Path(path).open('xb'):
        pass
    with closing(sqlite3.connect(path)) as db, db:
        db.execute('CREATE TABLE guard (origin TEXT NOT NULL, charged INTEGER NOT NULL, state TEXT NOT NULL, token TEXT)')
        db.execute('INSERT INTO guard VALUES (?,0,\'ready\',NULL)', (scope,))
        db.execute('PRAGMA user_version=1')


@contextmanager
def transaction(path, readonly=False):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError('Expected existing trusted guard database')
    with closing(sqlite3.connect(path.resolve().as_uri() + ('?mode=ro' if readonly else '?mode=rw'), uri=True, timeout=5)) as db, db:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN' if readonly else 'BEGIN IMMEDIATE')
        if db.execute('PRAGMA user_version').fetchone() != (1,):
            raise ValueError('Unsupported guard schema')
        rows = db.execute('SELECT origin,charged,state,token FROM guard LIMIT 2').fetchall()
        if len(rows) != 1:
            raise ValueError('Invalid guard state')
        scope, charged, state, token = rows[0]
        if (origin(scope + '/') != scope or type(charged) is not int or not 0 <= charged <= CAP
                or state not in ('ready','held','blocked') or (state == 'held') != bool(token)
                or (state == 'held' and (not isinstance(token,str) or len(token)!=32))
                or (state != 'held' and token is not None)):
            raise ValueError('Invalid guard state')
        yield db, scope, charged, state, token


def status(path):
    with transaction(path, readonly=True) as (_, scope, charged, state, _):
        return {'origin':scope,'state':state,'charged_attempts':charged,'remaining':CAP-charged}


def run_guarded(guard, database, *, authorized=False, steps=5, cancel=None, max_run_seconds=None):
    """Coordinate cooperating runs only. No lease expiry, reset or automatic recovery."""
    if authorized is not True:
        raise ValueError('Explicit authorization required')
    e.f.integer(steps,1,24)
    if max_run_seconds is not None:
        e.f.integer(max_run_seconds,1,3600)
    if cancel is not None and not callable(cancel):
        raise ValueError('Cancel must be callable')
    database = Path(database)
    if database.is_symlink() or not database.is_file() or database.samefile(guard):
        raise ValueError('Expected separate trusted ENGINE database')
    before = e.audit(database)
    if before['state'] != 'ready':
        raise ValueError('ENGINE job not ready')
    allowance = min(steps+1, before['budget']-before['requests_reserved'])
    token = uuid.uuid4().hex
    with transaction(guard) as (db, scope, charged, state, _):
        if origin(before['root']) != scope or state != 'ready' or allowance < 2 or charged+allowance > CAP:
            raise ValueError('Origin unavailable or insufficient shared allowance')
        db.execute("UPDATE guard SET charged=?,state='held',token=?", (charged+allowance,token))
    # A crash, unexpected exception or failed settlement leaves the durable hold intact.
    result = e.run(database, authorized=True, steps=steps, cancel=cancel, max_run_seconds=max_run_seconds)
    after = e.audit(database)
    used = after['requests_reserved']-before['requests_reserved']
    if (after['root'] != before['root'] or after['budget'] != before['budget'] or not 0 <= used <= allowance
            or after['state'] not in ('ready','stopped') or result['state'] != after['state']
            or result['requests_reserved'] != after['requests_reserved'] or after['unsettled_reservations']):
        raise ValueError('Uncertain guarded settlement; hold retained')
    clean = result['reason'] in ('step_limit','cancelled','run_deadline','queue_exhausted','request_budget') and not after['unknown_outcomes']
    if clean and used:
        # Keep the durable hold during the maximum supported cross-job cooldown.
        time.sleep(COOLDOWN)
    with transaction(guard) as (db, scope, current, state, owner):
        if state != 'held' or owner != token or current != charged+allowance or scope != origin(before['root']):
            raise ValueError('Guard ownership lost')
        db.execute('UPDATE guard SET state=?,charged=?,token=NULL', ('ready' if clean else 'blocked',charged+used if clean else current))
    return {'job':result,'guard':status(guard)}
