"""Durable bounded HTTPS crawl execution with fail-closed request accounting."""
from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
import http.client
import json
from pathlib import Path
import sqlite3
import sys
import time
import uuid
from urllib.parse import urlsplit

import sirr_crawl as c
import sirr_discovery as d
import sirr_frontier as f
import sirr_web_audit as w

VERSION = '0.14.0'


@contextmanager
def tx(path):
    with closing(sqlite3.connect(Path(path).resolve().as_uri() + '?mode=rw', uri=True, timeout=5)) as db:
        db.row_factory = sqlite3.Row
        with db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('PRAGMA user_version').fetchone()[0] != 14:
                raise ValueError('Unsupported execution database')
            yield db


def initialize(path, root, budget=25, depth=2, delay=2, frontier=None):
    root = c.safe_url(root)
    f.integer(budget, 2, 25)
    f.integer(depth, 0, 4)
    f.integer(delay, 1, 30)
    if not root or urlsplit(root).path == '/robots.txt':
        raise ValueError('Supported HTTPS page required')
    seeds = [root]
    if frontier is not None:
        with f.transaction(frontier) as (source, scope, _):
            if scope != root:
                raise ValueError('Frontier root mismatch')
            for (address,) in source.execute("SELECT url FROM queue WHERE state='pending' AND url<>? ORDER BY url LIMIT ?", (root, budget-2)):
                if c.safe_url(address) != address or d.origin(address) != d.origin(root) or urlsplit(address).path == '/robots.txt':
                    raise ValueError('Invalid frontier seed')
                seeds.append(address)
    with Path(path).open('xb'):
        pass
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript('''CREATE TABLE job (root TEXT NOT NULL, budget INTEGER NOT NULL, depth INTEGER NOT NULL,
 delay INTEGER NOT NULL, state TEXT NOT NULL, token TEXT, reason TEXT, html_bytes INTEGER NOT NULL DEFAULT 0,
 links INTEGER NOT NULL DEFAULT 0);
CREATE TABLE queue (url TEXT PRIMARY KEY, depth INTEGER NOT NULL, state TEXT NOT NULL, status INTEGER, html TEXT);
CREATE TABLE journal (id INTEGER PRIMARY KEY, url TEXT NOT NULL, kind TEXT NOT NULL, outcome TEXT NOT NULL, status INTEGER);
PRAGMA user_version=14;''')
        db.execute("INSERT INTO job(root,budget,depth,delay,state) VALUES (?,?,?,?,'ready')", (root,budget,depth,delay))
        db.executemany("INSERT INTO queue(url,depth,state) VALUES (?,0,'pending')", [(u,) for u in seeds])


def job(db):
    rows = db.execute('SELECT * FROM job LIMIT 2').fetchall()
    if len(rows) != 1:
        raise ValueError('Invalid job')
    j = rows[0]
    if c.safe_url(j['root']) != j['root'] or not j['root']:
        raise ValueError('Invalid job root')
    f.integer(j['budget'], 2, 25)
    f.integer(j['depth'], 0, 4)
    f.integer(j['delay'], 1, 30)
    return j



@contextmanager
def read_tx(path):
    with closing(sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True, timeout=5)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA trusted_schema=OFF')
        with db:
            db.execute('BEGIN')
            if db.execute('PRAGMA user_version').fetchone()[0] != 14:
                raise ValueError('Unsupported execution database')
            yield db


def audit_state(db):
    """Check bounded local job invariants in the caller's transaction."""
    j = job(db)
    root = j['root']; robots = 'https://' + urlsplit(root).netloc + '/robots.txt'
    def require(condition, message):
        if not condition:
            raise ValueError('Execution integrity: ' + message)
    require(root != robots, 'invalid root')
    require(j['state'] in ('ready','running','stopped'), 'invalid state')
    require((isinstance(j['token'],str) and bool(j['token'])) if j['state']=='running' else j['token'] is None, 'invalid ownership marker')
    require(j['reason'] is None if j['state']=='running' else j['reason'] in (None,'step_limit','cancelled','run_deadline') if j['state']=='ready' else j['reason'] in ('queue_exhausted','request_budget','robots_blocked_root','server_backpressure','resource_budget','capture_error'), 'invalid stop reason')
    rows = db.execute('SELECT * FROM queue ORDER BY url LIMIT 25').fetchall()
    journal = db.execute('SELECT * FROM journal ORDER BY id LIMIT 26').fetchall()
    require(1 <= len(rows) <= j['budget']-1 and len(journal)<=j['budget'], 'request or queue budget')
    pages = {}; size = links = 0
    for q in rows:
        url, state, status, body = q['url'], q['state'], q['status'], q['html']
        require(isinstance(url,str) and c.safe_url(url)==url and d.origin(url)==d.origin(root) and url!=robots, 'queue scope')
        require(type(q['depth']) is int and 0<=q['depth']<=j['depth'], 'queue depth')
        require(state in ('pending','blocked','inflight','unknown','observed'), 'queue state')
        require((type(status) is int and 100<=status<=599) if state=='observed' else status is None, 'queue status')
        if body is not None:
            require(state=='observed' and status==200 and isinstance(body,str), 'HTML without successful observation')
            length=len(body.encode('utf-8'))
            require(length<=c.BODY_LIMIT, 'body budget')
            size+=length; parser=d.Page(); parser.feed(body); parser.close()
            links+=len(parser.links)+len(parser.canonicals)
        pages[url]=q
    require(root in pages and pages[root]['depth']==0, 'root missing')
    require(size==j['html_bytes'] and size<=c.TOTAL_HTML and links==j['links'] and links<=d.MAX_LINKS, 'retained resource accounting')
    attempted=set(); policy=False; pending=0; uncertain=0
    for pos, entry in enumerate(journal,1):
        url, kind, outcome, status = entry['url'], entry['kind'], entry['outcome'], entry['status']
        require(entry['id']==pos and kind in ('robots','page') and outcome in ('observed','reserved','unknown'), 'journal identity or state')
        require((type(status) is int and 100<=status<=599) if outcome=='observed' else status is None, 'journal status')
        if outcome!='observed':
            require(pos==len(journal), 'unsettled request is not final')
            require(j['state']=='running' if outcome=='reserved' else j['state']=='stopped' and j['reason']=='capture_error', 'unsettled job state')
            pending+=outcome=='reserved'; uncertain+=outcome=='unknown'
        if kind=='robots':
            require(url==robots and (outcome!='observed' or status==200), 'robots identity or status')
            policy=outcome=='observed'
        else:
            require(policy and url in pages and url not in attempted, 'page reservation without preflight or duplicate')
            attempted.add(url); q=pages[url]
            require(q['state']==('inflight' if outcome=='reserved' else outcome) and q['status']==status, 'journal/queue mismatch')
            if status in (429,503):
                require(pos==len(journal) and (j['state']=='running' or (j['state']=='stopped' and j['reason']=='server_backpressure')), 'backpressure not terminal')
    require(attempted=={url for url,q in pages.items() if q['state'] in ('observed','unknown','inflight')}, 'unaccounted page observation')
    if j['state']=='ready':
        require(not pending and not uncertain and j['budget']-len(journal)>=2 and any(q['state']=='pending' for q in rows), 'invalid resume state')
    return {'schema':'sirr-engine-audit/1','integrity':'pass','root':root,'state':j['state'],
            'budget':j['budget'],'requests_reserved':len(journal),'page_reservations':len(attempted),
            'unsettled_reservations':pending,'unknown_outcomes':uncertain,'html_bytes':size,'links':links,
            'queue':{state:sum(q['state']==state for q in rows) for state in ('pending','blocked','inflight','unknown','observed')},
            'note':'Local logical consistency only; running may be active or interrupted. No proof of delivery, authorization or policy provenance.'}


def audit(path):
    with read_tx(path) as db:
        if db.execute('PRAGMA quick_check').fetchall()[0][0]!='ok':
            raise ValueError('SQLite integrity check failed')
        return audit_state(db)


def owned(db, token):
    j = job(db)
    if j['state'] != 'running' or j['token'] != token:
        raise ValueError('Execution ownership lost')
    return j


def status(path):
    with tx(path) as db:
        j = job(db)
        counts = dict(db.execute('SELECT state,count(*) FROM queue GROUP BY state'))
        journal = [dict(row) for row in db.execute('SELECT * FROM journal ORDER BY id')]
        return {'schema':'sirr-engine/1', 'root':j['root'], 'state':j['state'], 'reason':j['reason'],
                'budget':j['budget'], 'requests_reserved':len(journal), 'queue':counts, 'journal':journal}


def reserve(path, token, address, kind):
    with tx(path) as db:
        j = owned(db, token)
        if c.safe_url(address) != address or d.origin(address) != d.origin(j['root']):
            raise ValueError('Request outside scope')
        if db.execute('SELECT count(*) FROM journal').fetchone()[0] >= j['budget']:
            raise ValueError('Request budget exhausted')
        if kind == 'page':
            cur = db.execute("UPDATE queue SET state='inflight' WHERE url=? AND state='pending'", (address,))
            if cur.rowcount != 1:
                raise ValueError('Page not pending')
        return db.execute("INSERT INTO journal(url,kind,outcome) VALUES (?,?,'reserved')", (address,kind)).lastrowid


class PauseRun(Exception):
    """Cooperative stop before reserving another request."""


def run(path, *, authorized=False, steps=5, fetcher=c.fetch_one, sleeper=time.sleep,
        cancel=None, max_run_seconds=None):
    if authorized is not True:
        raise ValueError('Explicit authorization required')
    f.integer(steps, 1, 24)
    if max_run_seconds is not None:
        f.integer(max_run_seconds, 1, 3600)
    if cancel is not None and not callable(cancel):
        raise ValueError('Cancel must be callable')
    started = time.monotonic()

    def checkpoint():
        if cancel is not None and cancel():
            raise PauseRun('cancelled')
        if max_run_seconds is not None and time.monotonic() - started >= max_run_seconds:
            raise PauseRun('run_deadline')

    def before_request(interval):
        checkpoint()
        sleeper(interval)
        checkpoint()

    token = uuid.uuid4().hex
    with tx(path) as db:
        j = job(db)
        audit_state(db)
        if j['state'] != 'ready':
            raise ValueError('Job is not ready; interrupted jobs are never automatically replayed')
        if j['budget'] - db.execute('SELECT count(*) FROM journal').fetchone()[0] < 2:
            raise ValueError('Insufficient budget for robots and page')
        root, interval = j['root'], j['delay']
        db.execute("UPDATE job SET state='running',token=?,reason=NULL", (token,))
    reason = 'step_limit'
    request_id = None
    try:
        robots = 'https://' + urlsplit(root).netloc + '/robots.txt'
        before_request(interval)
        request_id = reserve(path, token, robots, 'robots')
        response = fetcher(robots, 8)
        if response.url != robots:
            raise ValueError('Unexpected robots identity')
        blocked, policy_delay = c.robots_policy(response)
        interval = max(interval, policy_delay)
        with tx(path) as db:
            owned(db, token)
            db.execute("UPDATE journal SET outcome='observed',status=? WHERE id=?", (response.status,request_id))
            db.execute('UPDATE job SET delay=?', (interval,))
        request_id = None
        def permitted(address):
            return not any(urlsplit(address).path.startswith(p) for p in blocked)
        if not permitted(root):
            reason = 'robots_blocked_root'
        else:
            for _ in range(steps):
                with tx(path) as db:
                    j = owned(db, token)
                    used = db.execute('SELECT count(*) FROM journal').fetchone()[0]
                    if used >= j['budget']:
                        reason = 'request_budget'; break
                    candidates = db.execute("SELECT url,depth FROM queue WHERE state='pending' ORDER BY depth,url<>?,url", (root,)).fetchall()
                    for candidate in candidates:
                        if not permitted(candidate['url']):
                            db.execute("UPDATE queue SET state='blocked' WHERE url=?", (candidate['url'],))
                    candidate = next((r for r in candidates if permitted(r['url'])), None)
                    if candidate is None:
                        reason = 'queue_exhausted'; break
                    address, depth = candidate['url'], candidate['depth']
                before_request(interval)
                request_id = reserve(path, token, address, 'page')
                response = fetcher(address, 8)
                if response.url != address or type(response.status) is not int or not 100 <= response.status <= 599:
                    raise ValueError('Unexpected response identity')
                html, targets, links, size = None, set(), 0, 0
                if response.status == 200 and response.headers.get('content-type','').split(';')[0].strip().lower() == 'text/html':
                    size = len(response.body)
                    if size > c.BODY_LIMIT:
                        raise ValueError('Body budget exceeded')
                    html = response.body.decode('utf-8')
                    parser = d.Page(); parser.feed(html); parser.close()
                    links = len(parser.links) + len(parser.canonicals)
                    base = c.safe_url(parser.base, address) if parser.base is not None else address
                    if depth < j['depth'] and base and d.origin(base) == d.origin(root):
                        for href in parser.links:
                            dest = c.safe_url(href, base)
                            if dest and d.origin(dest) == d.origin(root) and dest != robots and permitted(dest):
                                targets.add(dest)
                with tx(path) as db:
                    j = owned(db, token)
                    if j['html_bytes'] + size > c.TOTAL_HTML or j['links'] + links > d.MAX_LINKS:
                        reason = 'resource_budget'; html, size, links, targets = None, 0, 0, set()
                    db.execute("UPDATE queue SET state='observed',status=?,html=? WHERE url=?", (response.status,html,address))
                    db.execute("UPDATE journal SET outcome='observed',status=? WHERE id=?", (response.status,request_id))
                    db.execute('UPDATE job SET html_bytes=html_bytes+?,links=links+?', (size,links))
                    existing = db.execute('SELECT count(*) FROM queue').fetchone()[0]
                    for dest in sorted(targets):
                        if existing >= j['budget']-1:
                            break
                        existing += db.execute("INSERT OR IGNORE INTO queue(url,depth,state) VALUES (?,?,'pending')", (dest,depth+1)).rowcount
                request_id = None
                if response.status in (429,503):
                    reason = 'server_backpressure'; break
                if reason == 'resource_budget':
                    break
    except PauseRun as exc:
        if request_id is not None:
            raise RuntimeError('Pause encountered during an unsettled request') from exc
        reason = str(exc)
    except (OSError, http.client.HTTPException, w.AuditError, ValueError, RecursionError):
        reason = 'capture_error'
        with tx(path) as db:
            owned(db, token)
            if request_id is not None:
                db.execute("UPDATE journal SET outcome='unknown' WHERE id=? AND outcome='reserved'", (request_id,))
                db.execute("UPDATE queue SET state='unknown' WHERE state='inflight'")
    # Unexpected termination leaves the durable running marker and reservation intact.
    with tx(path) as db:
        j = owned(db, token)
        if reason in ('step_limit','cancelled','run_deadline'):
            remaining = j['budget'] - db.execute('SELECT count(*) FROM journal').fetchone()[0]
            if not db.execute("SELECT 1 FROM queue WHERE state='pending' LIMIT 1").fetchone():
                reason = 'queue_exhausted'
            elif remaining < 2:
                reason = 'request_budget'
        db.execute('UPDATE job SET state=?,token=NULL,reason=?', ('ready' if reason in ('step_limit','cancelled','run_deadline') else 'stopped',reason))
    return status(path)


def export(path):
    with read_tx(path) as db:
        audit_state(db)
        j = job(db)
        rows = db.execute("SELECT url,status,html FROM queue WHERE state IN ('observed','unknown','inflight') OR url=? ORDER BY url", (j['root'],)).fetchall()
        return {'schema':'sirr-discovery-input/1','root':j['root'],'pages':[dict(r) for r in rows],
                'collection':{'version':VERSION,'state':j['state'],'reason':j['reason'],
                              'requests_reserved':db.execute('SELECT count(*) FROM journal').fetchone()[0],
                              'note':'Partial snapshot; reservations are not proof of HTTP delivery.'}}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version', action='version', version=VERSION)
    p.add_argument('database', type=Path)
    sub = p.add_subparsers(dest='command', required=True)
    init = sub.add_parser('init'); init.add_argument('root'); init.add_argument('--budget',type=int,default=25); init.add_argument('--depth',type=int,default=2); init.add_argument('--delay',type=int,default=2); init.add_argument('--frontier',type=Path)
    go = sub.add_parser('run'); go.add_argument('--authorized',action='store_true'); go.add_argument('--steps',type=int,default=5); go.add_argument('--max-run-seconds',type=int,help='Cooperative admission deadline; not an in-flight request timeout')
    sub.add_parser('status')
    sub.add_parser('audit')
    out = sub.add_parser('export'); out.add_argument('--output',type=Path,required=True)
    a = p.parse_args(argv)
    try:
        if a.command == 'init':
            initialize(a.database,a.root,a.budget,a.depth,a.delay,a.frontier); result=status(a.database)
        elif a.command == 'run':
            result=run(a.database,authorized=a.authorized,steps=a.steps,max_run_seconds=a.max_run_seconds)
        elif a.command == 'status':
            result=status(a.database)
        elif a.command == 'audit':
            result=audit(a.database)
        else:
            result=export(a.database)
            with a.output.open('x',encoding='utf-8') as stream:
                stream.write(json.dumps(result,indent=2,ensure_ascii=True,allow_nan=False)+'\n')
            return 0
        print(json.dumps(result,indent=2,allow_nan=False))
        return 1 if result.get('reason') in ('capture_error','resource_budget','server_backpressure','robots_blocked_root') else 0
    except (OSError,sqlite3.Error,ValueError) as exc:
        print('Execution failed: '+str(exc),file=sys.stderr); return 2


if __name__ == '__main__':
    raise SystemExit(main())
