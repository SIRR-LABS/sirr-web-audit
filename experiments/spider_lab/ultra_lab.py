"""Checkpointable generated loopback HTTPS experiment; no external targets."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import time
from network_lab import fixture, Clients, body_for, path_for, ROBOTS, MAX_BODY

MAX_PAGES=100_000
MAX_WORKERS=16
MAX_RATE=2000
MAX_BYTES=64_000_000


def bound(value, maximum):
    if type(value) is not int or not 1<=value<=maximum:
        raise ValueError('Invalid fixture bound')


def initialize(path,pages):
    bound(pages,MAX_PAGES)
    with Path(path).open('xb'): pass
    with closing(sqlite3.connect(path)) as db:
        db.executescript('''CREATE TABLE job(pages INTEGER,state TEXT,bytes INTEGER);
        CREATE TABLE sessions(id INTEGER PRIMARY KEY,robots TEXT);
        CREATE TABLE requests(path TEXT PRIMARY KEY,state TEXT,session INTEGER,body BLOB,digest TEXT,title TEXT,error TEXT);
        CREATE INDEX pending ON requests(state,path);
        PRAGMA user_version=1;''')
        with db:
            db.execute("INSERT INTO job VALUES(?,'paused',0)",(pages,))
            db.execute("INSERT INTO requests(path,state) VALUES('/','pending')")


def connect(path,write=False):
    p=Path(path)
    if p.is_symlink() or not p.is_file(): raise ValueError('Expected trusted local database')
    db=sqlite3.connect(p.resolve().as_uri()+('?mode=rw' if write else '?mode=ro'),uri=True,timeout=5)
    if db.execute('PRAGMA user_version').fetchone()[0]!=1:
        db.close(); raise ValueError('Unsupported database')
    return db


def run(path,workers=16,rate=2000,step=MAX_PAGES,fault='none'):
    bound(workers,MAX_WORKERS); bound(rate,MAX_RATE); bound(step,MAX_PAGES)
    if fault not in ('none','backpressure','redirect'): raise ValueError('Unsupported fault')
    with closing(connect(path,True)) as db:
        with db:
            db.execute('BEGIN IMMEDIATE')
            pages,state,total=db.execute('SELECT pages,state,bytes FROM job').fetchone()
            bound(pages,MAX_PAGES)
            if state!='paused' or db.execute("SELECT 1 FROM requests WHERE state='reserved' LIMIT 1").fetchone():
                raise ValueError('Not a clean checkpoint; uncertain requests are never replayed')
            if not 0<=total<=MAX_BYTES: raise ValueError('Invalid storage budget')
            db.execute("UPDATE job SET state='running'")
            session=db.execute("INSERT INTO sessions(robots) VALUES('reserved')").lastrowid
        start=time.perf_counter(); done=0; reason='paused'
        with fixture(pages,fault) as (port,allowed,counts,connections,context):
            clients=Clients(port,allowed,context,rate,True)
            try:
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    _,body,_,_,error=pool.submit(clients.fetch,'/robots.txt').result()
                    with db:
                        db.execute('UPDATE sessions SET robots=? WHERE id=?',('observed' if error is None and body==ROBOTS else 'failed',session))
                    if error is not None or body!=ROBOTS: reason='stopped'
                    else:
                        while done<step:
                            batch=[r[0] for r in db.execute("SELECT path FROM requests WHERE state='pending' ORDER BY path LIMIT ?",(min(workers*4,step-done),))]
                            if not batch: break
                            if total+len(batch)*MAX_BODY>MAX_BYTES: reason='stopped'; break
                            if any(p not in allowed for p in batch): raise ValueError('Invalid fixture path')
                            with db:
                                for p in batch:
                                    if db.execute("UPDATE requests SET state='reserved',session=? WHERE path=? AND state='pending'",(session,p)).rowcount!=1: raise RuntimeError('Reservation invariant failed')
                            results=list(pool.map(clients.fetch,batch))
                            failed=any(r[-1] is not None for r in results)
                            with db:
                                for p,(_,body,title,links,error) in zip(batch,results):
                                    digest=hashlib.sha256(body).hexdigest() if body is not None else None
                                    if db.execute("UPDATE requests SET state=?,body=?,digest=?,title=?,error=? WHERE path=? AND state='reserved' AND session=?",('failed' if error else 'observed',body,digest,title,error,p,session)).rowcount!=1: raise RuntimeError('Settlement invariant failed')
                                    total+=len(body or b'')
                                    if not failed:
                                        db.executemany("INSERT OR IGNORE INTO requests(path,state) VALUES(?,'pending')",((q,) for q in links if q in allowed))
                                db.execute('UPDATE job SET bytes=?',(total,))
                            done+=len(batch)
                            if failed: reason='stopped'; break
            finally: clients.close()
            if reason=='paused' and not db.execute("SELECT 1 FROM requests WHERE state='pending' LIMIT 1").fetchone(): reason='complete'
            expected=Counter(p for (p,) in db.execute('SELECT path FROM requests WHERE session=?',(session,)))
            expected['/robots.txt']=1
            if counts!=expected: reason='stopped'
            if reason=='complete' and db.execute("SELECT count(*) FROM requests WHERE state='observed'").fetchone()[0]!=pages: reason='stopped'
            with db: db.execute('UPDATE job SET state=?',(reason,))
            return {'schema':'sirr-ultra-session/1','session':session,'state':reason,'pages':pages,'workers':workers,'rate':rate,
                    'page_requests':sum(n for p,n in counts.items() if p!='/robots.txt'),'http_requests':sum(counts.values()),
                    'exact_session_requests':counts==expected,'duplicate_page_requests':sum(max(0,n-1) for p,n in counts.items() if p!='/robots.txt'),
                    'tls_connections':connections['accepted_tls'],'minimum_admission_gap_seconds':clients.pacer.minimum_gap,
                    'elapsed_seconds':time.perf_counter()-start,'stored_bytes':total}


def verify(path):
    """Stream stored responses after reopening; no full response collection in memory."""
    with closing(connect(path)) as db:
        db.execute('BEGIN')
        pages,state,total=db.execute('SELECT pages,state,bytes FROM job').fetchone()
        bound(pages,MAX_PAGES)
        verified=actual=errors=0
        for p,status,body,digest,title in db.execute('SELECT path,state,body,digest,title FROM requests'):
            actual+=len(body or b'')
            if status!='observed': continue
            try:
                i=0 if p=='/' else int(p.removeprefix('/p/'))
                ok=(0<=i<pages and p==path_for(i) and body==body_for(i,pages) and hashlib.sha256(body).hexdigest()==digest and title=='Page '+str(i))
            except (ValueError,TypeError): ok=False
            verified+=int(ok); errors+=int(not ok)
        counts=dict(db.execute('SELECT state,count(*) FROM requests GROUP BY state'))
        integrity=db.execute('PRAGMA integrity_check').fetchone()[0]
        return {'schema':'sirr-ultra-verification/1','state':state,'pages':pages,'verified_pages':verified,'invalid_bodies':errors,'request_states':counts,
                'stored_bytes':actual,'byte_count_matches':actual==total,'sqlite_integrity':integrity,
                'complete':state=='complete' and counts=={'observed':pages} and verified==pages and actual==total and integrity=='ok'}


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('database',type=Path)
    sub=p.add_subparsers(dest='action',required=True)
    init=sub.add_parser('init'); init.add_argument('--pages',type=int,default=MAX_PAGES)
    go=sub.add_parser('run'); go.add_argument('--workers',type=int,default=MAX_WORKERS); go.add_argument('--rate',type=int,default=MAX_RATE); go.add_argument('--step',type=int,default=MAX_PAGES)
    sub.add_parser('verify'); a=p.parse_args()
    if a.action=='init': initialize(a.database,a.pages); return 0
    result=run(a.database,a.workers,a.rate,a.step) if a.action=='run' else verify(a.database)
    print(json.dumps(result,indent=2,allow_nan=False))
    return 0 if result.get('state') in ('paused','complete') and (a.action!='verify' or result['complete']) else 1


if __name__=='__main__': raise SystemExit(main())
