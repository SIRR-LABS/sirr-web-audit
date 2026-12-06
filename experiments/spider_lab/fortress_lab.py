"""Read-only incident audit and verified clean-checkpoint copies for ULTRA lab."""
import argparse
from collections import Counter
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3

import ultra_lab as u


def require(condition, message):
    if not condition:
        raise ValueError(message)


def audit(path):
    """Trusted local lab database only. Never alter or replay a request."""
    with closing(u.connect(path)) as db:
        db.execute('BEGIN')
        jobs = db.execute('SELECT pages,state,bytes FROM job LIMIT 2').fetchall()
        require(len(jobs) == 1, 'Invalid job cardinality')
        pages, state, stored = jobs[0]
        u.bound(pages, u.MAX_PAGES)
        require(state in ('paused','running','stopped','complete'), 'Invalid job state')
        require(type(stored) is int and 0 <= stored <= u.MAX_BYTES, 'Invalid byte counter')
        sessions = {}
        for ident, robots in db.execute('SELECT id,robots FROM sessions ORDER BY id'):
            require(type(ident) is int and ident == len(sessions)+1 and ident <= pages+1,
                    'Invalid session sequence')
            require(robots in ('reserved','observed','failed'), 'Invalid robots state')
            sessions[ident] = robots
        latest = len(sessions)
        require(all(sessions[i]=='observed' for i in range(1,latest)), 'Invalid historical robots state')
        if state in ('paused','complete'):
            require(all(v=='observed' for v in sessions.values()), 'Unclean session')
        else:
            require(latest > 0, 'Missing active or stopped session')
        counts = Counter()
        digest = hashlib.sha256(b'sirr-fortress-observed/1\n')
        actual = 0
        root_seen = False
        for p, status, session, body, sha, title, error in db.execute(
                'SELECT path,state,session,body,digest,title,error FROM requests ORDER BY path'):
            require(isinstance(p,str), 'Invalid path')
            i = 0 if p=='/' else int(p.removeprefix('/p/'))
            require(0 <= i < pages and p==u.path_for(i), 'Path outside fixture')
            root_seen |= p=='/'
            require(status in ('pending','reserved','observed','failed'), 'Invalid request state')
            counts[status] += 1
            require(sum(counts.values()) <= pages, 'Request budget exceeded')
            if status=='pending':
                require(session is None and all(v is None for v in (body,sha,title,error)), 'Invalid pending row')
                continue
            require(type(session) is int and sessions.get(session)=='observed', 'Missing verified session preflight')
            if status=='reserved':
                require(state=='running' and session==latest and all(v is None for v in (body,sha,title,error)), 'Invalid reservation')
                continue
            if body is not None:
                require(isinstance(body,bytes) and len(body)<=u.MAX_BODY and hashlib.sha256(body).hexdigest()==sha, 'Invalid body digest')
                actual += len(body)
            else:
                require(sha is None, 'Digest without body')
            require(actual<=u.MAX_BYTES, 'Response byte budget exceeded')
            if status=='observed':
                require(body==u.body_for(i,pages) and title=='Page '+str(i) and error is None, 'Observed content mismatch')
                digest.update(p.encode('ascii')+b'\0'+sha.encode('ascii')+b'\n')
            else:
                require(state=='stopped' and session==latest and isinstance(error,str) and bool(error), 'Invalid failed request')
        require(root_seen and actual==stored, 'Missing root or byte counter mismatch')
        if state in ('paused','complete'):
            require(not counts['reserved'] and not counts['failed'], 'Unclean checkpoint')
        if state=='paused':
            require(counts['pending']>0, 'Paused job has no pending work')
        if state=='complete':
            require(counts['observed']==pages, 'Incomplete completed job')
        integrity = db.execute('PRAGMA integrity_check').fetchone()[0]
        require(integrity=='ok', 'SQLite integrity failed')
        return {'schema':'sirr-fortress-audit/1','state':state,'pages':pages,
                'verified_observed':counts['observed'],'pending':counts['pending'],
                'uncertain_reserved':counts['reserved'],'failed':counts['failed'],
                'undiscovered':pages-sum(counts.values()),'sessions':latest,
                'uncertain_robots':sum(v=='reserved' for v in sessions.values()),
                'observed_fingerprint':digest.hexdigest(),'stored_bytes':actual,
                'sqlite_integrity':integrity,'clean_checkpoint':state in ('paused','complete'),
                'complete':state=='complete',
                'note':'Running may mean active or interrupted; no replay or authenticated provenance is inferred.'}


def checkpoint_copy(source, target):
    """Make a validated independent SQLite snapshot, never overwrite or resume it."""
    before = audit(source)
    require(before['clean_checkpoint'], 'Only clean checkpoints can be copied')
    target = Path(target)
    with target.open('xb'):
        pass
    try:
        with closing(u.connect(source)) as src, closing(sqlite3.connect(target)) as dst:
            src.backup(dst)
        after = audit(target)
        require(after==before and audit(source)==before, 'Source changed or copy verification failed')
        return {'schema':'sirr-fortress-copy/1','verified':True,'audit':after,
                'note':'Independent snapshot only. Never replay from an older copy after the original has advanced.'}
    except BaseException:
        target.unlink()
        raise


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('database',type=Path)
    sub = p.add_subparsers(dest='action',required=True)
    sub.add_parser('audit')
    copy = sub.add_parser('copy'); copy.add_argument('target',type=Path)
    a = p.parse_args(argv)
    try:
        report = audit(a.database) if a.action=='audit' else checkpoint_copy(a.database,a.target)
        print(json.dumps(report,indent=2,allow_nan=False)); return 0
    except (OSError,ValueError,TypeError,sqlite3.Error) as exc:
        print('Fortress rejected: '+str(exc),file=__import__('sys').stderr); return 2


if __name__=='__main__':
    raise SystemExit(main())
