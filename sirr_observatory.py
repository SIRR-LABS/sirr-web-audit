"""Local portfolio history for offline SIRR intelligence assessments."""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import html
import json
from pathlib import Path
import re
import sqlite3
import sys

import sirr_command as command
import sirr_evidence as evidence
import sirr_intelligence_pro as intelligence

VERSION = '0.26.0'
MAX_RECORDS = 200
MAX_PROJECTS = 32
MAX_BYTES = 64_000_000
MAX_RECORD = 8_000_000


@contextmanager
def database(path, write=False):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError('Expected existing local observatory database')
    db = sqlite3.connect(path.resolve().as_uri() + ('?mode=rw' if write else '?mode=ro'), uri=True, timeout=5)
    try:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
        if db.execute('PRAGMA user_version').fetchone()[0] != 1:
            raise ValueError('Unsupported observatory database version')
        yield db
        db.commit()
    finally:
        db.close()


def initialize(path):
    path = Path(path)
    with path.open('xb'):
        pass
    with closing(sqlite3.connect(path)) as db:
        db.executescript('''CREATE TABLE assessments (
            id INTEGER PRIMARY KEY, project TEXT NOT NULL, root TEXT NOT NULL,
            recorded TEXT NOT NULL, digest TEXT NOT NULL, payload BLOB NOT NULL);
            CREATE INDEX assessment_project ON assessments(project,id);
            PRAGMA user_version=1;''')
    return {'schema':'sirr-observatory-init/1','state':'initialized'}


def project_id(value):
    if not isinstance(value,str) or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}',value):
        raise ValueError('Project ID must be a lowercase ASCII slug')
    return value


def record(path, name, config):
    name = project_id(name)
    report = intelligence.analyze(config)
    payload = evidence.canonical(report)
    if len(payload)>MAX_RECORD:
        raise ValueError('Assessment exceeds record budget')
    digest = command.sha(payload)
    with database(path,True) as db:
        count,total,projects = db.execute('SELECT count(*),coalesce(sum(length(payload)),0),count(DISTINCT project) FROM assessments').fetchone()
        previous = db.execute('SELECT root FROM assessments WHERE project=? ORDER BY id DESC LIMIT 1',(name,)).fetchone()
        if previous and previous[0]!=report['root']:
            raise ValueError('Project root cannot change')
        if count>=MAX_RECORDS or total+len(payload)>MAX_BYTES or (not previous and projects>=MAX_PROJECTS):
            raise ValueError('Observatory capacity reached')
        recorded = datetime.now(timezone.utc).isoformat(timespec='seconds')
        row = db.execute('INSERT INTO assessments(project,root,recorded,digest,payload) VALUES(?,?,?,?,?)',(name,report['root'],recorded,digest,payload))
        result = {'id':row.lastrowid,'project':name,'root':report['root'],'recorded_at':recorded,'sha256':digest,'gate':report['gate']}
    return result


def rows(path):
    with database(path) as db:
        count,total = db.execute('SELECT count(*),coalesce(sum(length(payload)),0) FROM assessments').fetchone()
        if count>MAX_RECORDS or total>MAX_BYTES:
            raise ValueError('Observatory read budget exceeded')
        for ident,name,root,recorded,digest,payload in db.execute('SELECT id,project,root,recorded,digest,payload FROM assessments ORDER BY id'):
            if not isinstance(payload,bytes) or len(payload)>MAX_RECORD or command.sha(payload)!=digest:
                raise ValueError('Stored assessment integrity mismatch')
            report = command.decode(payload)
            if report['schema']!='sirr-intelligence-pro/1' or report['root']!=root:
                raise ValueError('Stored assessment scope mismatch')
            yield {'id':ident,'project':project_id(name),'root':root,'recorded_at':recorded,'sha256':digest},report


def trend(current, previous):
    if previous is None:
        return {'state':'unknown','reason':'no_previous_assessment'}
    a,b = (r['evidence']['current'] for r in (current,previous))
    versions = lambda r:{k:v['version'] for k,v in r['module_reports'].items()}
    if (current['version']!=previous['version'] or a['root']!=b['root'] or a['scope']!=b['scope']
            or versions(a)!=versions(b) or current['evidence']['vocabulary_sha256']!=previous['evidence']['vocabulary_sha256']
            or a['coverage_incomplete'] or b['coverage_incomplete']):
        return {'state':'unknown','reason':'incompatible_scope_version_or_coverage'}
    def counts(r):
        return Counter((g['url'],g['topic'],o['module'],o['rule'],o['priority']) for g in r['groups'] for o in g['observations'] if o['priority']!='unknown')
    x,y = counts(a),counts(b)
    return {'state':'comparable','added_counts':sum((x-y).values()),'removed_counts':sum((y-x).values())}


def portfolio(path):
    latest,previous,history = {},{},{}
    for meta,report in rows(path):
        name = meta['project']
        if name in latest:
            if latest[name][0]['root']!=meta['root']:
                raise ValueError('Inconsistent project root history')
            previous[name]=latest[name]
        latest[name]=(meta,report)
        history.setdefault(name,[]).append({**meta,'gate':report['gate']})
    if len(latest)>MAX_PROJECTS:
        raise ValueError('Portfolio exceeds project budget')
    projects,tasks = [],[]
    for name,(meta,report) in sorted(latest.items()):
        old = previous.get(name,(None,None))[1]
        projects.append({**meta,'name':report['project'],'gate':report['gate'],'coverage':report['coverage'],
                         'trend':trend(report,old),'history':history[name]})
        for task in report['remediation_tasks']:
            tasks.append({**task,'project':name,'assessment_id':meta['id']})
    tasks.sort(key=lambda t:(intelligence.PRIORITIES.index(t['priority']),-len(t['affected_pages']),t['project'],t['topic']))
    return {'schema':'sirr-observatory/1','version':VERSION,'projects':projects,'tasks':tasks,
            'gate_counts':dict(Counter(p['gate'] for p in projects)),
            'limitations':['Local trusted database only; hashes do not authenticate evidence or metadata.',
                           'Recorded time is insertion time, not capture time. History compares only selected observation counts; no individual defect identity or business impact claim.',
                           'Portfolio order uses inherited priority then affected URL count; project size affects ranking. Performance gates are shown separately from historical count trends.',
                           'No live acquisition, automatic monitoring, tenancy isolation, backup service or access controls.']}


def dashboard(report):
    esc = lambda s:html.escape(str(s),quote=True)
    p = ''.join('<tr><td>'+esc(x['project'])+'</td><td>'+esc(x['gate'])+'</td><td>'+esc(x['coverage']['html_observed_urls'])+'/'+esc(x['coverage']['snapshot_urls'])+'</td><td>'+esc(x['trend'])+'</td></tr>' for x in report['projects'])
    t = ''.join('<tr><td>'+esc(x['project'])+'</td><td>'+esc(x['priority'])+'</td><td>'+esc(x['topic'])+'</td><td>'+esc(len(x['affected_pages']))+'</td><td>'+esc(x['action'])+'</td></tr>' for x in report['tasks'][:100])
    return ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'"><title>SIRR Observatory</title><style>body{font:16px system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;background:#121922;color:#e5eaf1}table{width:100%;border-collapse:collapse;overflow-wrap:anywhere}td,th{padding:.6rem;border-bottom:1px solid #52606d;text-align:left}</style><h1>SIRR Observatory</h1><h2>Projects</h2><table><tr><th>Project</th><th>Gate</th><th>HTML coverage</th><th>Count trend</th></tr>'+p+'</table><h2>Remediation queue (first 100)</h2><table><tr><th>Project</th><th>Priority</th><th>Topic</th><th>URLs</th><th>Review action</th></tr>'+t+'</table><h2>Limitations</h2><ul>'+''.join('<li>'+esc(x)+'</li>' for x in report['limitations'])+'</ul></html>')


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version',action='version',version=VERSION)
    p.add_argument('database',type=Path)
    sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('init')
    add=sub.add_parser('record'); add.add_argument('project'); add.add_argument('config',type=Path)
    out=sub.add_parser('portfolio'); out.add_argument('--format',choices=('json','html'),default='json'); out.add_argument('--output',type=Path,required=True)
    get=sub.add_parser('get'); get.add_argument('id',type=int); get.add_argument('--output',type=Path,required=True)
    a=p.parse_args(argv)
    try:
        if a.action=='init': result=initialize(a.database)
        elif a.action=='record': result=record(a.database,a.project,a.config)
        else:
            if a.action=='portfolio':
                report=portfolio(a.database)
                payload=dashboard(report).encode('utf-8') if a.format=='html' else evidence.canonical(report)+b'\n'
            else:
                with closing(rows(a.database)) as source:
                    match=next((r for m,r in source if m['id']==a.id),None)
                if match is None: raise ValueError('Assessment not found')
                payload=evidence.canonical(match)+b'\n'
            if len(payload)>command.MAX_REPORT: raise ValueError('Output budget exceeded')
            with a.output.open('xb') as stream: stream.write(payload)
            return 0
        print(json.dumps(result,indent=2,allow_nan=False)); return 0
    except (OSError,ValueError,TypeError,KeyError,RecursionError,OverflowError,sqlite3.Error) as exc:
        print('Observatory failed: '+str(exc),file=sys.stderr); return 2


if __name__=='__main__':
    raise SystemExit(main())
