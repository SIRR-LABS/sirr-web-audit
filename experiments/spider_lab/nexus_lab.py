"""NEXUS: bounded offline evidence bundles, issue explorer and scoped comparisons."""
import argparse
from contextlib import closing
import hashlib
import html
import json
from pathlib import Path
import sqlite3
import time

import atlas_lab as a
import titan_lab as t
import ultra_lab as u
import fortress_lab as f

ROOT = 'https://example.com'
MAX_FILE = 256_000_000
UNKNOWN = {'html_unobserved','robots_header_unknown','canonical_unsupported','canonical_unobserved',
           'hreflang_unsupported','hreflang_unobserved','unobserved_link_target',
           'canonical_target_html_unknown','hreflang_target_html_unknown','capture_unknown'}


def require(ok, message):
    if not ok: raise ValueError(message)


def fingerprint(path, limit=MAX_FILE):
    path=Path(path)
    require(path.is_file() and not path.is_symlink(), 'Expected regular local file')
    digest=hashlib.sha256(); size=0
    with path.open('rb') as stream:
        while chunk:=stream.read(65536):
            size+=len(chunk); require(size<=limit,'File budget exceeded'); digest.update(chunk)
    return {'bytes':size,'sha256':digest.hexdigest()}


def ro(path):
    return sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)


def write_json(path, value):
    with Path(path).open('x',encoding='utf-8') as stream:
        json.dump(value,stream,indent=2,sort_keys=True,allow_nan=False); stream.write('\n')


def copy_input(source, target):
    source=Path(source)
    require(source.is_file() and not source.is_symlink(),'Expected local observations file')
    total=0
    with source.open('rb') as src, target.open('xb') as dst:
        while chunk:=src.read(65536):
            total+=len(chunk); require(total<=a.MAX_BYTES,'Input budget exceeded'); dst.write(chunk)


def build(source, bundle, fixture=False, *, rendered=None, root=None):
    """Fresh bundle only; manifest written last. Partial bundles are not valid."""
    if (rendered is None)!=(root is None) or (fixture and rendered is not None):
        raise ValueError('Paired mode requires rendered observations and explicit root, not fixture mode')
    start=time.perf_counter(); bundle=Path(bundle); bundle.mkdir()
    observations=bundle/'observations.jsonl'; prior=None; tr=None
    if fixture:
        prior=f.audit(source)
        require(prior['clean_checkpoint'] and prior['verified_observed']>0,'Expected nonempty clean fixture')
        with closing(u.connect(source)) as src, observations.open('x',encoding='utf-8') as out:
            for path,body in src.execute("SELECT path,body FROM requests WHERE state='observed' ORDER BY path"):
                out.write(json.dumps({'url':ROOT+path,'status':200,'html':body.decode('utf-8')},ensure_ascii=True)+'\n')
        tr=t.analyze(source,bundle/'titan.db')
        require(f.audit(source)==prior and tr['source_fingerprint']==prior['observed_fingerprint'],'Fixture changed')
    else: copy_input(source,observations)
    ar=a.analyze(observations,bundle/'atlas.db')
    rules={'atlas:'+k for k in a.RULES}; delta=None
    if rendered is not None:
        import render_delta as rd
        copy_input(rendered,bundle/'rendered.jsonl')
        delta=rd.compare(observations,bundle/'rendered.jsonl',root)
        write_json(bundle/'render_delta.json',delta)
        rules.update('render:'+k for k in rd.RULES)
    with closing(sqlite3.connect(bundle/'issues.db')) as db, closing(ro(bundle/'atlas.db')) as atlas:
        db.executescript('''CREATE TABLE pages(url TEXT PRIMARY KEY, status INTEGER, observed INTEGER,digest TEXT);
        CREATE TABLE issues(rule TEXT,url TEXT,PRIMARY KEY(rule,url));
        CREATE INDEX issue_url ON issues(url,rule);''')
        with db:
            db.executemany('INSERT INTO pages VALUES(?,?,?,?)',atlas.execute('SELECT url,status,observed,digest FROM pages'))
            for k,clause in a.RULES.items():
                db.executemany('INSERT INTO issues VALUES(?,?)',(('atlas:'+k,url) for (url,) in atlas.execute('SELECT url FROM pages WHERE '+clause)))
            if delta is not None:
                db.executemany('INSERT INTO issues VALUES(?,?)',(('render:'+rule,url) for url,row in delta['pages'].items() for rule in row['rules']))
            if fixture:
                with closing(ro(bundle/'titan.db')) as titan:
                    for path,digest in titan.execute('SELECT path,digest FROM pages'):
                        require(db.execute('SELECT digest FROM pages WHERE url=?',(ROOT+path,)).fetchone()==(digest,),'Cross-engine evidence mismatch')
                    require(tr['observed_pages']==ar['pages'],'Cross-engine scope mismatch')
                    for k,clause in t.RULES.items():
                        if k in ('canonical_missing','canonical_multiple'): continue
                        rules.add('titan:'+k)
                        db.executemany('INSERT INTO issues VALUES(?,?)',(('titan:'+k,ROOT+path) for (path,) in titan.execute('SELECT path FROM pages WHERE '+clause)))
        scope=hashlib.sha256()
        for url,observed in db.execute('SELECT url,observed FROM pages ORDER BY url'):
            scope.update(url.encode('ascii')+b'\0'+str(observed).encode()+b'\n')
        counts=dict(db.execute('SELECT rule,count(*) FROM issues GROUP BY rule'))
        checks={k:counts.get(k,0) for k in sorted(rules)}
        affected=db.execute('SELECT count(DISTINCT url) FROM issues').fetchone()[0]
        require(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok','Issue index integrity failed')
    unknown=sum(v for k,v in checks.items() if k.split(':',1)[1] in UNKNOWN)
    report={'schema':'sirr-nexus/1','mode':'fixture' if fixture else 'paired' if delta is not None else 'supplied','origin':ar['origin'],
            'pages':ar['pages'],'html_observed':ar['html_observed'],'scope_sha256':scope.hexdigest(),
            'input_sha256':ar['input_sha256'],'rules':checks,'affected_pages':affected,'issue_rows':sum(checks.values()),
            'unknown_rows':unknown,'comparable_coverage':unknown==0 and ar['html_observed']==ar['pages'] and (not fixture or prior['complete']),
            'fixture_fingerprint':prior['observed_fingerprint'] if fixture else None,
            'engines':{'nexus_lab.py':fingerprint(__file__)['sha256'],**{Path(m.__file__).name:fingerprint(m.__file__)['sha256'] for m in (a,t,u,f) if fixture or m is a}},
            'limitations':['Offline supplied evidence only. Fixture URLs and status are synthetic labels; no HTTP header capture is implied.',
                           'Rules report overlapping review observations, not unique defects or ranking predictions.',
                           'TITAN applies only to the generated fixture; duplicate canonical rules are represented by ATLAS.',
                           'Comparison requires matching observed URL scope and supported coverage; it does not prove defect identity or complete website coverage.',
                           'Trusted local files only; unsigned bundle hashes are not authentication.']}
    if delta is not None:
        report['render_summary']=delta['summary']
        report['render_root']=root
        report['rendered_input_sha256']=fingerprint(bundle/'rendered.jsonl')['sha256']
        report['comparable_coverage']=False  # paired captures lack a verified matching capture profile
        report['engines']['render_delta.py']=fingerprint(rd.__file__)['sha256']
        report['limitations'].extend(delta['limitations'])
        report['limitations'].append('Historical paired-bundle comparison is disabled; capture profile not established.')
    write_json(bundle/'report.json',report)
    with (bundle/'report.html').open('x',encoding='utf-8') as out: out.write(dashboard(report))
    names=['atlas.db','issues.db','observations.jsonl','report.json','report.html']+(['titan.db'] if fixture else [])
    if delta is not None: names+=['rendered.jsonl','render_delta.json']
    manifest={'schema':'sirr-nexus-manifest/1','files':{n:fingerprint(bundle/n) for n in names}}
    write_json(bundle/'manifest.json',manifest)
    return {**report,'elapsed_seconds':time.perf_counter()-start}


def verify(bundle):
    bundle=Path(bundle)
    require(bundle.is_dir() and not bundle.is_symlink(),'Expected local bundle')
    def load(name):
        fingerprint(bundle/name,262144)
        return json.loads((bundle/name).read_bytes())
    manifest=load('manifest.json'); report=load('report.json')
    require(manifest['schema']=='sirr-nexus-manifest/1' and report['schema']=='sirr-nexus/1','Unsupported bundle')
    require(report['mode'] in ('fixture','supplied','paired'),'Invalid mode')
    names={'atlas.db','issues.db','observations.jsonl','report.json','report.html'}|({'titan.db'} if report['mode']=='fixture' else set())
    if report['mode']=='paired': names.update(('rendered.jsonl','render_delta.json'))
    require(set(manifest['files'])==names and {p.name for p in bundle.iterdir()}==names|{'manifest.json'},'Unexpected bundle inventory')
    for name in names: require(fingerprint(bundle/name)==manifest['files'][name],'Bundle digest mismatch: '+name)
    require(report['input_sha256']==manifest['files']['observations.jsonl']['sha256'],'Input identity mismatch')
    if report['mode']=='paired':
        require(report['rendered_input_sha256']==manifest['files']['rendered.jsonl']['sha256'],'Rendered input identity mismatch')
    return report


def issues(bundle,rule,limit=100,after=''):
    report=verify(bundle)
    require(rule in report['rules'] and type(limit) is int and 1<=limit<=1000 and isinstance(after,str) and len(after)<=2048,'Invalid issue query')
    with closing(ro(Path(bundle)/'issues.db')) as db:
        return [{'url':url,'status':status,'body_sha256':digest} for url,status,digest in db.execute('SELECT p.url,p.status,p.digest FROM issues i JOIN pages p ON i.url=p.url WHERE i.rule=? AND i.url>? ORDER BY i.url LIMIT ?',(rule,after,limit))]


def evidence(bundle,url):
    report=verify(bundle); url=a.url(url)
    with closing(ro(Path(bundle)/'issues.db')) as db:
        expected=db.execute('SELECT status,observed,digest FROM pages WHERE url=?',(url,)).fetchone()
    require(expected is not None,'URL not in retained scope')
    with Path(bundle,'observations.jsonl').open('rb') as stream:
        while raw:=stream.readline(a.MAX_LINE+1):
            require(len(raw)<=a.MAX_LINE,'Line budget exceeded')
            page,_=a.parse(raw)
            if page[0]==url:
                require(tuple(page[1:4])==expected,'Retained evidence mismatch')
                result={'url':url,'input_sha256':report['input_sha256'],'body_sha256':page[3],
                        'line_sha256':hashlib.sha256(raw).hexdigest(),'observation':json.loads(raw)}
                if report['mode']=='paired':
                    delta=json.loads(Path(bundle,'render_delta.json').read_bytes())
                    result['render_delta']=delta['pages'][url]
                    with Path(bundle,'rendered.jsonl').open('rb') as rendered:
                        for line in rendered:
                            rpage,_=a.parse(line)
                            if rpage[0]==url:
                                result['rendered_observation']=json.loads(line)
                                result['rendered_line_sha256']=hashlib.sha256(line).hexdigest()
                                break
                        else: raise ValueError('Rendered observation not found')
                return result
    raise ValueError('Retained observation not found')


def compare(current,baseline):
    now,old=verify(current),verify(baseline)
    comparable=now['comparable_coverage'] and old['comparable_coverage'] and all(now[k]==old[k] for k in ('mode','origin','scope_sha256','engines')) and now['rules'].keys()==old['rules'].keys()
    if not comparable: return {'state':'unknown','reason':'Scope, engine or supported coverage differs'}
    with closing(ro(Path(current)/'issues.db')) as db:
        db.execute('ATTACH DATABASE ? AS baseline',(Path(baseline,'issues.db').resolve().as_uri()+'?mode=ro',))
        def delta(left,right):
            return dict(db.execute('SELECT rule,count(*) FROM (SELECT rule,url FROM '+left+' EXCEPT SELECT rule,url FROM '+right+') GROUP BY rule'))
        added=delta('main.issues','baseline.issues'); removed=delta('baseline.issues','main.issues')
    return {'state':'comparable','added':added,'removed':removed,'note':'Page-rule membership changes in supplied scope, not verified defect fixes.'}


def dashboard(report):
    esc=lambda v:html.escape(str(v),quote=True)
    rows=''.join('<tr><td>'+esc(k)+'</td><td>'+esc(v)+'</td></tr>' for k,v in report['rules'].items())
    return '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'"><title>SIRR NEXUS</title><style>body{font:16px system-ui;background:#101923;color:#dce9f4;max-width:920px;margin:2rem auto;padding:1rem}h1{color:#86d9e6}table{width:100%;border-collapse:collapse}td,th{padding:.45rem;border-bottom:1px solid #405060;text-align:left}</style><h1>SIRR NEXUS // EVIDENCE INDEX</h1><p>Mode: '+esc(report['mode'])+' | '+esc(report['html_observed'])+' / '+esc(report['pages'])+' HTML observations | '+esc(report['issue_rows'])+' review rows | '+esc(report['affected_pages'])+' affected URLs</p><table><tr><th>Rule</th><th>Affected pages</th></tr>'+rows+'</table><h2>Limitations</h2><ul>'+''.join('<li>'+esc(x)+'</li>' for x in report['limitations'])+'</ul></html>'


def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='action',required=True)
    b=sub.add_parser('build'); b.add_argument('source',type=Path); b.add_argument('bundle',type=Path); b.add_argument('--fixture',action='store_true'); b.add_argument('--rendered',type=Path); b.add_argument('--root')
    v=sub.add_parser('verify'); v.add_argument('bundle',type=Path)
    q=sub.add_parser('issues'); q.add_argument('bundle',type=Path); q.add_argument('rule'); q.add_argument('--limit',type=int,default=100); q.add_argument('--after',default='')
    e=sub.add_parser('evidence'); e.add_argument('bundle',type=Path); e.add_argument('url')
    c=sub.add_parser('compare'); c.add_argument('current',type=Path); c.add_argument('baseline',type=Path)
    x=p.parse_args()
    result=build(x.source,x.bundle,x.fixture,rendered=x.rendered,root=x.root) if x.action=='build' else verify(x.bundle) if x.action=='verify' else issues(x.bundle,x.rule,x.limit,x.after) if x.action=='issues' else evidence(x.bundle,x.url) if x.action=='evidence' else compare(x.current,x.baseline)
    print(json.dumps(result,indent=2,allow_nan=False))
    return 3 if result and isinstance(result,dict) and result.get('state')=='unknown' else 0


if __name__=='__main__': raise SystemExit(main())
