"""ATLAS: offline technical review of supplied HTTPS HTML observations, no acquisition."""
import argparse
from contextlib import closing
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sqlite3
import time
from urllib.parse import urljoin, urlsplit, urlunsplit

MAX_PAGES=100_000
MAX_BYTES=64_000_000
MAX_LINE=262_144
MAX_RELATIONS=1_000_000
RULES={
    'non_success': "status NOT BETWEEN 200 AND 299",
    'html_unobserved': 'observed=0',
    'robots_noindex': 'observed=1 AND noindex=1',
    'robots_conflict': 'observed=1 AND noindex=1 AND yesindex=1',
    'robots_header_unknown': 'header_unknown=1',
    'canonical_missing': 'observed=1 AND canonical_count=0',
    'canonical_multiple': 'canonical_count>1',
    'canonical_unsupported': "EXISTS (SELECT 1 FROM relations r WHERE r.source=pages.url AND r.kind='canonical' AND r.target IS NULL)",
    'canonical_external': "EXISTS (SELECT 1 FROM relations r WHERE r.source=pages.url AND r.kind='canonical' AND r.external=1)",
    'canonical_unobserved': "EXISTS (SELECT 1 FROM relations r LEFT JOIN pages t ON t.url=r.target WHERE r.source=pages.url AND r.kind='canonical' AND r.external=0 AND r.target IS NOT NULL AND (t.url IS NULL OR t.status IS NULL))",
    'canonical_non_success': "EXISTS (SELECT 1 FROM relations r JOIN pages t ON t.url=r.target WHERE r.source=pages.url AND r.kind='canonical' AND t.status NOT BETWEEN 200 AND 299)",
    'canonical_noindex': "EXISTS (SELECT 1 FROM relations r JOIN pages t ON t.url=r.target WHERE r.source=pages.url AND r.kind='canonical' AND t.noindex=1)",
    'canonical_hop': "canonical_count=1 AND EXISTS (SELECT 1 FROM relations r JOIN pages t ON t.url=r.target JOIN relations q ON q.source=t.url AND q.kind='canonical' WHERE r.source=pages.url AND r.kind='canonical' AND r.target<>r.source AND t.canonical_count=1 AND q.target<>t.url AND q.external=0)",
    'hreflang_unsupported': "EXISTS (SELECT 1 FROM relations r WHERE r.source=pages.url AND r.kind='alternate' AND (r.target IS NULL OR r.label_valid=0))",
    'hreflang_conflicting_label': "EXISTS (SELECT 1 FROM relations r WHERE r.source=pages.url AND r.kind='alternate' AND r.label_valid=1 AND r.target IS NOT NULL GROUP BY r.label HAVING count(DISTINCT r.target)>1)",
    'hreflang_unobserved': "EXISTS (SELECT 1 FROM relations r LEFT JOIN pages t ON t.url=r.target WHERE r.source=pages.url AND r.kind='alternate' AND r.external=0 AND r.target IS NOT NULL AND (t.url IS NULL OR t.status IS NULL))",
    'hreflang_return_missing': "EXISTS (SELECT 1 FROM relations r JOIN pages t ON t.url=r.target WHERE r.source=pages.url AND r.kind='alternate' AND r.label_valid=1 AND t.observed=1 AND t.base_seen=0 AND r.target<>r.source AND NOT EXISTS (SELECT 1 FROM relations q WHERE q.source=t.url AND q.kind='alternate' AND q.target=r.source AND q.label_valid=1))",
    'canonical_cycle': "EXISTS (SELECT 1 FROM canonical_cycles c WHERE c.url=pages.url)",
    'canonical_target_html_unknown': "EXISTS (SELECT 1 FROM relations r JOIN pages t ON t.url=r.target WHERE r.source=pages.url AND r.kind='canonical' AND t.status BETWEEN 200 AND 299 AND t.observed=0)",
    'hreflang_non_success': "EXISTS (SELECT 1 FROM relations r JOIN pages t ON t.url=r.target WHERE r.source=pages.url AND r.kind='alternate' AND r.label_valid=1 AND t.status NOT BETWEEN 200 AND 299)",
    'hreflang_noindex': "EXISTS (SELECT 1 FROM relations r JOIN pages t ON t.url=r.target WHERE r.source=pages.url AND r.kind='alternate' AND r.label_valid=1 AND t.noindex=1)",
    'hreflang_target_html_unknown': "EXISTS (SELECT 1 FROM relations r JOIN pages t ON t.url=r.target WHERE r.source=pages.url AND r.kind='alternate' AND r.label_valid=1 AND t.status BETWEEN 200 AND 299 AND t.observed=0)",
    'hreflang_external': "EXISTS (SELECT 1 FROM relations r WHERE r.source=pages.url AND r.kind='alternate' AND r.label_valid=1 AND r.external=1)",
    'hreflang_self_missing': "EXISTS (SELECT 1 FROM relations r WHERE r.source=pages.url AND r.kind='alternate' AND r.label_valid=1 AND r.target IS NOT NULL) AND NOT EXISTS (SELECT 1 FROM relations q WHERE q.source=pages.url AND q.kind='alternate' AND q.label_valid=1 AND q.target=pages.url)",
    'duplicate_body': 'observed=1 AND digest IN (SELECT digest FROM pages WHERE observed=1 GROUP BY digest HAVING count(*)>1)',
}


def url(value):
    if not isinstance(value,str) or not value or len(value)>2048 or not value.isascii() or re.search(r'[\x00-\x20\x7f\\]',value) or '#' in value:
        raise ValueError('Unsupported URL')
    p=urlsplit(value)
    if p.scheme!='https' or not re.fullmatch(r'[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+',p.netloc) or any(x in ('.','..') for x in p.path.split('/')):
        raise ValueError('Expected restricted HTTPS URL')
    return urlunsplit(('https',p.netloc.lower(),p.path or '/',p.query,''))


def relation(source,href,base_seen):
    if base_seen or not href or len(href)>2048 or not href.isascii() or re.search(r'[\x00-\x20\x7f\\]',href) or '#' in href:
        return None,0
    try: target=url(urljoin(source,href))
    except ValueError: return None,0
    return target,int(urlsplit(source).netloc!=urlsplit(target).netloc)


class Metadata(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.head=False; self.base=False; self.directives=set(); self.links=[]; self.template_depth=0

    def handle_starttag(self,tag,attrs):
        if tag=='template': self.template_depth+=1
        if self.template_depth: return
        a={k:v or '' for k,v in attrs}
        if tag=='head': self.head=True
        if tag=='body': self.head=False
        if tag=='base' and 'href' in a: self.base=True
        if not self.head: return
        if tag=='meta' and a.get('name','').strip().lower()=='robots':
            self.directives.update(v.strip().lower() for v in a.get('content','').split(','))
        if tag=='link':
            rel=a.get('rel','').lower().split()
            if 'canonical' in rel: self.links.append(('canonical','',a.get('href','')))
            if 'alternate' in rel and 'hreflang' in a: self.links.append(('alternate',a['hreflang'].strip().lower(),a.get('href','')))

    def handle_endtag(self,tag):
        if self.template_depth:
            if tag=='template': self.template_depth-=1
            return
        if tag=='head': self.head=False


def parse(raw):
    def unique(pairs):
        d={}
        for k,v in pairs:
            if k in d: raise ValueError('Duplicate JSON field')
            d[k]=v
        return d
    def bad(_): raise ValueError('Nonfinite JSON')
    x=json.loads(raw,object_pairs_hook=unique,parse_constant=bad)
    if not isinstance(x,dict) or not {'url','status'}<=x.keys() or x.keys()-{'url','status','html','x_robots_tag'}: raise ValueError('Invalid observation shape')
    source=url(x['url']); status=x['status']; body=x.get('html'); header=x.get('x_robots_tag','')
    if (status is not None and (type(status) is not int or not 100<=status<=599)) or body is not None and not isinstance(body,str) or not isinstance(header,str): raise ValueError('Invalid observation fields')
    observed=body is not None and status is not None and 200<=status<=299
    if body is not None and not observed: raise ValueError('HTML requires success status')
    m=Metadata(); digest=None
    if observed:
        digest=hashlib.sha256(body.encode('utf-8')).hexdigest(); m.feed(body); m.close()
    tokens={v.strip().lower() for v in header.split(',')} - {''}
    unknown=bool(tokens-{'index','noindex','follow','nofollow','none','all','noarchive','nosnippet','noimageindex','notranslate'})
    if not unknown: m.directives.update(tokens)
    noindex=bool(m.directives&{'noindex','none'}); yesindex=bool(m.directives&{'index','all'})
    rows=[]
    for kind,label,href in m.links:
        target,external=relation(source,href,m.base)
        valid=kind=='canonical' or bool(re.fullmatch(r'(?:x-default|[a-z]{2,3}(?:-[a-z0-9]{2,8}){0,3})',label))
        rows.append((source,kind,label,target,external,int(valid)))
    return (source,status,int(observed),digest,int(noindex),int(yesindex),int(unknown),sum(r[1]=='canonical' for r in rows),int(m.base)),rows


def cycle_members(edges):
    """Functional graph: return only multi-node cycle members, not incoming tails."""
    done=set(); cycles=set()
    for start in edges:
        trail={}; node=start
        while node in edges and node not in done and node not in trail:
            trail[node]=len(trail); node=edges[node]
        if node in trail:
            cycles.update(p for p,i in trail.items() if i>=trail[node])
        done.update(trail)
    return cycles


def analyze(source,target):
    start=time.perf_counter(); target=Path(target); fingerprint=hashlib.sha256(); count=edges=total=0
    with target.open('xb'): pass
    try:
        with closing(sqlite3.connect(target)) as db, Path(source).open('rb') as stream:
            db.executescript('''CREATE TABLE pages(url TEXT PRIMARY KEY,status INTEGER,observed INTEGER,digest TEXT,noindex INTEGER,yesindex INTEGER,header_unknown INTEGER,canonical_count INTEGER,base_seen INTEGER);
            CREATE TABLE relations(source TEXT,kind TEXT,label TEXT,target TEXT,external INTEGER,label_valid INTEGER);
            CREATE TABLE canonical_cycles(url TEXT PRIMARY KEY);
            CREATE TABLE summary(report TEXT); PRAGMA user_version=2;''')
            origin=None
            with db:
                while raw:=stream.readline(MAX_LINE+1):
                    total+=len(raw); count+=1
                    if len(raw)>MAX_LINE or total>MAX_BYTES or count>MAX_PAGES: raise ValueError('Input budget exceeded')
                    fingerprint.update(raw); page,rows=parse(raw)
                    host=urlsplit(page[0]).netloc
                    if origin is None: origin=host
                    if host!=origin: raise ValueError('Mixed origin observations')
                    edges+=len(rows)
                    if edges>MAX_RELATIONS: raise ValueError('Relationship budget exceeded')
                    db.execute('INSERT INTO pages VALUES(?,?,?,?,?,?,?,?,?)',page)
                    db.executemany('INSERT INTO relations VALUES(?,?,?,?,?,?)',rows)
                if not count: raise ValueError('Empty observations')
                db.execute('CREATE INDEX relation_source ON relations(source,kind,target)')
                db.execute('CREATE INDEX page_digest ON pages(digest)')
                graph=dict(db.execute("SELECT r.source,r.target FROM relations r JOIN pages p ON p.url=r.source JOIN pages t ON t.url=r.target WHERE r.kind='canonical' AND p.canonical_count=1 AND p.observed=1 AND t.observed=1 AND r.external=0 AND r.target<>r.source"))
                db.executemany('INSERT INTO canonical_cycles VALUES(?)',((url,) for url in sorted(cycle_members(graph))))
                checks={k:{'pages':db.execute('SELECT count(*) FROM pages WHERE '+v).fetchone()[0],'samples':[r[0] for r in db.execute('SELECT url FROM pages WHERE '+v+' ORDER BY url LIMIT 5')]} for k,v in RULES.items()}
                report={'schema':'sirr-atlas/2','input_sha256':fingerprint.hexdigest(),'origin':origin,'pages':count,'html_observed':db.execute('SELECT sum(observed) FROM pages').fetchone()[0],'relations':edges,'checks':checks,'limitations':['Supplied single-origin HTTPS observations only; no network or completeness claim.','Explicit-head static cues only; no browser DOM, robots.txt, engine-specific directives or indexing verdict.','Scoped or unfamiliar X-Robots-Tag values are unknown; base href prevents relationship resolution.','Hreflang label syntax heuristic, not language registry validation. Return link means any supported reciprocal declaration, not full cluster validation.','Cycles use only unique resolved same-origin canonicals between observed HTML pages, excluding self canonicals. Hreflang self-reference is a review cue; external targets are not verified. Unobserved targets are not broken links. Exact body hashes only.']}
                db.execute('INSERT INTO summary VALUES(?)',(json.dumps(report,sort_keys=True),))
            if db.execute('PRAGMA integrity_check').fetchone()[0]!='ok': raise ValueError('Index integrity failed')
        return {**report,'elapsed_seconds':time.perf_counter()-start,'index_bytes':target.stat().st_size}
    except BaseException:
        target.unlink(); raise


def query(index,rule,limit=100,after=''):
    if rule not in RULES or type(limit) is not int or not 1<=limit<=1000 or not isinstance(after,str) or len(after)>2048: raise ValueError('Invalid query')
    p=Path(index)
    if p.is_symlink() or not p.is_file(): raise ValueError('Expected trusted local index')
    with closing(sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        if db.execute('PRAGMA user_version').fetchone()[0]!=2: raise ValueError('Unsupported index')
        return [r[0] for r in db.execute('SELECT url FROM pages WHERE url>? AND ('+RULES[rule]+') ORDER BY url LIMIT ?',(after,limit))]


def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='action',required=True)
    a=sub.add_parser('analyze'); a.add_argument('source',type=Path); a.add_argument('index',type=Path)
    q=sub.add_parser('query'); q.add_argument('index',type=Path); q.add_argument('rule',choices=RULES); q.add_argument('--limit',type=int,default=100); q.add_argument('--after',default='')
    args=p.parse_args()
    print(json.dumps(analyze(args.source,args.index) if args.action=='analyze' else query(args.index,args.rule,args.limit,args.after),indent=2,allow_nan=False))


if __name__=='__main__': main()
