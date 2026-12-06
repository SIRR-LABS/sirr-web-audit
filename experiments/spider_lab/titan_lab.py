"""TITAN: offline indexed technical analysis of trusted ULTRA fixture evidence."""
import argparse
from contextlib import closing
import hashlib
import html
from html.parser import HTMLParser
import json
from pathlib import Path
import sqlite3
import time

import fortress_lab as fortress
import ultra_lab as u

MAX_EDGES = 1_000_000
MAX_DEPTH = 64
RULES = {
    'title_missing': 'title = \'\'',
    'title_multiple': 'title_count > 1',
    'description_missing': 'description = \'\'',
    'description_multiple': 'description_count > 1',
    'canonical_missing': 'canonical_count = 0',
    'canonical_multiple': 'canonical_count > 1',
    'h1_missing': 'h1_count = 0',
    'h1_multiple': 'h1_count > 1',
    'language_missing': 'language = \'\'',
    'duplicate_title': 'title <> \'\' AND title IN (SELECT title FROM pages WHERE title <> \'\' GROUP BY title HAVING count(*) > 1)',
    'duplicate_description': 'description <> \'\' AND description IN (SELECT description FROM pages WHERE description <> \'\' GROUP BY description HAVING count(*) > 1)',
    'unobserved_link_target': 'EXISTS (SELECT 1 FROM edges e LEFT JOIN pages t ON t.path=e.target WHERE e.source=pages.path AND t.path IS NULL)',
}


class Metadata(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.titles = []
        self.in_title = False
        self.descriptions = []
        self.canonicals = []
        self.language = ''
        self.h1 = 0
        self.links = []

    def handle_starttag(self, tag, attrs):
        a = {k: v or '' for k, v in attrs}
        if tag == 'title':
            self.titles.append(''); self.in_title = True
        elif tag == 'html': self.language = a.get('lang', '').strip()
        elif tag == 'h1': self.h1 += 1
        elif tag == 'meta' and a.get('name', '').strip().lower() == 'description':
            self.descriptions.append(a.get('content', ''))
        elif tag == 'link' and 'canonical' in a.get('rel', '').lower().split():
            self.canonicals.append(a.get('href', ''))
        elif tag == 'a' and a.get('href'): self.links.append(a['href'])

    def handle_data(self, data):
        if self.in_title: self.titles[-1] += data

    def handle_endtag(self, tag):
        if tag == 'title': self.in_title = False


def normalize(value):
    return ' '.join(value.split())


def inspect(body, pages):
    if not isinstance(body, bytes) or len(body) > u.MAX_BODY:
        raise ValueError('Invalid observed body')
    m = Metadata(); m.feed(body.decode('utf-8')); m.close()
    internal = set(); outside = 0
    for link in m.links:
        if link == '/': internal.add(link); continue
        if link.startswith('/p/') and link[3:].isascii() and link[3:].isdecimal() and len(link) <= 10:
            i = int(link[3:])
            if 0 < i < pages and link == u.path_for(i): internal.add(link); continue
        outside += 1
    first = lambda values: normalize(values[0]) if values else ''
    return (first(m.titles), len(m.titles), first(m.descriptions), len(m.descriptions),
            len(m.canonicals), m.h1, m.language, outside), internal


def analyze(source, target):
    """Create an exclusive index; source must be a quiescent clean checkpoint."""
    start = time.perf_counter()
    before = fortress.audit(source)
    if not before['clean_checkpoint']:
        raise ValueError('Expected clean checkpoint')
    target = Path(target)
    with target.open('xb'): pass
    try:
        with closing(u.connect(source)) as src, closing(sqlite3.connect(target)) as db:
            src.execute('BEGIN')
            db.executescript('''CREATE TABLE pages(path TEXT PRIMARY KEY,digest TEXT NOT NULL,title TEXT,title_count INTEGER,
                description TEXT,description_count INTEGER,canonical_count INTEGER,h1_count INTEGER,language TEXT,
                outside_references INTEGER,depth INTEGER);
                CREATE TABLE edges(source TEXT,target TEXT,PRIMARY KEY(source,target));
                CREATE TABLE summary(report TEXT NOT NULL);''')
            fingerprint = hashlib.sha256(b'sirr-fortress-observed/1\n')
            edges = count = 0
            with db:
                for path, body, digest in src.execute("SELECT path,body,digest FROM requests WHERE state='observed' ORDER BY path"):
                    if hashlib.sha256(body).hexdigest() != digest:
                        raise ValueError('Source digest mismatch')
                    values, links = inspect(body, before['pages'])
                    count += 1; edges += len(links)
                    if count > before['pages'] or edges > MAX_EDGES: raise ValueError('Index budget exceeded')
                    fingerprint.update(path.encode('ascii')+b'\0'+digest.encode('ascii')+b'\n')
                    db.execute('INSERT INTO pages VALUES(?,?,?,?,?,?,?,?,?,?,NULL)', (path,digest,*values))
                    db.executemany('INSERT INTO edges VALUES(?,?)', ((path,link) for link in sorted(links)))
                if count != before['verified_observed'] or fingerprint.hexdigest() != before['observed_fingerprint']:
                    raise ValueError('Source changed during indexing')
                db.executescript('CREATE INDEX edge_target ON edges(target); CREATE INDEX page_depth ON pages(depth); CREATE INDEX page_title ON pages(title); CREATE INDEX page_description ON pages(description);')
                db.execute("UPDATE pages SET depth=0 WHERE path='/'")
                for depth in range(MAX_DEPTH):
                    changed = db.execute('UPDATE pages SET depth=? WHERE depth IS NULL AND path IN (SELECT e.target FROM edges e JOIN pages p ON p.path=e.source WHERE p.depth=?)',(depth+1,depth)).rowcount
                    if not changed: break
                checks = {}
                for name, clause in RULES.items():
                    checks[name] = {'pages':db.execute('SELECT count(*) FROM pages WHERE '+clause).fetchone()[0],
                                    'samples':[r[0] for r in db.execute('SELECT path FROM pages WHERE '+clause+' ORDER BY path LIMIT 5')]}
                depth_counts = dict(db.execute('SELECT depth,count(*) FROM pages WHERE depth IS NOT NULL GROUP BY depth ORDER BY depth'))
                report = {'schema':'sirr-titan/1','source_fingerprint':before['observed_fingerprint'],
                          'source_complete':before['complete'],'expected_pages':before['pages'],'observed_pages':count,
                          'unique_internal_edges':edges,'outside_fixture_link_references':db.execute('SELECT coalesce(sum(outside_references),0) FROM pages').fetchone()[0],
                          'unobserved_target_edges':db.execute('SELECT count(*) FROM edges e LEFT JOIN pages p ON p.path=e.target WHERE p.path IS NULL').fetchone()[0],
                          'observed_reachable_pages':sum(depth_counts.values()),'depth_counts':{str(k):v for k,v in depth_counts.items()},
                          'reachability_unresolved':count-sum(depth_counts.values()),'checks':checks,
                          'limitations':['Generated fixture only; no external network or general URL resolution.',
                                         'Static metadata cues, not SEO errors, indexability verdicts or ranking predictions.',
                                         'Exact normalized first title/description duplicates; no semantic similarity.',
                                         'Unobserved targets are not broken links. Depth is bounded to 64 and only follows observed pages.',
                                         'Quiescent trusted source required; hashes are not authenticated provenance.']}
                db.execute('INSERT INTO summary VALUES(?)',(json.dumps(report,sort_keys=True,allow_nan=False),))
            if db.execute('PRAGMA integrity_check').fetchone()[0] != 'ok': raise ValueError('Index integrity failed')
        if fortress.audit(source) != before: raise ValueError('Source changed')
        return {**report,'index_bytes':target.stat().st_size,'elapsed_seconds':time.perf_counter()-start}
    except BaseException:
        target.unlink(); raise


def dashboard(report):
    esc = lambda v: html.escape(str(v),quote=True)
    rows = ''.join('<tr><td>'+esc(k)+'</td><td>'+esc(v['pages'])+'</td><td>'+esc(', '.join(v['samples']))+'</td></tr>' for k,v in report['checks'].items())
    return ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'"><title>SIRR TITAN</title><style>body{background:#101923;color:#e3edf4;font:16px system-ui;max-width:1000px;margin:2rem auto;padding:1rem}table{width:100%;border-collapse:collapse}td,th{padding:.6rem;border-bottom:1px solid #405060;text-align:left;overflow-wrap:anywhere}h1{color:#8ce0ed}</style><h1>SIRR TITAN // FIXTURE INTELLIGENCE</h1><p>Observed '+esc(report['observed_pages'])+' / '+esc(report['expected_pages'])+' · internal edges '+esc(report['unique_internal_edges'])+' · unobserved target edges '+esc(report['unobserved_target_edges'])+'</p><h2>Static review cues</h2><table><tr><th>Rule</th><th>Pages</th><th>Sample paths</th></tr>'+rows+'</table><h2>Observed graph depth</h2><p>'+esc(report['depth_counts'])+'</p><h2>Limitations</h2><ul>'+''.join('<li>'+esc(v)+'</li>' for v in report['limitations'])+'</ul></html>')


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('source',type=Path); p.add_argument('index',type=Path)
    p.add_argument('--output',type=Path,required=True); p.add_argument('--format',choices=('json','html'),default='json'); a=p.parse_args(argv)
    with a.output.open('x',encoding='utf-8') as stream:
        report=analyze(a.source,a.index)
        stream.write(dashboard(report) if a.format=='html' else json.dumps(report,indent=2,allow_nan=False)+'\n')
    return 0


if __name__=='__main__': raise SystemExit(main())
