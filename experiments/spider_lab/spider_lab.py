"""Controlled SPIDER PRO integration lab. No public-target crawling interface."""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, closing
import hashlib
from html.parser import HTMLParser
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import threading
import time

MAX_PAGES = 500
MAX_WORKERS = 8
MAX_BODY = 16_384
ROBOTS = b'User-agent: *\nDisallow:\n'
FAULTS = ('none', 'backpressure', 'redirect', 'oversize', 'robots')


def bounds(pages, workers, fault):
    if (type(pages) is not int or not 1 <= pages <= MAX_PAGES
            or type(workers) is not int or not 1 <= workers <= MAX_WORKERS
            or fault not in FAULTS):
        raise ValueError('Invalid controlled fixture configuration')


def path_for(i):
    return '/' if i == 0 else '/p/' + str(i)


def body_for(i, pages):
    links = ''.join('<a href="'+path_for(j)+'">Next</a>' for j in range(4*i+1, min(4*i+5, pages)))
    # Duplicates, cycles, and an out-of-scope target exercise the frontier.
    return ('<html lang="en"><head><title>Page '+str(i)+'</title></head><body><h1>Page '+str(i)
            +'</h1>'+links+'<a href="/">Root</a><a href="/">Duplicate</a>'
            '<a href="https://example.invalid/outside">External</a></body></html>').encode('utf-8')


class Parser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.title_parts = []
        self.in_title = False

    def handle_starttag(self, tag, attrs):
        if tag == 'title':
            self.in_title = True
        if tag == 'a':
            self.links.append(dict(attrs).get('href'))

    def handle_endtag(self, tag):
        if tag == 'title':
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title_parts.append(data)


@contextmanager
def fixture(pages, fault):
    paths = {path_for(i): i for i in range(pages)}
    counts = Counter()
    lock = threading.Lock()
    metrics = {'active': 0, 'peak': 0}

    class Handler(BaseHTTPRequestHandler):
        timeout = 3

        def log_message(self, *args):
            pass

        def do_GET(self):
            with lock:
                counts[self.path] += 1
                metrics['active'] += 1
                metrics['peak'] = max(metrics['peak'], metrics['active'])
            try:
                time.sleep(0.002)
                status, mime, body = 200, 'text/html', b''
                if self.path == '/robots.txt':
                    mime = 'text/plain'
                    body = b'User-agent: *\nDisallow: /\n' if fault == 'robots' else ROBOTS
                elif self.path not in paths:
                    status = 404
                elif self.path == '/' and fault == 'backpressure':
                    status = 503
                elif self.path == '/' and fault == 'redirect':
                    status = 302
                elif self.path == '/' and fault == 'oversize':
                    body = b'x' * (MAX_BODY+1)
                else:
                    body = body_for(paths[self.path], pages)
                self.send_response(status)
                self.send_header('Content-Type', mime)
                self.send_header('Content-Length', str(len(body)))
                if status == 302:
                    self.send_header('Location', 'https://example.invalid/redirect')
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                with lock:
                    metrics['active'] -= 1

    class Server(ThreadingHTTPServer):
        request_queue_size = 2 * MAX_WORKERS

    server = Server(('127.0.0.1', 0), Handler)
    server.daemon_threads = False
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01})
    thread.start()
    try:
        yield server.server_port, paths, counts, metrics
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def fetch(port, path, allowed):
    if path not in allowed and path != '/robots.txt':
        raise ValueError('Path outside generated fixture')
    # A literal loopback address; no caller-supplied target, DNS, proxy or redirects.
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
    status = None
    try:
        conn.request('GET', path, headers={'Accept-Encoding':'identity', 'Connection':'close'})
        response = conn.getresponse()
        status = response.status
        if status != 200:
            return status, None, None, (), 'non_200'
        length = response.getheader('Content-Length', '')
        mime = 'text/plain' if path == '/robots.txt' else 'text/html'
        if (not length.isascii() or not length.isdecimal() or len(length) > 6
                or int(length)>MAX_BODY or response.getheader('Content-Type')!=mime
                or response.getheader('Content-Encoding','identity')!='identity'
                or response.getheader('Transfer-Encoding') is not None):
            return status, None, None, (), 'unsupported_response'
        data = response.read(MAX_BODY+1)
        if len(data)!=int(length):
            return status, None, None, (), 'incomplete_response'
        if path == '/robots.txt':
            return status, data, None, (), None if data==ROBOTS else 'unexpected_robots_policy'
        parser = Parser()
        parser.feed(data.decode('utf-8')); parser.close()
        return status, data, ''.join(parser.title_parts), tuple(parser.links), None
    except (OSError, http.client.HTTPException, UnicodeError, ValueError):
        return status, None, None, (), 'capture_error'
    finally:
        conn.close()


def crawl(db, port, allowed, workers):
    """Single writer, transactional reservations, bounded batches; no replay."""
    with db:
        db.execute("INSERT INTO requests(path,kind,state) VALUES('/robots.txt','robots','pending')")
    reason = 'complete'
    excluded = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        while True:
            batch = [r[0] for r in db.execute("SELECT path FROM requests WHERE state='pending' ORDER BY path LIMIT ?",(workers,))]
            if not batch:
                break
            with db:
                for path in batch:
                    if db.execute("UPDATE requests SET state='reserved' WHERE path=? AND state='pending'",(path,)).rowcount != 1:
                        raise RuntimeError('Reservation invariant failed')
            results = list(pool.map(lambda path:fetch(port,path,allowed),batch))
            # Persist the whole completed batch; on an error never launch another.
            failed = any(row[-1] is not None for row in results)
            with db:
                for path,(status,data,title,links,error) in zip(batch,results):
                    digest = hashlib.sha256(data).hexdigest() if data is not None else None
                    if db.execute("UPDATE requests SET state=?,status=?,body=?,sha256=?,title=?,error=? WHERE path=? AND state='reserved'",
                                  ('failed' if error else 'observed',status,data,digest,title,error,path)).rowcount != 1:
                        raise RuntimeError('Settlement invariant failed')
                    if failed:
                        continue
                    if path == '/robots.txt':
                        db.execute("INSERT INTO requests(path,kind,state) VALUES('/','page','pending')")
                    for link in links:
                        if link in allowed:
                            db.execute("INSERT OR IGNORE INTO requests(path,kind,state) VALUES(?,'page','pending')",(link,))
                            db.execute('INSERT OR IGNORE INTO edges(source,target) VALUES(?,?)',(path,link))
                        else:
                            excluded += 1
            if failed:
                reason = 'stopped_after_failed_batch'
                break
    with db:
        db.execute('UPDATE job SET reason=?,state=?',(reason,'complete' if reason=='complete' else 'stopped'))
    return reason, excluded


def run(database, pages=500, workers=4, fault='none'):
    bounds(pages,workers,fault)
    database = Path(database)
    with database.open('xb'):
        pass
    start = time.perf_counter()
    with closing(sqlite3.connect(database)) as db:
        db.executescript('''CREATE TABLE job(state TEXT NOT NULL, reason TEXT);
        INSERT INTO job VALUES('running',NULL);
        CREATE TABLE requests(path TEXT PRIMARY KEY, kind TEXT NOT NULL, state TEXT NOT NULL,
            status INTEGER, body BLOB, sha256 TEXT, title TEXT, error TEXT);
        CREATE TABLE edges(source TEXT NOT NULL,target TEXT NOT NULL,PRIMARY KEY(source,target));''')
        with fixture(pages,fault) as (port,allowed,counts,metrics):
            elapsed_start = time.perf_counter()
            reason,excluded = crawl(db,port,allowed,workers)
            elapsed = time.perf_counter()-elapsed_start
        records = db.execute("SELECT path,state,status,body,sha256,title FROM requests WHERE kind='page'").fetchall()
        captured = {p for p,state,status,body,digest,title in records if state=='observed' and status==200 and body is not None}
        verified = sum(p in allowed and body==body_for(allowed[p],pages) and hashlib.sha256(body).hexdigest()==digest
                       and title=='Page '+str(allowed[p]) for p,state,status,body,digest,title in records if p in captured)
        page_requests = {p:n for p,n in counts.items() if p!='/robots.txt'}
        duplicates = sum(max(0,n-1) for n in page_requests.values())
        outside = sorted(set(page_requests)-allowed.keys())
        complete = (reason=='complete' and captured==allowed.keys() and verified==pages and set(page_requests)==allowed.keys()
                    and duplicates==0 and not outside and counts['/robots.txt']==1)
        result = {'schema':'sirr-spider-lab/1','fixture_pages':pages,'workers':workers,'fault':fault,
                  'reason':reason,'complete':complete,'actual_http_requests':sum(counts.values()),
                  'robots_requests':counts['/robots.txt'],'actual_page_requests':sum(page_requests.values()),
                  'unique_page_requests':len(page_requests),'captured_pages':len(captured),'verified_page_bodies':verified,
                  'duplicate_page_requests':duplicates,'outside_fixture_requests':outside,
                  'peak_server_concurrency':metrics['peak'],'excluded_link_references':excluded,
                  'persisted_edges':db.execute('SELECT count(*) FROM edges').fetchone()[0],
                  'stored_page_bytes':db.execute("SELECT coalesce(sum(length(body)),0) FROM requests WHERE kind='page'").fetchone()[0],
                  'request_states':dict(db.execute('SELECT state,count(*) FROM requests GROUP BY state')),
                  'crawl_seconds':elapsed,'database_bytes':database.stat().st_size,'total_seconds':time.perf_counter()-start,
                  'limitations':['Generated pages served by an ephemeral loopback HTTP server; actual sockets, not public-web crawling.',
                                 'New lab only: no TLS, external DNS, connection reuse, arbitrary targets, general robots parsing, restart/resume or production integration.',
                                 'Per-operation socket timeout; not a strict whole-job deadline. Fresh database required.']}
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--database',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--pages',type=int,default=500)
    p.add_argument('--workers',type=int,default=4)
    a = p.parse_args()
    with a.output.open('x',encoding='utf-8') as stream:
        report=run(a.database,a.pages,a.workers)
        json.dump(report,stream,indent=2,allow_nan=False)
        stream.write('\n')
    return 0 if report['complete'] else 1


if __name__=='__main__':
    raise SystemExit(main())
