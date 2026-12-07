"""Generated loopback HTTPS integration lab, not a public-target crawler."""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, closing
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time

from spider_lab import body_for, path_for, Parser, ROBOTS, MAX_BODY

MAX_PAGES = 10_000
MAX_WORKERS = 8
MAX_RATE = 500


class Pacer:
    def __init__(self, rate):
        self.interval = 1 / rate
        self.lock = threading.Lock()
        self.last = None
        self.minimum_gap = None
        self.count = 0

    def dispatch(self):
        # Serialize admission, not the subsequent network operation.
        with self.lock:
            if self.last is not None:
                while (remaining := self.interval - (time.monotonic() - self.last)) > 0:
                    time.sleep(remaining)
            now = time.monotonic()
            if self.last is not None:
                gap = now - self.last
                self.minimum_gap = gap if self.minimum_gap is None else min(self.minimum_gap, gap)
            self.last = now
            self.count += 1


@contextmanager
def fixture(pages, fault='none'):
    allowed = {path_for(i): i for i in range(pages)}
    counts = Counter()
    connections = Counter()
    lock = threading.Lock()
    with tempfile.TemporaryDirectory(prefix='sirr-tls-') as tmp:
        cert, key = Path(tmp)/'cert.pem', Path(tmp)/'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                        '-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1',
                        '-keyout',str(key),'-out',str(cert)], check=True, capture_output=True, timeout=20)
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.minimum_version = ssl.TLSVersion.TLSv1_2
        server_context.load_cert_chain(cert,key)
        client_context = ssl.create_default_context(cafile=str(cert))
        client_context.minimum_version = ssl.TLSVersion.TLSv1_2

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'
            timeout = 5

            def log_message(self, *args):
                pass

            def do_GET(self):
                with lock:
                    counts[self.path] += 1
                time.sleep(0.002)
                status, mime = 200, 'text/html'
                if self.path == '/robots.txt':
                    mime = 'text/plain'; body = ROBOTS
                elif self.path not in allowed:
                    status, body = 404, b''
                elif self.path == '/' and fault == 'backpressure':
                    status, body = 503, b''
                elif self.path == '/' and fault == 'redirect':
                    status, body = 302, b''
                else:
                    body = body_for(allowed[self.path],pages)
                self.send_response(status)
                self.send_header('Content-Type',mime)
                self.send_header('Content-Length',str(len(body)))
                if status == 302:
                    self.send_header('Location','https://example.invalid/redirect')
                self.end_headers()
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                    pass

        class Server(ThreadingHTTPServer):
            request_queue_size = 32
            daemon_threads = False

            def get_request(self):
                raw, addr = super().get_request()
                raw.settimeout(5)
                raw.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
                try:
                    conn = server_context.wrap_socket(raw,server_side=True)
                except BaseException:
                    raw.close(); raise
                with lock:
                    connections['accepted_tls'] += 1
                return conn, addr

        server = Server(('127.0.0.1',0),Handler)
        thread = threading.Thread(target=server.serve_forever,kwargs={'poll_interval':0.01})
        thread.start()
        try:
            yield server.server_port,allowed,counts,connections,client_context
        finally:
            server.shutdown(); thread.join(); server.server_close()


class Clients:
    def __init__(self,port,allowed,context,rate,reuse):
        self.port,self.allowed,self.context,self.reuse = port,allowed,context,reuse
        self.pacer = Pacer(rate)
        self.local = threading.local()
        self.connections = []
        self.lock = threading.Lock()

    def close(self):
        for conn in self.connections:
            conn.close()

    def fetch(self,path):
        if path not in self.allowed and path != '/robots.txt':
            raise ValueError('Outside generated fixture')
        conn = getattr(self.local,'conn',None)
        if conn is None:
            conn = http.client.HTTPSConnection('127.0.0.1',self.port,context=self.context,timeout=5)
            self.local.conn = conn
            with self.lock:
                self.connections.append(conn)
        try:
            self.pacer.dispatch()
            conn.request('GET',path,headers={'Accept-Encoding':'identity'})
            response = conn.getresponse()
            status = response.status
            mime = 'text/plain' if path == '/robots.txt' else 'text/html'
            length = response.getheader('Content-Length','')
            if (status != 200 or not length.isascii() or not length.isdecimal() or len(length)>6
                    or int(length)>MAX_BODY or response.getheader('Content-Type')!=mime
                    or response.getheader('Content-Encoding','identity')!='identity'
                    or response.getheader('Transfer-Encoding') is not None):
                conn.close(); return status,None,None,(),'rejected_response'
            body = response.read(MAX_BODY+1)
            if len(body)!=int(length):
                conn.close(); return status,None,None,(),'incomplete_body'
            if path == '/robots.txt':
                return status,body,None,(),None if body==ROBOTS else 'unexpected_robots'
            parser=Parser(); parser.feed(body.decode('utf-8')); parser.close()
            return status,body,''.join(parser.title_parts),tuple(parser.links),None
        except (OSError,http.client.HTTPException,UnicodeError,ValueError):
            conn.close(); return None,None,None,(),'capture_error'
        finally:
            if not self.reuse:
                conn.close()


def run(path,pages=10_000,workers=8,rate=500,reuse=True,fault='none'):
    if (type(pages) is not int or not 1<=pages<=MAX_PAGES or type(workers) is not int or not 1<=workers<=MAX_WORKERS
            or type(rate) is not int or not 1<=rate<=MAX_RATE or type(reuse) is not bool
            or fault not in ('none','backpressure','redirect')):
        raise ValueError('Invalid lab configuration')
    path=Path(path)
    with path.open('xb'):
        pass
    with closing(sqlite3.connect(path)) as db:
        db.executescript('''CREATE TABLE requests(path TEXT PRIMARY KEY,state TEXT NOT NULL,status INTEGER,body BLOB,digest TEXT,title TEXT,error TEXT);
        CREATE INDEX pending_requests ON requests(state,path);
        INSERT INTO requests(path,state) VALUES('/robots.txt','pending');''')
        with fixture(pages,fault) as (port,allowed,counts,connections,context):
            clients=Clients(port,allowed,context,rate,reuse)
            reason='complete'; start=time.perf_counter()
            try:
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    while batch := [r[0] for r in db.execute("SELECT path FROM requests WHERE state='pending' ORDER BY path LIMIT ?",(workers,))]:
                        with db:
                            db.executemany("UPDATE requests SET state='reserved' WHERE path=? AND state='pending'",((p,) for p in batch))
                        results=list(pool.map(clients.fetch,batch))
                        failed=any(r[-1] is not None for r in results)
                        with db:
                            for p,(status,body,title,links,error) in zip(batch,results):
                                digest=hashlib.sha256(body).hexdigest() if body is not None else None
                                if db.execute("UPDATE requests SET state=?,status=?,body=?,digest=?,title=?,error=? WHERE path=? AND state='reserved'",('failed' if error else 'observed',status,body,digest,title,error,p)).rowcount!=1:
                                    raise RuntimeError('Reservation invariant failed')
                                if not failed:
                                    targets=('/',) if p=='/robots.txt' else (link for link in links if link in allowed)
                                    db.executemany("INSERT OR IGNORE INTO requests(path,state) VALUES(?,'pending')",((q,) for q in targets))
                        if failed:
                            reason='stopped_after_failed_batch'; break
            finally:
                clients.close()
            elapsed=time.perf_counter()-start
        verified=0
        for p,body,digest,title in db.execute("SELECT path,body,digest,title FROM requests WHERE path!='/robots.txt' AND state='observed'"):
            if p in allowed and body==body_for(allowed[p],pages) and hashlib.sha256(body).hexdigest()==digest and title=='Page '+str(allowed[p]):
                verified+=1
        complete=(reason=='complete' and verified==pages and counts==Counter({**dict.fromkeys(allowed,1),'/robots.txt':1}))
        integrity=db.execute('PRAGMA integrity_check').fetchone()[0]
        return {'schema':'sirr-network-lab/1','pages':pages,'workers':workers,'admission_rate':rate,'reuse':reuse,'fault':fault,
                'complete':complete,'reason':reason,'http_requests':sum(counts.values()),'verified_pages':verified,
                'duplicate_page_requests':sum(max(0,n-1) for p,n in counts.items() if p!='/robots.txt'),
                'tls_connections':connections['accepted_tls'],'admissions':clients.pacer.count,'minimum_admission_gap_seconds':clients.pacer.minimum_gap,
                'crawl_seconds':elapsed,'sqlite_integrity':integrity,'database_bytes':path.stat().st_size,
                'limitations':['Generated loopback HTTPS with explicitly trusted temporary certificate; no public network or arbitrary URL input.',
                               'Admission spacing is not guaranteed wire-arrival spacing; fixed pacing, not adaptive concurrency.',
                               'No restart/resume, general robots parser, strict total deadline, or production integration.']}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--database',type=Path,required=True); p.add_argument('--output',type=Path,required=True)
    p.add_argument('--pages',type=int,default=10_000); p.add_argument('--workers',type=int,default=8); p.add_argument('--rate',type=int,default=500)
    p.add_argument('--no-reuse',action='store_true'); a=p.parse_args()
    with a.output.open('x',encoding='utf-8') as stream:
        report=run(a.database,a.pages,a.workers,a.rate,not a.no_reuse)
        json.dump(report,stream,indent=2,allow_nan=False); stream.write('\n')
    return 0 if report['complete'] else 1


if __name__=='__main__':
    raise SystemExit(main())
