"""Fault injection using disposable databases and synthetic, offline inputs."""
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import sirr_benchmark as b
import sirr_command as c
import sirr_engine as e
import sirr_evidence as ev
import sirr_frontier as f

ROOT = 'https://example.com/'
SOURCE = Path(f.__file__).resolve().parent


class ResilienceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root/'queue.db'

    def child(self, code):
        result = subprocess.run([sys.executable, '-B', '-c', code, str(self.db)],
                                cwd=SOURCE, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 73, result.stderr.decode(errors='replace'))

    def test_process_exit_rolls_back_uncommitted_insert(self):
        f.initialize(self.db, ROOT)
        self.child("import os,sys,sirr_frontier as f\nwith f.transaction(sys.argv[1]) as (db,root,_):\n db.execute('INSERT INTO queue(url) VALUES (?)',(root+'a',))\n os._exit(73)")
        self.assertEqual(f.status(self.db)['total'], 1)
        self.assertEqual(f.enqueue(self.db, [ROOT+'a'])['added'], 1)

    def test_process_exit_preserves_committed_claim(self):
        f.initialize(self.db, ROOT)
        self.child("import os,sys,sirr_frontier as f\nf.claim(sys.argv[1],1,3600)\nos._exit(73)")
        self.assertEqual(f.status(self.db)['counts']['leased'], 1)
        self.assertEqual(f.claim(self.db)['urls'], [])

    def test_injected_sql_failure_rolls_back_batch(self):
        f.initialize(self.db, ROOT)
        with f.transaction(self.db) as (db, _, _):
            db.execute("CREATE TRIGGER fixture_abort BEFORE INSERT ON queue WHEN NEW.url LIKE '%/z' BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            f.enqueue(self.db, [ROOT+'a', ROOT+'z'])
        self.assertEqual(f.status(self.db)['total'], 1)
        self.assertEqual(f.enqueue(self.db, [ROOT+'a'])['added'], 1)

    def test_parallel_claim_and_settlement(self):
        f.initialize(self.db, ROOT, 257)
        f.enqueue(self.db, [ROOT+str(i) for i in range(256)])
        def worker(_):
            seen = []
            while True:
                batch = f.claim(self.db, 16, 3600)
                if not batch['urls']:
                    return seen
                for url in batch['urls']:
                    f.settle(self.db, url, batch['token'], True)
                    seen.append(url)
        with ThreadPoolExecutor(max_workers=4) as pool:
            urls = [url for result in pool.map(worker, range(4)) for url in result]
        self.assertEqual(len(urls), 257)
        self.assertEqual(set(urls), {ROOT, *(ROOT+str(i) for i in range(256))})
        self.assertEqual(f.status(self.db)['counts'], dict(pending=0, leased=0, done=257, failed=0))

    def test_process_exit_keeps_uncertain_request_reserved(self):
        e.initialize(self.db, ROOT)
        self.child("import os,sys,sirr_engine as e\ne.run(sys.argv[1],authorized=True,fetcher=lambda *a:os._exit(73),sleeper=lambda _:None)")
        state = e.status(self.db)
        self.assertEqual(state['state'], 'running')
        self.assertEqual(state['requests_reserved'], 1)
        self.assertEqual(state['journal'][0]['outcome'], 'reserved')
        with patch.object(e.c, 'fetch_one') as fetch, self.assertRaises(ValueError):
            e.run(self.db, authorized=True, fetcher=fetch)
        fetch.assert_not_called()

    def test_evidence_numeric_overflow(self):
        path = self.root/'input.json'
        for text in ('{"a":1e999}', '{"a":[-1e999]}', '{"a":NaN}', '{"a":Infinity}'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                path.write_text(text, encoding='utf-8')
                ev.read_json(path)

    def test_command_numeric_overflow(self):
        for raw in (b'{"a":1e999}', b'[-1e999]', b'{"a":NaN}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                c.decode(raw)

    def test_finite_numbers_remain_supported(self):
        path = self.root/'input.json'
        path.write_text('[1e100, -0.5, 1e-300, 123]', encoding='utf-8')
        self.assertEqual(ev.read_json(path), [1e100, -0.5, 1e-300, 123])
        self.assertEqual(c.decode(path.read_bytes()), ev.read_json(path))

    def test_benchmark_ratio_overflow(self):
        def report(value):
            return {'schema':'sirr-benchmark/1','config':b.settings('frontier',1,1,3),
                    'profile':{},'result':{},'measurements':[{'wall_seconds':value}]*3}
        with self.assertRaises(ValueError):
            b.compare(report(1), report(5e-324), 10)

    def test_bundle_rejects_float_size(self):
        snapshot = {'schema':'sirr-discovery-input/1','root':ROOT,
                    'pages':[{'url':ROOT,'status':200,'html':'<html lang="en"><title>Home</title><main><h1>Home</h1></main></html>'}]}
        (self.root/'snapshot.json').write_text(json.dumps(snapshot),encoding='utf-8')
        cfg = self.root/'project.json'
        cfg.write_text(json.dumps({'schema':'sirr-project/1','name':'Fixture','inputs':{'snapshot':'snapshot.json'}}),encoding='utf-8')
        bundle = self.root/'bundle'
        c.run(cfg,bundle)
        manifest = bundle/'manifest.json'
        obj = json.loads(manifest.read_bytes())
        obj['files']['report.json']['bytes'] = float(obj['files']['report.json']['bytes'])
        manifest.write_text(json.dumps(obj),encoding='utf-8')
        with self.assertRaises(ValueError):
            c.verify(bundle)
