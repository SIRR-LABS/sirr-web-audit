import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import Mock, patch

import sirr_engine as e
import sirr_origin_guard as g
from test_engine import ROOT, ROBOTS, response


class OriginGuardTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name); self.guard=self.root/'guard.db'; g.initialize(self.guard,ROOT)
        self.real_run=e.run
        self.sleep=patch.object(g.time,'sleep',Mock()); self.sleep.start(); self.addCleanup(self.sleep.stop)
        self.fetch=Mock(side_effect=lambda url, timeout: response(url,body='User-agent: *\nDisallow:',mime='text/plain') if url==ROBOTS else response(url))

    def job(self, name, root=ROOT, budget=25):
        path=self.root/name; e.initialize(path,root,budget=budget); return path

    def delegate(self, path, **kw):
        return self.real_run(path,fetcher=self.fetch,sleeper=Mock(),**kw)

    def run_job(self, path, **kw):
        with patch.object(g.e,'run',side_effect=self.delegate):
            return g.run_guarded(self.guard,path,authorized=True,**kw)

    def test_read_only_and_existing(self):
        before=self.guard.read_bytes(); self.assertEqual(g.status(self.guard)['remaining'],25)
        with self.assertRaises(FileExistsError): g.initialize(self.guard,ROOT)
        self.assertEqual(self.guard.read_bytes(),before)

    def test_requires_authorization(self):
        with patch.object(g.e,'run') as run,self.assertRaises(ValueError): g.run_guarded(self.guard,self.job('one'))
        run.assert_not_called(); self.assertEqual(g.status(self.guard)['charged_attempts'],0)

    def test_other_origin(self):
        with patch.object(g.e,'run') as run,self.assertRaises(ValueError): g.run_guarded(self.guard,self.job('one','https://other.example/'),authorized=True)
        run.assert_not_called()

    def test_actual_engine_and_cooldown(self):
        r=self.run_job(self.job('one'),steps=1)
        self.assertEqual(r['guard']['charged_attempts'],2); self.assertEqual(r['guard']['state'],'ready')
        g.time.sleep.assert_called_once_with(30); self.assertEqual(self.fetch.call_count,2)

    def test_shared_cap_across_jobs(self):
        for k in range(12): self.run_job(self.job(str(k)),steps=1)
        self.assertEqual(g.status(self.guard)['remaining'],1)
        with self.assertRaises(ValueError): self.run_job(self.job('last'),steps=1)
        self.assertEqual(self.fetch.call_count,24)

    def test_cancel_without_request_refunds(self):
        r=self.run_job(self.job('one'),steps=1,cancel=lambda:True)
        self.assertEqual(r['guard']['remaining'],25); self.fetch.assert_not_called(); g.time.sleep.assert_not_called()

    def test_backpressure_blocks_other_jobs(self):
        self.fetch.side_effect=[response(ROBOTS,body='User-agent: *',mime='text/plain'),response(ROOT,503)]
        self.assertEqual(self.run_job(self.job('one'),steps=1)['guard']['state'],'blocked')
        with self.assertRaises(ValueError): self.run_job(self.job('two'),steps=1)
        self.assertEqual(self.fetch.call_count,2)

    def test_uncertain_failure_retains_hold(self):
        self.fetch.side_effect=KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt): self.run_job(self.job('one'),steps=1)
        self.assertEqual(g.status(self.guard)['state'],'held')
        with self.assertRaises(ValueError): self.run_job(self.job('two'),steps=1)
        self.assertEqual(self.fetch.call_count,1)

    def test_concurrent_run_refused(self):
        first,second=self.job('one'),self.job('two'); entered=Event(); release=Event()
        def slow(path,**kw):
            entered.set(); self.assertTrue(release.wait(5)); return self.delegate(path,**kw)
        with patch.object(g.e,'run',side_effect=slow), ThreadPoolExecutor(max_workers=1) as pool:
            pending=pool.submit(g.run_guarded,self.guard,first,authorized=True,steps=1)
            try:
                self.assertTrue(entered.wait(5))
                with self.assertRaises(ValueError): g.run_guarded(self.guard,second,authorized=True,steps=1)
                self.assertEqual(g.status(self.guard)['state'],'held')
            finally: release.set()
            self.assertEqual(pending.result(timeout=5)['guard']['state'],'ready')
        self.assertEqual(self.fetch.call_count,2)

    def test_corrupted_guard_refused(self):
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.guard)) as db, db: db.execute('UPDATE guard SET charged=26')
        with self.assertRaises(ValueError): self.run_job(self.job('one'),steps=1)
        self.fetch.assert_not_called()
