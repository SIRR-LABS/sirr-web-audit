import contextlib
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sirr_intelligence as i
import sirr_sentinel as s
from test_evidence import report


class SentinelTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / 'history.db'
        i.init(self.path)
        with i.connect(self.path, write=True) as db:
            s.setup(db)
            s.register(db, 'https://example.com/', 900, True)

    def tearDown(self):
        self.tmp.cleanup()

    def run_at(self, now, capture=lambda url: report()):
        return s.run_once(self.path, capture, lambda: now)

    def events(self):
        with i.connect(self.path) as db:
            return [tuple(r) for r in db.execute('SELECT signal,transition,observed FROM sentinel_events ORDER BY id')]

    def test_due_and_interval(self):
        self.assertEqual(self.run_at(1000)['state'], 'completed')
        self.assertEqual(self.run_at(1899)['state'], 'not_due')
        self.assertEqual(self.run_at(1900)['state'], 'completed')

    def test_global_spacing(self):
        with i.connect(self.path, write=True) as db:
            s.register(db, 'https://other.example/', 900)
        self.run_at(1000)
        self.assertEqual(self.run_at(1119)['state'], 'not_due')
        def other(url):
            r = report(); r['requested_url'] = url; return r
        self.assertEqual(self.run_at(1120, other)['state'], 'completed')

    def test_incident_lifecycle(self):
        def failed(url):
            r = report(); r['status'] = 503; return r
        self.run_at(1000, failed); self.run_at(1900, failed); self.run_at(2800)
        self.assertEqual(self.events(), [('http.success','opened','fail'), ('http.success','resolved','pass')])

    def test_unknown_not_recovered(self):
        def missing(url):
            r = report(); del r['metadata']['title']; return r
        self.run_at(1000, missing); self.run_at(1900, missing)
        self.assertEqual(self.events(), [('index.title','opened','unknown')])

    def test_capture_failure_and_recovery(self):
        def failed(url): raise subprocess.TimeoutExpired('worker', 90)
        self.assertEqual(self.run_at(1000, failed)['state'], 'failed')
        self.assertEqual(self.run_at(1900, failed)['state'], 'failed')
        self.run_at(2800)
        self.assertEqual(self.events(), [('capture.failure','opened','fail'), ('capture.failure','resolved','pass')])
        with i.connect(self.path) as db:
            self.assertEqual(i.verify(db)['records'], 1)

    def test_pause_resume(self):
        with i.connect(self.path, write=True) as db: s.enable(db, 'https://example.com/', False)
        self.assertEqual(self.run_at(1000)['state'], 'not_due')
        with i.connect(self.path, write=True) as db: s.enable(db, 'https://example.com/', True)
        self.assertEqual(self.run_at(1000)['state'], 'completed')

    def test_invalid_registration(self):
        with i.connect(self.path, write=True) as db:
            for url, interval in [('http://example.com/',900),('https://other.example/',899),('https://other.example/',True)]:
                with self.assertRaises(ValueError): s.register(db,url,interval)

    def test_abandoned_claim(self):
        with i.connect(self.path, write=True) as db: old = s.claim(db, 1000)
        self.assertEqual(self.run_at(1119)['state'], 'not_due')
        self.assertEqual(self.run_at(1900)['state'], 'completed')
        with i.connect(self.path, write=True) as db:
            with self.assertRaises(ValueError): s.finish(db,old,report())
            self.assertEqual(s.status(db,1900)['attempt_counts']['abandoned'],1)

    def test_wrong_target(self):
        def other(url):
            r = report(); r['requested_url'] = 'https://other.example/'; return r
        self.assertEqual(self.run_at(1000, other)['state'], 'failed')
        with i.connect(self.path) as db: self.assertEqual(i.verify(db)['records'],0)

    def test_worker_timeout(self):
        with patch.object(s.subprocess, 'run', side_effect=subprocess.TimeoutExpired('worker',90)) as runner:
            with self.assertRaises(subprocess.TimeoutExpired): s.capture('https://example.com/')
            self.assertEqual(runner.call_args.kwargs['timeout'],90)
            self.assertFalse(runner.call_args.kwargs.get('shell',False))

    def test_explicit_network_flag(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ex:
            s.main(['--db',str(self.path),'run'])
        self.assertEqual(ex.exception.code,2)

    def test_clock_rollback(self):
        self.run_at(1000)
        self.assertEqual(self.run_at(500)['state'],'not_due')


if __name__ == '__main__':
    unittest.main()
