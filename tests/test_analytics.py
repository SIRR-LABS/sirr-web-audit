import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import sirr_analytics as a
import sirr_intelligence as i
import sirr_sentinel as s
from test_evidence import report


class AnalyticsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name)/'history.db'
        i.init(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def add(self, status=200, url='https://example.com/', **kwargs):
        r = report(); r.update(status=status, requested_url=url, final_url=url, **kwargs)
        with i.connect(self.path, write=True) as db:
            return i.ingest(db, r)['id']

    def reliability(self, limit=1000):
        with i.connect(self.path) as db:
            return a.reliability(db, limit)

    def deployment(self, before, after, **kwargs):
        with i.connect(self.path) as db:
            return a.deployment(db, before, after, **kwargs)

    def test_empty(self):
        self.assertIsNone(self.reliability()['total']['sampled_http_success_pct'])

    def test_sampled_success_unknown(self):
        self.add(); self.add(503); self.add(None)
        total = self.reliability()['total']
        self.assertEqual(total['sampled_http_success_pct'], 50.0)
        self.assertEqual(total['http_unknown'], 1)
        self.assertEqual(total['samples'], 3)

    def test_bool_status_unknown(self):
        self.add(True)
        self.assertEqual(self.reliability()['total']['http_unknown'], 1)

    def test_window_uses_earlier_baseline(self):
        self.add(); self.add(503)
        result = self.reliability(1)
        self.assertTrue(result['truncated'])
        self.assertEqual(result['total']['high_change_records'], 1)
        self.assertEqual(result['total']['comparisons'], 1)

    def test_target_isolation(self):
        self.add(); self.add(503, 'https://other.example/')
        self.assertEqual(self.reliability()['total']['comparisons'], 0)

    def test_coverage(self):
        self.add()
        result = self.reliability()['total']
        self.assertGreater(result['observation_coverage_pct'], 0)
        self.assertLess(result['observation_coverage_pct'], 100)

    def test_limits(self):
        for limit in (0, True, 5001):
            with self.assertRaises(ValueError): self.reliability(limit)

    def test_deployment_pass(self):
        x = self.add(); y = self.add()
        self.assertTrue(self.deployment([x], [y], indexable=True)['gate_passed'])

    def test_multi_target_gate(self):
        x = self.add(); y = self.add(url='https://other.example/')
        z = self.add(); w = self.add(503, 'https://other.example/')
        result = self.deployment([x,y], [z,w])
        self.assertFalse(result['gate_passed'])
        self.assertEqual([r['passed'] for r in result['targets']], [True, False])

    def test_deployment_fail(self):
        x = self.add(); y = self.add(503)
        self.assertFalse(self.deployment([x], [y])['gate_passed'])

    def test_missing_target(self):
        x = self.add(); y = self.add(url='https://other.example/')
        self.assertFalse(self.deployment([x], [y])['gate_passed'])

    def test_duplicate_target(self):
        x = self.add(); y = self.add(); z = self.add()
        with self.assertRaises(ValueError): self.deployment([x,y], [z])

    def test_order_and_missing_id(self):
        x = self.add(); y = self.add()
        for before, after in (([y],[x]), ([x],[99]), ([x,x],[y])):
            with self.assertRaises(ValueError): self.deployment(before,after)

    def test_unknown_required_header(self):
        x = self.add(); y = self.add()
        self.assertFalse(self.deployment([x],[y],headers=['strict-transport-security'])['gate_passed'])

    def test_incidents_not_setup(self):
        with i.connect(self.path) as db: self.assertFalse(a.incidents(db)['available'])

    def test_incident_spans(self):
        with i.connect(self.path, write=True) as db:
            s.setup(db); s.register(db, 'https://example.com/', 900)
        def failed(url):
            r=report(); r['status']=503; return r
        s.run_once(self.path, failed, lambda:1000)
        with i.connect(self.path) as db:
            self.assertEqual(a.incidents(db, 1200)['open'][0]['observed_age_seconds'], 200)
            self.assertIsNone(a.incidents(db, 999)['open'][0]['observed_age_seconds'])
        s.run_once(self.path, lambda url:report(), lambda:1900)
        with i.connect(self.path) as db:
            result=a.incidents(db,2000)
            self.assertEqual(result['median_observed_span_seconds'],900)
            self.assertEqual(result['resolved'],1); self.assertEqual(result['open'],[])

    def test_incident_inconsistent_state(self):
        with i.connect(self.path, write=True) as db:
            s.setup(db); db.execute("INSERT INTO sentinel_incidents VALUES('x','y')")
        with i.connect(self.path) as db, self.assertRaises(ValueError): a.incidents(db)

    def test_cli_gate_exit(self):
        x=self.add(); y=self.add(503)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(a.main(['--db',str(self.path),'deployment','--before',str(x),'--after',str(y)]),1)
            self.assertEqual(a.main(['--db',str(self.path),'reliability']),0)


if __name__ == '__main__':
    unittest.main()
