import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import sirr_engine as e
from test_engine import ROOT, ROBOTS, response


class EngineAuditTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name)/'engine.db'
        e.initialize(self.db, ROOT, budget=5)

    def capture(self, last=None):
        fetch = Mock(side_effect=[response(ROBOTS, body='User-agent: *', mime='text/plain'),
                                  response(ROOT, body='<a href="/a">A</a>') if last is None else last])
        e.run(self.db, authorized=True, steps=1, fetcher=fetch, sleeper=Mock())
        return fetch

    def mutate(self, sql, params=()):
        with e.tx(self.db) as db: db.execute(sql, params)

    def reject_without_requests(self):
        fetch = Mock(); before = self.db.read_bytes()
        with self.assertRaises(ValueError): e.audit(self.db)
        with self.assertRaises(ValueError): e.export(self.db)
        with self.assertRaises(ValueError): e.run(self.db, authorized=True, fetcher=fetch)
        fetch.assert_not_called(); self.assertEqual(self.db.read_bytes(), before)

    def test_initial_read_only(self):
        before = self.db.read_bytes(); report = e.audit(self.db)
        self.assertEqual(report['requests_reserved'], 0)
        self.assertEqual(report['queue']['pending'], 1)
        self.assertEqual(e.main([str(self.db), 'audit']), 0)
        self.assertEqual(self.db.read_bytes(), before)

    def test_pause_resume(self):
        self.capture(); report = e.audit(self.db)
        self.assertEqual((report['state'],report['requests_reserved'],report['page_reservations']), ('ready',2,1))
        fetch = Mock(side_effect=[response(ROBOTS, body='User-agent: *', mime='text/plain'), response(ROOT+'a')])
        e.run(self.db, authorized=True, fetcher=fetch, sleeper=Mock())
        self.assertEqual(e.audit(self.db)['requests_reserved'],4)

    def test_unknown_capture(self):
        self.capture(OSError('fixture'))
        report = e.audit(self.db)
        self.assertEqual((report['unknown_outcomes'], report['queue']['unknown']), (1,1))
        self.assertIsNone(e.export(self.db)['pages'][0]['status'])

    def test_interrupted_capture(self):
        with self.assertRaises(KeyboardInterrupt): self.capture(KeyboardInterrupt())
        self.assertEqual(e.audit(self.db)['unsettled_reservations'],1)
        fetch=Mock()
        with self.assertRaises(ValueError): e.run(self.db, authorized=True, fetcher=fetch)
        fetch.assert_not_called()

    def test_missing_preflight(self):
        self.capture(); self.mutate("DELETE FROM journal WHERE kind='robots'")
        self.reject_without_requests()

    def test_mismatched_status(self):
        self.capture(); self.mutate("UPDATE journal SET status=404 WHERE kind='page'")
        self.reject_without_requests()

    def test_inconsistent_resources(self):
        self.capture(); self.mutate('UPDATE job SET html_bytes=0')
        self.reject_without_requests()

    def test_out_of_origin_queue(self):
        self.capture(); self.mutate("UPDATE queue SET url='https://other.example/' WHERE state='pending'")
        self.reject_without_requests()

    def test_missing_database_not_created(self):
        missing=self.db.with_name('missing.db')
        with self.assertRaises(sqlite3.OperationalError): e.audit(missing)
        self.assertFalse(missing.exists())

    def test_backpressure_is_terminal(self):
        self.capture(response(ROOT,503))
        self.assertEqual(e.audit(self.db)['state'],'stopped')
        self.mutate("UPDATE job SET state='ready',reason='step_limit'")
        self.reject_without_requests()
