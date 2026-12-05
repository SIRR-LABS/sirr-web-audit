import copy
import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout, redirect_stderr
from pathlib import Path

import sirr_intelligence as i
import sirr_terminal as t
from test_evidence import report


class TerminalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / 'history.db'
        i.init(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def add(self, r):
        with i.connect(self.db, write=True) as db:
            i.ingest(db, r)

    def snap(self, limit=100):
        with i.connect(self.db) as db:
            return t.snapshot(db, limit)

    def test_empty(self):
        self.assertEqual(self.snap()['rows'], [])
        self.assertIn('LOCAL EVIDENCE SNAPSHOT', t.render(self.snap()))

    def test_previous_outside_window(self):
        self.add(report())
        r = report(); r['status'] = 503; self.add(r)
        s = self.snap(1)
        self.assertTrue(s['truncated'])
        self.assertEqual(s['rows'][0]['previous_id'], 1)
        self.assertEqual(s['rows'][0]['severity'], 'high')

    def test_target_isolation(self):
        self.add(report())
        r = report(); r['requested_url'] = 'https://other.example/'; self.add(r)
        self.assertEqual(self.snap()['target_count'], 2)
        self.assertEqual(self.snap()['rows'][0]['severity'], 'baseline')

    def test_unchanged(self):
        self.add(report()); self.add(report())
        self.assertEqual(self.snap()['rows'][0]['severity'], 'unchanged')

    def test_limit(self):
        for n in (0, 501, True):
            with self.assertRaises(ValueError): self.snap(n)

    def test_injection_escape(self):
        r = report(); r['metadata']['title'] = '</script><img src=x onerror=alert(1)>'
        self.add(r)
        output = t.render(self.snap())
        self.assertNotIn('<img src=x', output)
        self.assertIn(r'\u003c/script\u003e', output)
        self.assertIn(t.digest(t.SCRIPT), output)
        self.assertIn(t.digest(t.STYLE), output)

    def test_payload_limit(self):
        with self.assertRaises(ValueError): t.render({'x': 'a' * t.MAX_PAYLOAD})

    def test_tampered_database(self):
        self.add(report())
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE observations SET previous_hash='bad'")
        with self.assertRaises(ValueError): self.snap()

    def test_cli_no_overwrite(self):
        path = Path(self.tmp.name)/'terminal.html'
        args = ['--db', str(self.db), '--output', str(path)]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(t.main(args), 0)
            original = path.read_bytes()
            self.assertEqual(t.main(args), 2)
            self.assertEqual(path.read_bytes(), original)


if __name__ == '__main__':
    unittest.main()
