import sqlite3
import tempfile
import unittest
from pathlib import Path

import ultra_lab as u


class UltraLabTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / 'lab.db'

    def test_clean_resume(self):
        u.initialize(self.db, 31)
        a = u.run(self.db, 4, 500, 10)
        self.assertEqual(a['state'], 'paused')
        self.assertEqual(a['page_requests'], 10)
        b = u.run(self.db, 4, 500, 21)
        self.assertEqual(b['state'], 'complete')
        self.assertEqual(b['page_requests'], 21)
        self.assertTrue(a['exact_session_requests'] and b['exact_session_requests'])
        self.assertTrue(u.verify(self.db)['complete'])

    def test_uncertain_state_refused(self):
        u.initialize(self.db, 3)
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE job SET state='running'")
            db.execute("UPDATE requests SET state='reserved'")
        with self.assertRaises(ValueError):
            u.run(self.db)

    def test_backpressure(self):
        u.initialize(self.db, 3)
        r = u.run(self.db, fault='backpressure')
        self.assertEqual(r['state'], 'stopped')
        self.assertEqual(r['http_requests'], 2)
        with self.assertRaises(ValueError):
            u.run(self.db)

    def test_tamper(self):
        u.initialize(self.db, 3)
        u.run(self.db, 2, 500)
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE requests SET digest='invalid' WHERE path='/'")
        r = u.verify(self.db)
        self.assertFalse(r['complete'])
        self.assertEqual(r['invalid_bodies'], 1)

    def test_bounds_and_exclusive_init(self):
        with self.assertRaises(ValueError):
            u.initialize(self.db, 100001)
        u.initialize(self.db, 1)
        with self.assertRaises(FileExistsError):
            u.initialize(self.db, 1)
        for kwargs in ({'workers':17}, {'rate':2001}, {'step':0}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                u.run(self.db, **kwargs)


if __name__ == '__main__':
    unittest.main()
