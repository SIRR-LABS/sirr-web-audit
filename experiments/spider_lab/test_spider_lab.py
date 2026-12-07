import sqlite3
import tempfile
import unittest
from pathlib import Path

import spider_lab as lab


class SpiderLabTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name)/'lab.db'

    def test_actual_500_pages(self):
        r = lab.run(self.db,500,4)
        self.assertTrue(r['complete'])
        self.assertEqual(r['actual_http_requests'],501)
        self.assertEqual(r['verified_page_bodies'],500)
        self.assertEqual(r['duplicate_page_requests'],0)
        self.assertEqual(r['outside_fixture_requests'],[])
        self.assertEqual(r['excluded_link_references'],500)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM requests').fetchone()[0],501)
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok')

    def test_single_page(self):
        self.assertTrue(lab.run(self.db,1,1)['complete'])

    def test_backpressure(self):
        r=lab.run(self.db,100,4,'backpressure')
        self.assertFalse(r['complete'])
        self.assertEqual(r['actual_http_requests'],2)
        self.assertEqual(r['reason'],'stopped_after_failed_batch')

    def test_no_redirect(self):
        r=lab.run(self.db,100,4,'redirect')
        self.assertFalse(r['complete'])
        self.assertEqual(r['actual_http_requests'],2)
        self.assertEqual(r['outside_fixture_requests'],[])

    def test_body_budget(self):
        r=lab.run(self.db,100,4,'oversize')
        self.assertFalse(r['complete'])
        self.assertEqual(r['captured_pages'],0)

    def test_unexpected_robots(self):
        r=lab.run(self.db,100,4,'robots')
        self.assertFalse(r['complete'])
        self.assertEqual(r['actual_page_requests'],0)
        self.assertEqual(r['actual_http_requests'],1)

    def test_existing_db(self):
        self.db.write_bytes(b'keep')
        with self.assertRaises(FileExistsError): lab.run(self.db,1,1)
        self.assertEqual(self.db.read_bytes(),b'keep')

    def test_bounds(self):
        for p,w in ((501,4),(0,1),(1,9),(True,1)):
            with self.subTest(p=p,w=w),self.assertRaises(ValueError): lab.run(self.db,p,w)
        self.assertFalse(self.db.exists())

    def test_outside_path(self):
        with self.assertRaises(ValueError): lab.fetch(1,'https://example.invalid/',{'/':0})


if __name__=='__main__':
    unittest.main()
