import http.client
import sqlite3
import ssl
import tempfile
import unittest
from pathlib import Path

import network_lab as n


class NetworkLabTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/'lab.db'

    def test_tls_reuse_and_integrity(self):
        r=n.run(self.db,100,4)
        self.assertTrue(r['complete']); self.assertEqual(r['http_requests'],101)
        self.assertEqual(r['verified_pages'],100); self.assertLessEqual(r['tls_connections'],4)
        self.assertEqual(r['duplicate_page_requests'],0)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok')

    def test_no_reuse(self):
        r=n.run(self.db,20,4,reuse=False)
        self.assertTrue(r['complete']); self.assertEqual(r['tls_connections'],21)

    def test_pacing(self):
        r=n.run(self.db,10,4,rate=100)
        self.assertTrue(r['complete']); self.assertGreaterEqual(r['minimum_admission_gap_seconds'],0.01)
        self.assertEqual(r['admissions'],11)

    def test_untrusted_certificate(self):
        with n.fixture(1) as (port,allowed,counts,connections,context):
            c=http.client.HTTPSConnection('127.0.0.1',port,context=ssl.create_default_context(),timeout=5)
            try:
                with self.assertRaises(ssl.SSLCertVerificationError): c.request('GET','/')
            finally: c.close()
            self.assertEqual(sum(counts.values()),0)

    def test_backpressure(self):
        r=n.run(self.db,100,4,fault='backpressure')
        self.assertFalse(r['complete']); self.assertEqual(r['http_requests'],2)
        self.assertEqual(r['reason'],'stopped_after_failed_batch')

    def test_redirect(self):
        r=n.run(self.db,100,4,fault='redirect')
        self.assertFalse(r['complete']); self.assertEqual(r['http_requests'],2)

    def test_existing_database(self):
        self.db.write_bytes(b'keep')
        with self.assertRaises(FileExistsError): n.run(self.db,1)
        self.assertEqual(self.db.read_bytes(),b'keep')

    def test_bounds(self):
        for kwargs in ({'pages':10001},{'workers':9},{'rate':501},{'pages':True},{'reuse':1}):
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError): n.run(self.db,**kwargs)
        self.assertFalse(self.db.exists())

    def test_scope_rejected_before_connection(self):
        c=n.Clients(1,{'/':0},ssl.create_default_context(),500,True)
        with self.assertRaises(ValueError): c.fetch('https://example.invalid/')
        self.assertEqual(c.pacer.count,0)


if __name__=='__main__':
    unittest.main()
