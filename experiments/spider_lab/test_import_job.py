import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import integration_lab as i
import sirr_engine as e
import sirr_web_audit as w

ROOT='https://example.com/'


class ImportJobTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name); self.db=self.path/'job.db'; self.out=self.path/'bundle'
        e.initialize(self.db,ROOT,budget=5)

    def capture(self, last):
        fetch=Mock(side_effect=[w.Response(ROOT+'robots.txt',200,{'content-type':'text/plain'},b'User-agent: *\nDisallow:'),last])
        e.run(self.db,authorized=True,fetcher=fetch,sleeper=Mock())

    def test_import_preserves_source(self):
        self.capture(w.Response(ROOT,200,{'content-type':'text/html'},b'<html><head><title>Home</title></head></html>'))
        before=self.db.read_bytes()
        with patch.object(e,'run') as run:
            result=i.import_job(self.db,self.out)
            run.assert_not_called()
        self.assertEqual(result['coverage']['known_status_urls'],1)
        self.assertEqual(i.verify(self.out),result)
        self.assertEqual(self.db.read_bytes(),before)

    def test_unknown_status(self):
        self.capture(OSError('fixture'))
        self.assertEqual(i.import_job(self.db,self.out)['coverage']['unknown_status_urls'],1)

    def test_corrupted_state(self):
        with e.tx(self.db) as db: db.execute('UPDATE job SET html_bytes=10')
        before=self.db.read_bytes()
        with self.assertRaises(ValueError): i.import_job(self.db,self.out)
        self.assertFalse(self.out.exists()); self.assertEqual(self.db.read_bytes(),before)

    def test_interrupted_state(self):
        with self.assertRaises(KeyboardInterrupt): self.capture(KeyboardInterrupt())
        with self.assertRaises(ValueError): i.import_job(self.db,self.out)
        self.assertFalse(self.out.exists())

    def test_missing_source(self):
        missing=self.path/'missing.db'
        with self.assertRaises(ValueError): i.import_job(missing,self.out)
        self.assertFalse(missing.exists()); self.assertFalse(self.out.exists())

    def test_no_overwrite(self):
        self.out.mkdir(); keep=self.out/'keep'; keep.write_text('keep')
        with self.assertRaises(FileExistsError): i.import_job(self.db,self.out)
        self.assertEqual(keep.read_text(),'keep')
