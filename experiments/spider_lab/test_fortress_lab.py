import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import fortress_lab as f
import ultra_lab as u


class FortressTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name); self.db=self.root/'job.db'
        u.initialize(self.db,31)

    def test_initial_and_complete(self):
        a=f.audit(self.db)
        self.assertEqual((a['pending'],a['undiscovered']), (1,30))
        u.run(self.db,4,500)
        b=f.audit(self.db)
        self.assertTrue(b['complete']); self.assertEqual(b['verified_observed'],31)

    def test_clean_copy_and_resume_original(self):
        u.run(self.db,4,500,10)
        target=self.root/'copy.db'
        result=f.checkpoint_copy(self.db,target)
        self.assertTrue(result['verified']); self.assertEqual(result['audit'],f.audit(self.db))
        u.run(self.db,4,500,21)
        self.assertTrue(f.audit(self.db)['complete'])
        self.assertEqual(f.audit(target)['verified_observed'],10)

    def test_exclusive_copy(self):
        target=self.root/'copy.db'; target.write_bytes(b'keep')
        with self.assertRaises(FileExistsError): f.checkpoint_copy(self.db,target)
        self.assertEqual(target.read_bytes(),b'keep')

    def test_digest_tampering(self):
        u.run(self.db,4,500,1)
        with sqlite3.connect(self.db) as db: db.execute("UPDATE requests SET digest='bad' WHERE path='/'")
        with self.assertRaises(ValueError): f.audit(self.db)

    def test_session_tampering(self):
        u.run(self.db,4,500,1)
        with sqlite3.connect(self.db) as db: db.execute("UPDATE sessions SET robots='failed'")
        with self.assertRaises(ValueError): f.audit(self.db)

    def test_wrong_counter(self):
        with sqlite3.connect(self.db) as db: db.execute('UPDATE job SET bytes=1')
        with self.assertRaises(ValueError): f.audit(self.db)

    def test_stopped_job(self):
        u.run(self.db,4,500,fault='backpressure')
        a=f.audit(self.db)
        self.assertEqual(a['failed'],1); self.assertFalse(a['clean_checkpoint'])
        with self.assertRaises(ValueError): f.checkpoint_copy(self.db,self.root/'copy.db')

    def test_actual_kill_after_https_before_settlement(self):
        u.run(self.db,4,500,10)
        before=f.audit(self.db); marker=self.root/'marker.json'
        code='''import json,os,sys,time
from pathlib import Path
import ultra_lab as u
original=u.Clients.fetch
def intercepted(self,path):
    result=original(self,path)
    if path!='/robots.txt' and result[-1] is None:
        try:
            with Path(sys.argv[2]+'.tmp').open('x') as f:
                json.dump({'path':path,'status':result[0]},f); f.flush(); os.fsync(f.fileno())
            os.replace(sys.argv[2]+'.tmp',sys.argv[2])
        except FileExistsError: pass
        while True: time.sleep(1)
    return result
u.Clients.fetch=intercepted
u.run(sys.argv[1],1,500,4)
'''
        with subprocess.Popen([sys.executable,'-c',code,str(self.db),str(marker)],cwd=Path(u.__file__).parent,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as child:
            try:
                deadline=time.monotonic()+20
                while not marker.exists() and child.poll() is None and time.monotonic()<deadline: time.sleep(.02)
                self.assertTrue(marker.exists(),'Child did not reach post-fetch barrier')
                self.assertIsNone(child.poll())
                child.kill(); child.wait(timeout=5)
            finally:
                if child.poll() is None: child.kill(); child.wait(timeout=5)
        evidence=json.loads(marker.read_text()); self.assertEqual(evidence['status'],200)
        a=f.audit(self.db)
        self.assertEqual(a['state'],'running'); self.assertEqual(a['uncertain_reserved'],4)
        self.assertEqual(a['verified_observed'],10)
        self.assertEqual(a['observed_fingerprint'],before['observed_fingerprint'])
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute('SELECT state FROM requests WHERE path=?',(evidence['path'],)).fetchone()[0],'reserved')
        with patch.object(u,'fixture') as fixture, self.assertRaises(ValueError): u.run(self.db,1,500)
        fixture.assert_not_called()
        with self.assertRaises(ValueError): f.checkpoint_copy(self.db,self.root/'copy.db')


if __name__=='__main__': unittest.main()
