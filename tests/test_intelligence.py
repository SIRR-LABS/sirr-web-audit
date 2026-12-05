import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout, redirect_stderr
from pathlib import Path

import sirr_evidence as e
import sirr_intelligence as i
from test_evidence import report


class IntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / 'history.db'
        i.init(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def add(self, r=None):
        with i.connect(self.path, write=True) as db:
            return i.ingest(db, report() if r is None else r)

    def test_empty(self):
        with i.connect(self.path) as db:
            self.assertEqual(i.verify(db)['head_sha256'], i.GENESIS)
            self.assertEqual(i.summary(db)['target_count'], 0)

    def test_init_no_overwrite(self):
        with self.assertRaises(FileExistsError):
            i.init(self.path)

    def test_ingest_and_compare(self):
        first = self.add()
        r = report(); r['status'] = 503
        second = self.add(r)
        self.assertIsNone(first['comparison'])
        self.assertEqual(second['comparison']['counts']['high'], 1)
        with i.connect(self.path) as db:
            self.assertEqual(i.verify(db)['records'], 2)
            self.assertEqual(i.timeline(db, r['requested_url'])[0]['status'], 503)

    def test_distinct_sites(self):
        self.add()
        r = report(); r['requested_url'] = 'https://other.example/'
        self.assertIsNone(self.add(r)['comparison'])
        with i.connect(self.path) as db:
            self.assertEqual(i.summary(db)['target_count'], 2)

    def test_repeat_observation(self):
        a = self.add(); b = self.add()
        self.assertNotEqual(a['chain_sha256'], b['chain_sha256'])
        self.assertEqual(b['comparison']['changes'], [])

    def test_sealed_ingest(self):
        self.assertEqual(self.add(e.seal(report()))['id'], 1)

    def test_tamper_evidence(self):
        self.add()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE observations SET envelope='{}'")
        with i.connect(self.path) as db, self.assertRaises(ValueError):
            i.verify(db)
        with self.assertRaises(ValueError):
            self.add()

    def test_tamper_target(self):
        self.add()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE observations SET target='other'")
        with i.connect(self.path) as db, self.assertRaises(ValueError):
            i.verify(db)

    def test_middle_deletion(self):
        self.add(); self.add(); self.add()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('DELETE FROM observations WHERE id=2')
        with i.connect(self.path) as db, self.assertRaises(ValueError):
            i.verify(db)

    def test_read_only(self):
        with i.connect(self.path) as db, self.assertRaises(sqlite3.OperationalError):
            db.execute('DELETE FROM observations')

    def test_rollback(self):
        with self.assertRaises(RuntimeError):
            with i.connect(self.path, write=True) as db:
                i.ingest(db, report())
                raise RuntimeError('rollback')
        with i.connect(self.path) as db:
            self.assertEqual(i.verify(db)['records'], 0)

    def test_wrong_db(self):
        wrong = Path(self.tmp.name)/'wrong.db'
        with closing(sqlite3.connect(wrong)) as db, db:
            db.execute('CREATE TABLE x (a)')
        with self.assertRaises(ValueError):
            with i.connect(wrong):
                pass

    def test_limit(self):
        self.add(); self.add()
        with i.connect(self.path) as db:
            self.assertEqual(len(i.timeline(db, report()['requested_url'], 1)), 1)
            with self.assertRaises(ValueError):
                i.summary(db, 0)

    def test_cli_checkpoint(self):
        head = self.add()['chain_sha256']
        args = ['--db', str(self.path), 'verify', '--expected-head', head]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(i.main(args), 0)
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute('DELETE FROM observations')
            self.assertEqual(i.main(args), 2)

    def test_cli_roundtrip(self):
        src = Path(self.tmp.name)/'report.json'; src.write_text(json.dumps(report()))
        args = ['--db', str(self.path)]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(i.main(args+['ingest',str(src)]), 0)
            self.assertEqual(i.main(args+['summary']), 0)
            self.assertEqual(i.main(args+['export','99']), 2)
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(i.main(args+['export','1']), 0)
        self.assertEqual(e.unpack(json.loads(out.getvalue())), report())


if __name__ == '__main__':
    unittest.main()
