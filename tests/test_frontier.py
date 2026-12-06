import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import sirr_frontier as f

ROOT = 'https://example.com/'


class FrontierTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / 'queue.db'
        f.initialize(self.db, ROOT, 8)

    def test_initial(self):
        self.assertEqual(f.status(self.db)['counts']['pending'], 1)

    def test_no_overwrite(self):
        with self.assertRaises(FileExistsError):
            f.initialize(self.db, ROOT)
        self.assertEqual(f.status(self.db)['total'], 1)

    def test_dedup(self):
        self.assertEqual(f.enqueue(self.db, [ROOT+'a', ROOT+'a#x', ROOT])['added'], 1)
        self.assertEqual(f.enqueue(self.db, [ROOT+'a'])['added'], 0)

    def test_invalid_batch_atomic(self):
        with self.assertRaises(ValueError):
            f.enqueue(self.db, [ROOT+'a', 'https://other.example/'])
        self.assertEqual(f.status(self.db)['total'], 1)

    def test_capacity_atomic(self):
        with self.assertRaises(ValueError):
            f.enqueue(self.db, [ROOT+str(i) for i in range(8)])
        self.assertEqual(f.status(self.db)['total'], 1)

    def test_batch_budget(self):
        with self.assertRaises(ValueError):
            f.enqueue(self.db, [ROOT]*(f.MAX_BATCH+1))

    def test_claim_settle(self):
        x = f.claim(self.db, 1)
        self.assertEqual(x['urls'], [ROOT])
        f.settle(self.db, ROOT, x['token'], True)
        self.assertEqual(f.status(self.db)['counts']['done'], 1)
        self.assertEqual(f.claim(self.db)['urls'], [])

    def test_wrong_token(self):
        f.claim(self.db)
        with self.assertRaises(ValueError):
            f.settle(self.db, ROOT, 'wrong', True)
        self.assertEqual(f.status(self.db)['counts']['leased'], 1)

    def test_expiry_and_stale(self):
        with patch.object(f.time, 'time', return_value=100):
            x = f.claim(self.db, 1, 1)
        with patch.object(f.time, 'time', return_value=101):
            with self.assertRaises(ValueError):
                f.settle(self.db, ROOT, x['token'], True)
            y = f.claim(self.db, 1, 1)
            self.assertNotEqual(x['token'], y['token'])
            with self.assertRaises(ValueError):
                f.settle(self.db, ROOT, x['token'], True)
            f.settle(self.db, ROOT, y['token'], False)
        self.assertEqual(f.status(self.db)['counts']['failed'], 1)

    def test_attempt_limit(self):
        for now in (100, 101, 102, 103):
            with patch.object(f.time, 'time', return_value=now):
                batch = f.claim(self.db, 1, 1)
        self.assertEqual(batch['urls'], [])
        self.assertEqual(f.status(self.db)['counts']['failed'], 1)

    def test_parallel_claims(self):
        f.enqueue(self.db, [ROOT+str(i) for i in range(7)])
        with ThreadPoolExecutor(max_workers=2) as pool:
            a, b = pool.map(lambda _: f.claim(self.db, 4), range(2))
        self.assertEqual(len(a['urls'])+len(b['urls']), 8)
        self.assertFalse(set(a['urls']) & set(b['urls']))

    def test_missing_db(self):
        missing = self.db.with_name('missing.db')
        self.assertEqual(f.main([str(missing), 'status']), 2)
        self.assertFalse(missing.exists())

    def test_invalid_budget(self):
        with self.assertRaises(ValueError):
            f.claim(self.db, True)
        with self.assertRaises(ValueError):
            f.claim(self.db, lease_seconds=0)
