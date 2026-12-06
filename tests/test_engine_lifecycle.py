"""Cooperative admission pauses; disposable databases and mocked transport."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import sirr_engine as e
from test_engine import ROOT, ROBOTS, response


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name)/'job.db'; e.initialize(self.db,ROOT,budget=5)

    def fetcher(self):
        return Mock(side_effect=lambda url, timeout: response(url,body='User-agent: *',mime='text/plain') if url==ROBOTS else response(url,body='<a href="/a">A</a>'))

    def test_cancel_before_robots(self):
        fetch=self.fetcher(); sleep=Mock()
        r=e.run(self.db,authorized=True,cancel=lambda:True,fetcher=fetch,sleeper=sleep)
        self.assertEqual((r['state'],r['reason'],r['requests_reserved']),('ready','cancelled',0))
        fetch.assert_not_called(); sleep.assert_not_called(); self.assertEqual(e.audit(self.db)['integrity'],'pass')

    def test_cancel_during_pacing(self):
        fetch=self.fetcher(); cancel=Mock(side_effect=[False,True])
        r=e.run(self.db,authorized=True,cancel=cancel,fetcher=fetch,sleeper=Mock())
        self.assertEqual(r['requests_reserved'],0); fetch.assert_not_called()

    def test_deadline_before_first_request(self):
        fetch=self.fetcher(); clock=[0]
        with patch.object(e.time,'monotonic',side_effect=lambda:clock[0]):
            r=e.run(self.db,authorized=True,max_run_seconds=2,fetcher=fetch,sleeper=lambda n:clock.__setitem__(0,clock[0]+n))
        self.assertEqual((r['state'],r['reason'],r['requests_reserved']),('ready','run_deadline',0)); fetch.assert_not_called()

    def test_pause_after_robots_and_resume(self):
        fetch=self.fetcher()
        r=e.run(self.db,authorized=True,fetcher=fetch,sleeper=Mock(),cancel=lambda:fetch.call_count>=1)
        self.assertEqual((r['state'],r['reason'],r['requests_reserved']),('ready','cancelled',1))
        self.assertEqual(e.audit(self.db)['page_reservations'],0)
        e.run(self.db,authorized=True,steps=1,fetcher=fetch,sleeper=Mock())
        self.assertEqual([x.args[0] for x in fetch.call_args_list],[ROBOTS,ROBOTS,ROOT])

    def test_deadline_after_page_preserves_capture(self):
        fetch=self.fetcher(); clock=[0]
        def acquire(url,timeout):
            out=fetch(url,timeout)
            if url==ROOT: clock[0]=10
            return out
        with patch.object(e.time,'monotonic',side_effect=lambda:clock[0]):
            r=e.run(self.db,authorized=True,max_run_seconds=5,fetcher=acquire,sleeper=Mock())
        self.assertEqual((r['state'],r['reason'],r['requests_reserved']),('ready','run_deadline',2))
        self.assertEqual(e.export(self.db)['pages'][0]['status'],200)
        self.assertEqual(e.audit(self.db)['unsettled_reservations'],0)
        self.assertEqual(fetch.call_count,2)

    def test_budget_exhaustion_takes_precedence(self):
        db=self.db.with_name('short.db'); e.initialize(db,ROOT,budget=2)
        fetch=self.fetcher(); r=e.run(db,authorized=True,fetcher=fetch,sleeper=Mock(),cancel=lambda:fetch.call_count>=2)
        self.assertEqual(r['state'],'stopped'); self.assertIn(r['reason'],('queue_exhausted','request_budget'))

    def test_invalid_controls_no_requests(self):
        fetch=self.fetcher()
        for kwargs in ({'max_run_seconds':0},{'max_run_seconds':True},{'max_run_seconds':3601},{'cancel':True}):
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):
                e.run(self.db,authorized=True,fetcher=fetch,**kwargs)
        fetch.assert_not_called(); self.assertEqual(e.audit(self.db)['requests_reserved'],0)

    def test_inflight_interrupt_still_fail_closed(self):
        fetch=Mock(side_effect=[response(ROBOTS,body='User-agent: *',mime='text/plain'),KeyboardInterrupt()])
        with self.assertRaises(KeyboardInterrupt): e.run(self.db,authorized=True,max_run_seconds=60,fetcher=fetch,sleeper=Mock())
        self.assertEqual(e.audit(self.db)['unsettled_reservations'],1)
        with self.assertRaises(ValueError): e.run(self.db,authorized=True,fetcher=fetch,sleeper=Mock())
        self.assertEqual(fetch.call_count,2)
