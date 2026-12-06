import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import sirr_engine as e
import sirr_frontier as f
import sirr_discovery as d
import sirr_web_audit as w

ROOT = 'https://example.com/'
ROBOTS = ROOT + 'robots.txt'


def response(url, status=200, body='', mime='text/html'):
    return w.Response(url, status, {'content-type':mime}, body.encode())


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / 'engine.db'

    def setup_job(self, **kw):
        e.initialize(self.db, ROOT, **kw)

    def fetch(self, pages, rules='User-agent: *\nDisallow:'):
        return Mock(side_effect=lambda url, timeout: response(ROBOTS, body=rules, mime='text/plain') if url==ROBOTS else pages[url])

    def test_no_authorization(self):
        self.setup_job()
        fetch = Mock()
        with self.assertRaises(ValueError):
            e.run(self.db, fetcher=fetch)
        fetch.assert_not_called()
        self.assertEqual(e.status(self.db)['requests_reserved'], 0)

    def test_resume_fresh_robots_budget_and_pacing(self):
        self.setup_job(budget=5, delay=2)
        fetch = self.fetch({ROOT:response(ROOT,body='<a href="/a">a</a>'), ROOT+'a':response(ROOT+'a')}, 'User-agent: *\nCrawl-delay: 3')
        sleep = Mock()
        first = e.run(self.db, authorized=True, steps=1, fetcher=fetch, sleeper=sleep)
        self.assertEqual((first['state'],first['requests_reserved']), ('ready',2))
        second = e.run(self.db, authorized=True, steps=1, fetcher=fetch, sleeper=sleep)
        self.assertEqual((second['state'],second['requests_reserved']), ('stopped',4))
        self.assertEqual([x.args[0] for x in fetch.call_args_list], [ROBOTS,ROOT,ROBOTS,ROOT+'a'])
        self.assertEqual([x.args[0] for x in sleep.call_args_list], [2,3,3,3])
        self.assertEqual(d.analyze(e.export(self.db))['link_states']['success'],1)

    def test_budget_counts_robots(self):
        self.setup_job(budget=2)
        fetch = self.fetch({ROOT:response(ROOT,body='<a href="/a">a</a>')})
        r = e.run(self.db,authorized=True,fetcher=fetch,sleeper=Mock())
        self.assertEqual(r['requests_reserved'],2)
        self.assertEqual(r['reason'],'request_budget')
        self.assertEqual(fetch.call_count,2)
        with self.assertRaises(ValueError):
            e.run(self.db,authorized=True,fetcher=fetch)

    def test_robots_block_root(self):
        self.setup_job()
        fetch=self.fetch({},'User-agent: *\nDisallow: /')
        r=e.run(self.db,authorized=True,fetcher=fetch,sleeper=Mock())
        self.assertEqual(r['reason'],'robots_blocked_root')
        self.assertEqual(fetch.call_count,1)
        self.assertIsNone(e.export(self.db)['pages'][0]['status'])

    def test_robots_change_on_resume(self):
        self.setup_job()
        e.run(self.db,authorized=True,steps=1,fetcher=self.fetch({ROOT:response(ROOT,body='<a href="/a">a</a>')}),sleeper=Mock())
        fetch=self.fetch({},'User-agent: *\nDisallow: /a')
        r=e.run(self.db,authorized=True,fetcher=fetch,sleeper=Mock())
        self.assertEqual(r['queue']['blocked'],1)
        self.assertEqual(fetch.call_count,1)

    def test_backpressure_terminal(self):
        self.setup_job()
        fetch=self.fetch({ROOT:response(ROOT,429)})
        r=e.run(self.db,authorized=True,fetcher=fetch,sleeper=Mock())
        self.assertEqual(r['reason'],'server_backpressure')
        self.assertEqual(e.export(self.db)['pages'][0]['status'],429)
        with self.assertRaises(ValueError):
            e.run(self.db,authorized=True,fetcher=fetch)

    def test_transport_error_unknown(self):
        self.setup_job()
        fetch=Mock(side_effect=[response(ROBOTS,body='User-agent: *',mime='text/plain'),OSError('fixture')])
        r=e.run(self.db,authorized=True,fetcher=fetch,sleeper=Mock())
        self.assertEqual(r['reason'],'capture_error')
        self.assertEqual(r['journal'][-1]['outcome'],'unknown')
        self.assertIsNone(e.export(self.db)['pages'][0]['status'])

    def test_interruption_no_replay(self):
        self.setup_job()
        fetch=Mock(side_effect=[response(ROBOTS,body='User-agent: *',mime='text/plain'),KeyboardInterrupt()])
        with self.assertRaises(KeyboardInterrupt):
            e.run(self.db,authorized=True,fetcher=fetch,sleeper=Mock())
        r=e.status(self.db)
        self.assertEqual(r['state'],'running')
        self.assertEqual(r['journal'][-1]['outcome'],'reserved')
        with self.assertRaises(ValueError):
            e.run(self.db,authorized=True,fetcher=fetch,sleeper=Mock())
        self.assertEqual(fetch.call_count,2)

    def test_concurrent_start_rejected(self):
        self.setup_job()
        def fetch(url, timeout):
            with self.assertRaises(ValueError):
                e.run(self.db,authorized=True,fetcher=Mock())
            return response(url,body='User-agent: *',mime='text/plain') if url==ROBOTS else response(url)
        self.assertEqual(e.run(self.db,authorized=True,fetcher=fetch,sleeper=Mock())['state'],'stopped')

    def test_frontier_seed_copy(self):
        frontier=self.db.with_name('frontier.db')
        f.initialize(frontier,ROOT)
        f.enqueue(frontier,[ROOT+'a',ROOT+'b'])
        self.setup_job(budget=3,frontier=frontier)
        self.assertEqual(e.status(self.db)['queue']['pending'],2)
        self.assertEqual(f.status(frontier)['counts']['pending'],3)
        fetch=self.fetch({ROOT:response(ROOT),ROOT+'a':response(ROOT+'a')})
        e.run(self.db,authorized=True,fetcher=fetch,sleeper=Mock())
        self.assertEqual([x.args[0] for x in fetch.call_args_list],[ROBOTS,ROOT,ROOT+'a'])

    def test_frontier_scope_mismatch(self):
        frontier=self.db.with_name('frontier.db')
        f.initialize(frontier,'https://other.example/')
        with self.assertRaises(ValueError):
            self.setup_job(frontier=frontier)
        self.assertFalse(self.db.exists())

    def test_no_cross_origin_redirect_or_query(self):
        self.setup_job()
        fetch=self.fetch({ROOT:response(ROOT,body='<a href="https://other.example/">x</a><a href="/a?q=1">q</a><a href="/a">a</a>'),ROOT+'a':response(ROOT+'a',302)})
        e.run(self.db,authorized=True,fetcher=fetch,sleeper=Mock())
        self.assertEqual([x.args[0] for x in fetch.call_args_list],[ROBOTS,ROOT,ROOT+'a'])

    def test_invalid_or_existing_db(self):
        with self.assertRaises(ValueError):
            self.setup_job(budget=26)
        self.setup_job()
        with self.assertRaises(FileExistsError):
            self.setup_job()
        self.assertEqual(e.status(self.db)['requests_reserved'],0)

    def test_body_limit(self):
        self.setup_job()
        fetch=self.fetch({ROOT:response(ROOT,body='x'*(e.c.BODY_LIMIT+1))})
        self.assertEqual(e.run(self.db,authorized=True,fetcher=fetch,sleeper=Mock())['reason'],'capture_error')

    def test_no_depth_expansion(self):
        self.setup_job(depth=0)
        fetch=self.fetch({ROOT:response(ROOT,body='<a href="/a">a</a>')})
        e.run(self.db,authorized=True,fetcher=fetch,sleeper=Mock())
        self.assertEqual(fetch.call_count,2)

    def test_no_export_overwrite(self):
        self.setup_job()
        out=self.db.with_name('report.json'); out.write_text('keep')
        self.assertEqual(e.main([str(self.db),'export','--output',str(out)]),2)
        self.assertEqual(out.read_text(),'keep')
