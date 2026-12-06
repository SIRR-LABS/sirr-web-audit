import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import sirr_crawl as c
import sirr_discovery as d
import sirr_web_audit as w

ROOT = 'https://example.com/'
ROBOTS = ROOT + 'robots.txt'


def response(path, status=200, body='', mime='text/html'):
    return w.Response(ROOT + path, status, {'content-type': mime}, body.encode())


class CrawlTests(unittest.TestCase):
    def run_site(self, pages, robots='User-agent: *\nDisallow:', **kw):
        fetch = Mock(side_effect=lambda url, timeout: {ROBOTS: response('robots.txt', body=robots, mime='text/plain'), **pages}[url])
        sleep = Mock()
        result = c.collect(ROOT, authorized=True, fetcher=fetch, sleeper=sleep, **kw)
        return result, [x.args[0] for x in fetch.call_args_list], sleep

    def test_authorization(self):
        fetch = Mock()
        with self.assertRaises(ValueError):
            c.collect(ROOT, fetcher=fetch)
        fetch.assert_not_called()

    def test_robots_fail_closed(self):
        for rules in ('', 'User-agent: *\nDisallow: /*.pdf$', 'User-agent: *\nRequest-rate: 1/60', 'Disallow: /'):
            with self.subTest(rules=rules), self.assertRaises(ValueError):
                self.run_site({}, robots=rules)

    def test_robots_non_200(self):
        with self.assertRaises(ValueError):
            c.robots_policy(response('robots.txt', 404, mime='text/plain'))

    def test_root_blocked(self):
        with self.assertRaises(ValueError):
            self.run_site({}, robots='User-agent: *\nDisallow: /')

    def test_scope_and_depth(self):
        pages = {ROOT: response('', body='<a href="/a">A</a><a href="https://other.example/x">X</a><a href="/q?x=1">Q</a><a href="/x%2fy">P</a><a href="/a#x">A</a>'), ROOT+'a': response('a', body='<a href="/b">B</a>')}
        r, calls, sleep = self.run_site(pages, max_depth=1)
        self.assertEqual(calls, [ROBOTS, ROOT, ROOT+'a'])
        self.assertEqual(sleep.call_count, 2)
        self.assertEqual(d.analyze(r)['link_states']['success'], 1)

    def test_request_budget(self):
        r, calls, _ = self.run_site({ROOT: response('', body='<a href="/a">A</a>')}, max_requests=2)
        self.assertEqual(calls, [ROBOTS, ROOT])
        self.assertEqual(r['collection']['stop_reason'], 'request_budget')

    def test_robots_union_and_delay(self):
        r, calls, sleep = self.run_site({ROOT: response('', body='<a href="/private">P</a><a href="/ok">O</a>'), ROOT+'ok': response('ok')}, robots='User-agent: Other\nDisallow: /private\nUser-agent: *\nAllow: /private\nCrawl-delay: 3')
        self.assertEqual(calls, [ROBOTS, ROOT, ROOT+'ok'])
        self.assertEqual([x.args[0] for x in sleep.call_args_list], [3, 3])

    def test_redirect_not_followed(self):
        r, calls, _ = self.run_site({ROOT: response('', 302)})
        self.assertEqual(calls, [ROBOTS, ROOT])
        self.assertEqual(r['pages'][0]['status'], 302)
        self.assertIsNone(r['pages'][0]['html'])

    def test_backpressure(self):
        for status in (429, 503):
            r, calls, _ = self.run_site({ROOT: response('', status)})
            self.assertEqual(r['collection']['stop_reason'], 'server_backpressure')
            self.assertEqual(len(calls), 2)

    def test_capture_error(self):
        fetch = Mock(side_effect=[response('robots.txt', body='User-agent: *', mime='text/plain'), OSError('fixture')])
        r = c.collect(ROOT, authorized=True, fetcher=fetch, sleeper=Mock())
        self.assertIsNone(r['pages'][0]['status'])
        self.assertEqual(r['collection']['stop_reason'], 'capture_error')

    def test_external_base(self):
        r, calls, _ = self.run_site({ROOT: response('', body='<base href="https://other.example/"><a href="/a">A</a>')})
        self.assertEqual(calls, [ROBOTS, ROOT])

    def test_body_budget(self):
        r, _, _ = self.run_site({ROOT: response('', body='x'*(c.BODY_LIMIT+1))})
        self.assertEqual(r['collection']['stop_reason'], 'html_budget')
        self.assertIsNone(r['pages'][0]['html'])

    def test_invalid_budgets(self):
        for kw in ({'max_requests': 26}, {'delay': 0}, {'max_depth': 5}, {'timeout': 16}, {'max_requests': True}):
            fetch = Mock()
            with self.assertRaises(ValueError):
                c.collect(ROOT, authorized=True, fetcher=fetch, **kw)
            fetch.assert_not_called()

    def test_invalid_urls(self):
        for value in ('http://example.com/', ROOT+'%2e', ROOT+'a//b', ROOT+'a/../b', ROOT+'a?q=x', 'https://user@example.com/'):
            self.assertIsNone(c.safe_url(value))

    def test_transport_refuses_private_resolution(self):
        with patch.object(w, 'public_addresses', side_effect=w.AuditError('private')), patch.object(w, 'PinnedHTTPS') as conn:
            with self.assertRaises(w.AuditError):
                c.fetch_one(ROOT, 8)
            conn.assert_not_called()

    def test_transport_pinned_no_redirect(self):
        with patch.object(w, 'public_addresses', return_value=['93.184.216.34']), patch.object(w, 'PinnedHTTPS') as cls:
            conn = cls.return_value
            res = conn.getresponse.return_value
            res.status = 302
            res.getheaders.return_value = [('Location', 'https://other.example/')]
            self.assertEqual(c.fetch_one(ROOT, 8).status, 302)
            cls.assert_called_once_with('example.com', 443, '93.184.216.34', 8)
            conn.request.assert_called_once()
            res.read.assert_not_called()
            conn.close.assert_called_once()

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'result.json'
            p.write_text('keep')
            with patch.object(c, 'collect') as collect:
                self.assertEqual(c.main([ROOT, '--authorized', '--output', str(p)]), 2)
                collect.assert_not_called()
            self.assertEqual(p.read_text(), 'keep')
