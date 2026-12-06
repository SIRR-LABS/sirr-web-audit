"""Real HTTP response parser tests with local byte streams; no public requests."""
import http.client
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import sirr_crawl as c
import sirr_engine as e
import sirr_web_audit as w

ROOT = 'https://example.com/'


class FramingTests(unittest.TestCase):
    def response(self, headers, body, status='200 OK'):
        wire = ('HTTP/1.1 '+status+'\r\nContent-Type: text/html\r\n'+headers+'\r\n').encode('ascii')+body
        sock = Mock(); sock.makefile.return_value = io.BytesIO(wire)
        res = http.client.HTTPResponse(sock); res.begin(); self.addCleanup(res.close)
        return res

    def fetch(self, response):
        with patch.object(w,'public_addresses',return_value=['93.184.216.34']), patch.object(w,'PinnedHTTPS') as conn:
            conn.return_value.getresponse.return_value = response
            try:
                return c.fetch_one(ROOT,8)
            finally:
                conn.return_value.close.assert_called_once()
                self.assertTrue(response.isclosed())

    def test_fixed_length(self):
        self.assertEqual(self.fetch(self.response('Content-Length: 3\r\n',b'abc')).body,b'abc')

    def test_zero_length(self):
        self.assertEqual(self.fetch(self.response('Content-Length: 0\r\n',b'')).body,b'')

    def test_truncated_fixed_length(self):
        with self.assertRaisesRegex(ValueError,'Truncated'):
            self.fetch(self.response('Content-Length: 12\r\n',b'abc'))

    def test_duplicate_lengths(self):
        for second in (3,4):
            with self.subTest(second=second),self.assertRaisesRegex(ValueError,'Invalid Content-Length'):
                self.fetch(self.response(f'Content-Length: 3\r\nContent-Length: {second}\r\n',b'abc'))

    def test_invalid_lengths(self):
        for value in ('-1','+3','3, 3','abc','0'*11):
            with self.subTest(value=value),self.assertRaises(ValueError):
                self.fetch(self.response(f'Content-Length: {value}\r\n',b'abc'))

    def test_declared_oversize_not_read(self):
        res=self.response(f'Content-Length: {c.BODY_LIMIT+1}\r\n',b'')
        with patch.object(res,'read',wraps=res.read) as read,self.assertRaisesRegex(ValueError,'exceeds'):
            self.fetch(res)
        read.assert_not_called()

    def test_chunked(self):
        self.assertEqual(self.fetch(self.response('Transfer-Encoding: chunked\r\n',b'3\r\nabc\r\n0\r\n\r\n')).body,b'abc')

    def test_truncated_chunk(self):
        with self.assertRaises(http.client.IncompleteRead):
            self.fetch(self.response('Transfer-Encoding: chunked\r\n',b'8\r\nabc'))

    def test_conflicting_framing(self):
        with self.assertRaisesRegex(ValueError,'Conflicting'):
            self.fetch(self.response('Transfer-Encoding: chunked\r\nContent-Length: 3\r\n',b'0\r\n\r\n'))

    def test_unsupported_transfer(self):
        with self.assertRaisesRegex(ValueError,'Unsupported transfer'):
            self.fetch(self.response('Transfer-Encoding: gzip, chunked\r\n',b'abc'))

    def test_close_delimited(self):
        with self.assertRaisesRegex(ValueError,'Explicit response framing'):
            self.fetch(self.response('Connection: close\r\n',b'abc'))

    def test_content_encoding(self):
        with self.assertRaisesRegex(ValueError,'Unsupported content encoding'):
            self.fetch(self.response('Content-Length: 3\r\nContent-Encoding: gzip\r\n',b'abc'))

    def test_chunked_budget(self):
        with patch.object(c,'BODY_LIMIT',2),self.assertRaisesRegex(ValueError,'exceeds'):
            self.fetch(self.response('Transfer-Encoding: chunked\r\n',b'3\r\nabc\r\n0\r\n\r\n'))

    def test_truncated_robots_prevents_page_request(self):
        raw=self.response('Content-Length: 80\r\n',b'User-agent: *\nDisallow:')
        raw.msg.replace_header('Content-Type','text/plain')
        with patch.object(w,'public_addresses',return_value=['93.184.216.34']),patch.object(w,'PinnedHTTPS') as conn:
            conn.return_value.getresponse.return_value=raw
            with self.assertRaisesRegex(ValueError,'Truncated'):
                c.collect(ROOT,authorized=True,sleeper=Mock())
            conn.return_value.request.assert_called_once()

    def test_engine_truncation_remains_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/'job.db'; e.initialize(db,ROOT,budget=4)
            def fetch(url, timeout):
                if url.endswith('/robots.txt'):
                    return w.Response(url,200,{'content-type':'text/plain'},b'User-agent: *\nDisallow:')
                return self.fetch(self.response('Content-Length: 12\r\n',b'abc'))
            result=e.run(db,authorized=True,fetcher=fetch,sleeper=Mock())
            self.assertEqual(result['reason'],'capture_error')
            self.assertIsNone(e.export(db)['pages'][0]['status'])
            self.assertIsNone(e.export(db)['pages'][0]['html'])
            self.assertEqual(e.audit(db)['unknown_outcomes'],1)
