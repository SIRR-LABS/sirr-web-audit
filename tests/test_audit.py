import unittest
from unittest.mock import patch, MagicMock
import sirr_web_audit as a


class TestAudit(unittest.TestCase):
    def test_url(self):
        self.assertEqual(a.target('HTTPS://Example.COM').geturl(), 'https://example.com/')

    def test_unsafe_urls(self):
        for url in ('file:///etc/passwd', 'http://user:pw@example.com', 'https://example.com:8443', 'https://example.com/?token=1', 'https://example.com/#x', 'https://example.com/\n'):
            with self.subTest(url=url), self.assertRaises(a.AuditError):
                a.target(url)

    def test_private_resolution(self):
        for ip in ('127.0.0.1', '10.0.0.1', '169.254.169.254', '::1', '224.0.0.1'):
            with patch('socket.getaddrinfo', return_value=[(0,0,0,'',(ip,80))]), self.assertRaises(a.AuditError):
                a.public_addresses('example.com', 80)

    def test_mixed_resolution(self):
        with patch('socket.getaddrinfo', return_value=[(0,0,0,'',('8.8.8.8',80)),(0,0,0,'',('127.0.0.1',80))]), self.assertRaises(a.AuditError):
            a.public_addresses('example.com', 80)

    def test_pinned_destination(self):
        with patch('socket.create_connection') as c:
            a.PinnedHTTP('example.com', 80, '8.8.8.8', 3).connect()
            c.assert_called_once_with(('8.8.8.8',80), 3)

    def test_metadata(self):
        r = a.Response('https://example.com/', 200, {}, b'<title>Hello &amp; world</title><meta name="description" content="Demo"><link rel="canonical" href="/"><h1>Hello</h1><script type="application/ld+json">{"@type":"WebSite"}</script><script type="application/ld+json">invalid</script>')
        m = a.inspect_html(r)
        self.assertEqual(m['title'], 'Hello & world')
        self.assertTrue(m['canonical_matches_final_url'])
        self.assertEqual(m['jsonld_blocks'], 2)
        self.assertEqual(m['jsonld_valid_json_objects_or_arrays'], 1)
        self.assertEqual(m['h1_count'], 1)

    def test_robots_meta(self):
        r = a.Response('https://example.com/',200,{'x-robots-tag':'noindex, follow'},b'<link rel="canonical" href="/other">')
        m = a.inspect_html(r)
        self.assertTrue(m['noindex_detected'])
        self.assertFalse(m['canonical_matches_final_url'])

    def test_robots(self):
        r = a.Response('https://example.com/robots.txt',200,{},b'User-agent: GPTBot\nDisallow: /\n\nUser-agent: *\nAllow: /\nSitemap: https://example.com/sitemap.xml')
        x = a.inspect_robots(r, 'https://example.com/')
        self.assertFalse(x['estimated_page_permission']['GPTBot'])
        self.assertTrue(x['estimated_page_permission']['Googlebot'])
        self.assertEqual(len(x['declared_sitemaps']), 1)

    def test_sitemap(self):
        r = a.Response('',200,{},b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.com/</loc></url><url><loc>https://example.com/</loc></url></urlset>')
        self.assertEqual(a.inspect_sitemap(r)['duplicate_locations'],1)
        self.assertFalse(a.inspect_sitemap(a.Response('',200,{},b'<!DOCTYPE x [<!ENTITY a "x">]><x/>'))['parsed'])

    def test_utf16_sitemap_rejected(self):
        raw = '<!DOCTYPE x [<!ENTITY a "x">]><x/>'.encode('utf-16-le')
        self.assertFalse(a.inspect_sitemap(a.Response('',200,{},raw))['parsed'])

    def test_sitemap_index(self):
        x=a.inspect_sitemap(a.Response('',200,{},b'<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>https://example.com/a.xml</loc></sitemap></sitemapindex>'))
        self.assertEqual(x['kind'],'sitemapindex')
        self.assertEqual(x['entries'],1)

    def test_html_escape(self):
        output=a.render_html({'title':'<script>alert(1)</script>'})
        self.assertNotIn('<script>',output)
        self.assertIn('&lt;script&gt;',output)

    def test_audit_with_fake_transport(self):
        def fetch(url,timeout):
            if url.endswith('/robots.txt'):
                return a.Response(url,404,{},b'')
            if url.endswith('/sitemap.xml'):
                raise a.AuditError('unavailable')
            return a.Response(url,200,{'content-type':'text/html','content-security-policy':"default-src 'none'"},b'<title>Example</title>')
        r=a.audit('https://example.com/',fetcher=fetch)
        self.assertEqual(r['metadata']['title'],'Example')
        self.assertTrue(r['security_headers']['content-security-policy']['present'])
        self.assertEqual(r['robots']['status'],404)
        self.assertEqual(r['sitemap']['error'],'unavailable')

    def test_cross_host_redirect(self):
        response=MagicMock(status=301)
        response.getheaders.return_value=[('Location','https://other.example/')]
        with patch.object(a,'public_addresses',return_value=['8.8.8.8']), patch.object(a,'PinnedHTTPS') as conn:
            conn.return_value.getresponse.return_value=response
            with self.assertRaisesRegex(a.AuditError,'Cross-host'):
                a.fetch('https://example.com/')
            self.assertEqual(conn.call_count,1)

    def test_oversized_response(self):
        response=MagicMock(status=200)
        response.getheaders.return_value=[]
        response.read.return_value=b'x'*(a.LIMIT+1)
        with patch.object(a,'public_addresses',return_value=['8.8.8.8']), patch.object(a,'PinnedHTTPS') as conn:
            conn.return_value.getresponse.return_value=response
            with self.assertRaisesRegex(a.AuditError,'exceeds'):
                a.fetch('https://example.com/')


if __name__=='__main__':
    unittest.main()
