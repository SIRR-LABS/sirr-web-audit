import unittest
import sirr_discovery as d

ROOT = 'https://example.com/'


def page(path, status=200, html=''):
    return {'url': ROOT + path, 'status': status, 'html': html}


def report(*pages, **extra):
    return d.analyze({'schema': 'sirr-discovery-input/1', 'root': ROOT, 'pages': list(pages), **extra})


class DiscoveryTests(unittest.TestCase):
    def test_graph(self):
        r = report(page('', html='<a href="/a#top">A</a><a href="/a">A</a><a href="/missing">M</a>'), page('a', html='<a href="/gone">G</a>'), page('gone', 410))
        self.assertEqual(r['link_states'], {'success': 1, 'broken': 1, 'non_2xx': 0, 'unknown': 1})
        self.assertEqual(r['pages'][ROOT+'gone']['depth'], 2)
        self.assertEqual(r['pages'][ROOT+'a']['inbound_links'], 1)

    def test_non_2xx(self):
        r = report(page('', html='<a href="/x">X</a>'), page('x', 503))
        self.assertEqual(r['link_states']['non_2xx'], 1)
        self.assertEqual(r['link_states']['broken'], 0)

    def test_unknown_status(self):
        r = report(page('', html='<a href="/x">X</a>'), page('x', None))
        self.assertEqual(r['link_states']['unknown'], 1)

    def test_external_and_query(self):
        r = report(page('', html='<a href="https://other.example/">X</a><a href="/x?q=1">Q</a><a href="http://example.com/">H</a>'))
        self.assertEqual(r['external_link_references'], 2)
        self.assertEqual(r['ignored_link_references'], 1)
        self.assertEqual(r['edges'], [])

    def test_base(self):
        r = report(page('', html='<base href="/dir/"><a href="x">X</a>'))
        self.assertEqual(r['edges'][0]['to'], ROOT+'dir/x')

    def test_invalid_base(self):
        r = report(page('', html='<base href="https://example.com/?x=1"><a href="x">X</a>'))
        self.assertEqual(r['ignored_link_references'], 1)

    def test_cycle(self):
        r = report(page('', html='<link rel="canonical" href="/a">'), page('a', html='<link rel="canonical" href="/">'))
        self.assertEqual(r['canonical_cycles'], [[ROOT, ROOT+'a']])

    def test_self_canonical(self):
        r = report(page('', html='<link rel="canonical" href="/">'))
        self.assertEqual(r['canonical_cycles'], [])
        self.assertEqual(r['canonical_findings'], [])

    def test_canonical_conflict(self):
        r = report(page('', html='<link rel="canonical" href="/a"><link rel="canonical" href="/b">'))
        self.assertEqual(r['canonical_findings'][0]['kind'], 'canonical_missing_or_ambiguous')

    def test_canonical_non_success(self):
        r = report(page('', html='<link rel="canonical" href="/a">'), page('a', 404))
        self.assertEqual(r['canonical_findings'][0]['kind'], 'canonical_non_2xx')

    def test_duplicate_text(self):
        r = report(page('', html='<head><title>A</title></head><p>Hello world</p>'), page('a', html='<p>Hello   world</p><script>not content</script>'))
        self.assertEqual(r['duplicate_text_groups'], [[ROOT, ROOT+'a']])

    def test_sitemap(self):
        r = report(page(''), page('a'), sitemap_urls=[ROOT, ROOT+'a', ROOT+'missing', 'https://other.example/'])
        self.assertEqual(r['sitemap']['uncaptured'], [ROOT+'missing'])
        self.assertEqual(r['sitemap']['unreachable'], [ROOT+'a', ROOT+'missing'])
        self.assertEqual(r['sitemap']['invalid_or_external'], 1)

    def test_reject_duplicate(self):
        with self.assertRaises(ValueError):
            report(page(''), page(''))

    def test_reject_scope(self):
        with self.assertRaises(ValueError):
            report(page(''), {'url': 'https://other.example/', 'status': 200})

    def test_reject_status(self):
        with self.assertRaises(ValueError):
            report(page('', True))

    def test_reject_html_budget(self):
        with self.assertRaises(ValueError):
            report(page('', html='a'*(d.MAX_HTML+1)))

    def test_reject_link_budget(self):
        with self.assertRaises(ValueError):
            report(page('', html='<a href="/x">x</a>'*(d.MAX_LINKS+1)))

    def test_deterministic(self):
        a = page('', html='<a href="/x">X</a>')
        b = page('x')
        self.assertEqual(report(a,b), report(a,b))
