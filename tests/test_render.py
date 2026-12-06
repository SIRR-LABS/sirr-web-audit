import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sirr_render as r

ROOT = 'https://example.com/'


def manifest(html='', extra=(), status=200, root=ROOT):
    return {'schema': 'sirr-discovery-input/1', 'root': root,
            'pages': [{'url': root, 'status': status, 'html': html}, *extra]}


def pair(a, b):
    return r.compare(manifest(a), manifest(b))['pages'][ROOT]


class RenderTests(unittest.TestCase):
    def test_unchanged(self):
        self.assertEqual(pair('<h1>A</h1>', '<h1>A</h1>')['state'], 'unchanged')

    def test_title(self):
        row = pair('<title>A</title>', '<title>B</title>')
        self.assertIn('titles', row['changes'])
        self.assertEqual(row['rendered']['titles'], ['B'])

    def test_description(self):
        self.assertIn('descriptions', pair('', '<meta name="description" content="D">')['changes'])

    def test_heading(self):
        self.assertIn('heading_levels', pair('<h1>A</h1>', '<h2>A</h2>')['changes'])

    def test_language(self):
        self.assertIn('html_lang', pair('<html lang="en">', '<html lang="sq">')['changes'])

    def test_canonical(self):
        row = pair('<link rel="canonical" href="/a">', '<link rel="canonical" href="/b">')
        self.assertIn('canonical', row['changes'])
        self.assertIn('canonical_references', row['changes'])

    def test_ambiguous_canonical(self):
        row = pair('', '<link rel="canonical" href="/a"><link rel="canonical" href="/b">')
        self.assertIn('canonical_references', row['changes'])

    def test_links(self):
        row = pair('<a href="/a">A</a><a href="/a#x">A</a>', '<a href="/b">B</a><a href="https://other.example/">X</a>')
        self.assertEqual(row['links_added'], [ROOT+'b'])
        self.assertEqual(row['links_removed'], [ROOT+'a'])

    def test_jsonld(self):
        row = pair('', '<script type="application/ld+json">{"@type":"Organization"}</script>')
        self.assertIn('jsonld', row['changes'])
        self.assertEqual(row['rendered']['jsonld']['literal_types'], ['Organization'])

    def test_text(self):
        self.assertIn('text_sha256', pair('<p>A</p>', '<p>B</p>')['changes'])

    def test_unknown(self):
        result = r.compare(manifest('<a href="/a">A</a>'), manifest(None, status=503))
        row = result['pages'][ROOT]
        self.assertEqual(row['state'], 'unknown')
        self.assertEqual(row['links_removed'], [])

    def test_missing_page(self):
        result = r.compare(manifest(extra=[{'url': ROOT+'a', 'status':200, 'html':''}]), manifest())
        self.assertEqual(result['summary'], {'changed':0,'unchanged':1,'unknown':1})

    def test_root_mismatch(self):
        with self.assertRaises(ValueError):
            r.compare(manifest(), manifest(root='https://other.example/'))

    def test_input_budget(self):
        with patch.object(r.evidence, 'MAX_INPUT', 10), self.assertRaises(ValueError):
            r.compare(manifest(), manifest())

    def test_fingerprint(self):
        a, b = manifest('a'), manifest('b')
        x = r.compare(a, b)
        self.assertEqual(x, r.compare(a, b))
        self.assertNotEqual(x['raw_input_sha256'], x['rendered_input_sha256'])

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'report.json'
            path.write_text('keep', encoding='utf-8')
            with patch.object(r.evidence, 'read_json', return_value=manifest()):
                self.assertEqual(r.main(['raw.json', 'rendered.json', '--output', str(path)]), 2)
            self.assertEqual(path.read_text(encoding='utf-8'), 'keep')
