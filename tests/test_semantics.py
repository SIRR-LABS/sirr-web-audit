import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sirr_semantics as s

ROOT = 'https://example.com/'


def page(path='', html='', status=200):
    return {'url': ROOT + path, 'status': status, 'html': html}


def report(*pages):
    return s.analyze({'schema': 'sirr-discovery-input/1', 'root': ROOT, 'pages': list(pages)})


def structured(value):
    return '<script type="application/ld+json">' + value + '</script>'


class SemanticsTests(unittest.TestCase):
    def test_metadata(self):
        r = report(page(html='<html lang="en"><title>A &amp; B</title><meta name="description" content="Test"><h1>A</h1><h2>B</h2></html>'))
        p = r['pages'][ROOT]
        self.assertEqual(p['titles'], ['A & B'])
        self.assertEqual(p['descriptions'], ['Test'])
        self.assertEqual(p['heading_levels'], [1, 2])
        self.assertEqual(r['findings'], [])

    def test_heading_gap(self):
        r = report(page(html='<h1>A</h1><h3>B</h3><h2>C</h2>'))
        self.assertEqual(r['pages'][ROOT]['heading_gaps'], [{'position': 2, 'from': 1, 'to': 3}])

    def test_missing_and_multiple(self):
        r = report(page(html='<title> </title><title>B</title><h2>A</h2>'))
        self.assertEqual({f['id'] for f in r['findings']}, {'SEM-001', 'SEM-002', 'SEM-003', 'SEM-005'})

    def test_hidden_template(self):
        r = report(page(html='<template><title>Hidden</title><template><h1>X</h1></template></template><title>Visible</title><h1>Y</h1>'))
        self.assertEqual(r['pages'][ROOT]['titles'], ['Visible'])
        self.assertEqual(r['pages'][ROOT]['heading_levels'], [1])

    def test_jsonld_graph(self):
        r = report(page(html=structured('{"@context":"https://schema.org","@graph":[{"@id":"#org","@type":"Organization","member":{"@id":"#person"}},{"@id":"#person","@type":["Person","Thing"]}]}')))
        j = r['pages'][ROOT]['jsonld']
        self.assertEqual(j['literal_types'], ['Organization', 'Person', 'Thing'])
        self.assertEqual(j['explicit_id_relationships'], [{'from':'#org','property':'member','to':'#person'}])
        self.assertEqual(len(j['typed_ids']), 3)
        self.assertEqual(j['literal_context_urls_or_terms'], ['https://schema.org'])

    def test_other_scripts_ignored(self):
        r = report(page(html='<script>{"@type":"Wrong"}</script>'+structured('{"@type":"Right"}')+'<script>{"@type":"Wrong"}</script>'))
        self.assertEqual(r['pages'][ROOT]['jsonld']['literal_types'], ['Right'])

    def test_json_invalid(self):
        r = report(page(html=''.join(structured(v) for v in ('{"x":1,"x":2}', 'NaN', '1', '{"x":1e999}', '{bad', '[]'))))
        j = r['pages'][ROOT]['jsonld']
        self.assertEqual((j['valid_object_or_array_blocks'], j['invalid_blocks']), (1, 5))
        self.assertIn('SEM-006', {f['id'] for f in r['findings']})

    def test_duplicate_metadata(self):
        r = report(page(html='<title>Hello  WORLD</title><meta name="description" content="D">'), page('a', '<title>hello world</title><meta name="description" content="d">'))
        self.assertEqual(r['duplicate_metadata_groups'], {'title': [[ROOT, ROOT+'a']], 'description': [[ROOT, ROOT+'a']]})

    def test_unknown_excluded(self):
        r = report(page(html='<title>A</title>'), page('a', '<title>A</title>', 404), page('b', None))
        self.assertEqual(r['pages'][ROOT+'a'], {'state': 'unknown'})
        self.assertEqual(r['pages'][ROOT+'b'], {'state': 'unknown'})
        self.assertEqual(r['duplicate_metadata_groups']['title'], [])

    def test_missing_root(self):
        with self.assertRaises(ValueError):
            report(page('a'))

    def test_budget(self):
        with patch.object(s, 'MAX_OBSERVATIONS', 2), self.assertRaises(ValueError):
            report(page(html='<h1>A</h1><h2>B</h2><h3>C</h3>'))

    def test_depth_budget(self):
        with patch.object(s, 'MAX_DEPTH', 2), self.assertRaises(ValueError):
            report(page(html=structured('{"a":{"b":{"c":1}}}')))

    def test_context_not_expanded(self):
        r = report(page(html=structured('{"@context":{"name":"https://schema.org/name","@type":"Wrong"},"@type":"Thing"}')))
        self.assertEqual(r['pages'][ROOT]['jsonld']['literal_types'], ['Thing'])

    def test_no_cross_page_identity_merge(self):
        r = report(page(html=structured('{"@id":"#a","@type":"Person"}')), page('b', structured('{"@id":"#a","@type":"Organization"}')))
        self.assertEqual(r['pages'][ROOT]['jsonld']['typed_ids'], [{'id':'#a','type':'Person'}])
        self.assertEqual(r['pages'][ROOT+'b']['jsonld']['typed_ids'], [{'id':'#a','type':'Organization'}])

    def test_evidence_hash(self):
        a = page(html='<h1>A</h1>')
        b = page(html='<h1>B</h1>')
        self.assertEqual(report(a), report(a))
        self.assertNotEqual(report(a)['input_sha256'], report(b)['input_sha256'])

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'result.json'
            dest.write_text('keep')
            with patch.object(s.evidence, 'read_json', return_value={'schema':'sirr-discovery-input/1','root':ROOT,'pages':[page()]}):
                self.assertEqual(s.main(['input.json', '--output', str(dest)]), 2)
            self.assertEqual(dest.read_text(), 'keep')
