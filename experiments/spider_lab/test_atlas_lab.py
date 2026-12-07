import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import atlas_lab as a

ROOT='https://example.com/'


def page(path='',head='',body='',status=200,**extra):
    return dict(url=ROOT+path,status=status,html='<html><head>'+head+'</head><body>'+body+'</body></html>',**extra)


def link(href,lang=None):
    return '<link rel="canonical" href="'+href+'">' if lang is None else '<link rel="alternate" hreflang="'+lang+'" href="'+href+'">'


class AtlasTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.src=Path(tmp.name)/'input.jsonl'; self.db=Path(tmp.name)/'index.db'

    def run_pages(self,*pages):
        self.src.write_text(''.join(json.dumps(p)+'\n' for p in pages))
        return a.analyze(self.src,self.db)

    def test_canonical_targets(self):
        r=self.run_pages(page(head=link('/next')),page('next',link('/last')),dict(url=ROOT+'last',status=404))
        self.assertEqual(r['checks']['canonical_hop']['pages'],1)
        self.assertEqual(r['checks']['canonical_non_success']['pages'],1)
        self.assertEqual(r['checks']['html_unobserved']['pages'],1)
        self.assertEqual(r['checks']['non_success']['pages'],1)

    def test_external_and_unknown(self):
        r=self.run_pages(page(head=link('https://other.example/')),page('a',link('/missing')))
        self.assertEqual(r['checks']['canonical_external']['pages'],1)
        self.assertEqual(r['checks']['canonical_unobserved']['pages'],1)
        self.assertEqual(r['checks']['canonical_non_success']['pages'],0)

    def test_robots_conflict(self):
        r=self.run_pages(page(head=link('/next')),page('next','<meta name="robots" content="index">',x_robots_tag='noindex'))
        for rule in ('robots_noindex','robots_conflict','canonical_noindex'): self.assertEqual(r['checks'][rule]['pages'],1)

    def test_unknown_scoped_header(self):
        r=self.run_pages(page(x_robots_tag='googlebot: noindex'))
        self.assertEqual(r['checks']['robots_header_unknown']['pages'],1)
        self.assertEqual(r['checks']['robots_noindex']['pages'],0)

    def test_reciprocal_and_missing(self):
        r=self.run_pages(page(head=link('/fr','fr')+link('/de','de')),page('fr',link('/','en')),page('de'))
        self.assertEqual(r['checks']['hreflang_return_missing']['samples'],[ROOT])

    def test_labels_and_unobserved(self):
        r=self.run_pages(page(head=link('/fr','FR')+link('/other','fr')+link('/','???')))
        for rule in ('hreflang_conflicting_label','hreflang_unobserved','hreflang_unsupported'): self.assertEqual(r['checks'][rule]['pages'],1)

    def test_base_unsupported(self):
        r=self.run_pages(page(head='<base href="https://other.example/">'+link('/next')+link('/fr','fr')))
        self.assertEqual(r['checks']['canonical_unsupported']['pages'],1)
        self.assertEqual(r['checks']['hreflang_unsupported']['pages'],1)
        self.assertEqual(r['checks']['canonical_unobserved']['pages'],0)

    def test_duplicates_and_pagination(self):
        r=self.run_pages(page(),page('a'),page('b'))
        self.assertEqual(r['checks']['duplicate_body']['pages'],3)
        self.assertEqual(a.query(self.db,'duplicate_body',1),[ROOT])
        self.assertEqual(a.query(self.db,'duplicate_body',1,ROOT),[ROOT+'a'])
        self.assertEqual(a.query(self.db,'duplicate_body',1,ROOT+'a'),[ROOT+'b'])

    def test_head_scope(self):
        r=self.run_pages(page(body='<meta name="robots" content="noindex">'+link('/missing')))
        self.assertEqual(r['checks']['robots_noindex']['pages'],0)
        self.assertEqual(r['checks']['canonical_missing']['pages'],1)

    def test_duplicate_url_rollback(self):
        with self.assertRaises(sqlite3.IntegrityError): self.run_pages(page(),page())
        self.assertFalse(self.db.exists())

    def test_mixed_origin(self):
        with self.assertRaises(ValueError): self.run_pages(page(),dict(url='https://other.example/',status=404))
        self.assertFalse(self.db.exists())

    def test_budget_and_exclusive(self):
        with patch.object(a,'MAX_PAGES',1),self.assertRaises(ValueError): self.run_pages(page(),page('a'))
        self.assertFalse(self.db.exists())
        self.db.write_bytes(b'keep')
        with self.assertRaises(FileExistsError): self.run_pages(page())
        self.assertEqual(self.db.read_bytes(),b'keep')

    def test_invalid_input_and_query(self):
        self.src.write_text('{"url":"https://example.com/","status":200,"status":500}\n')
        with self.assertRaises(ValueError): a.analyze(self.src,self.db)
        self.assertFalse(self.db.exists())
        with self.assertRaises(ValueError): a.query(self.db,'arbitrary SQL')
        for invalid in ('http://example.com/','https://user@example.com/','https://example.com:444/','https://example.com/../x'):
            with self.subTest(invalid=invalid),self.assertRaises(ValueError): a.url(invalid)


if __name__=='__main__': unittest.main()
