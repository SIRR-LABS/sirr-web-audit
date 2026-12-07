import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import center_lab as c
import nexus_lab as n
import render_delta as rd

ROOT='https://example.com/'


def page(path='', head='', body='', status=200):
    return {'url':ROOT+path,'status':status,'html':None if status is None else '<html lang="en"><head>'+head+'</head><body>'+body+'</body></html>'}


class RenderDeltaTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name); self.raw=self.root/'raw.jsonl'; self.rendered=self.root/'rendered.jsonl'; self.bundle=self.root/'bundle'

    def inputs(self,left,right):
        for path,pages in ((self.raw,left),(self.rendered,right)):
            path.write_text(''.join(json.dumps(p)+'\n' for p in pages),encoding='utf-8')

    def build(self,left,right):
        self.inputs(left,right)
        return n.build(self.raw,self.bundle,rendered=self.rendered,root=ROOT)

    def test_changes_and_explorer(self):
        old=page(head='<title>Old</title><link rel="canonical" href="/">',body='<a href="/a">A</a>')
        new=page(head='<title>New</title><link rel="canonical" href="/b"><meta name="robots" content="noindex"><link rel="alternate" hreflang="fr" href="/fr">',body='<a href="/b">B</a>')
        r=self.build([old],[new])
        self.assertEqual(r['mode'],'paired'); self.assertEqual(len(r['rules']),42)
        for rule in ('title_changed','canonical_changed','meta_noindex_added','robots_meta_changed','hreflang_changed','links_added','links_removed'):
            self.assertEqual(r['rules']['render:'+rule],1)
        self.assertEqual(c.search(self.bundle,rule='render:title_changed')['rows'][0]['url'],ROOT)
        detail=c.detail(self.bundle,ROOT)
        self.assertEqual(detail['observation'],old); self.assertEqual(detail['rendered_observation'],new)
        self.assertEqual(detail['render_delta']['links_added'],[ROOT+'b'])
        self.assertEqual(detail['render_delta']['links_removed'],[ROOT+'a'])
        self.assertEqual(n.compare(self.bundle,self.bundle)['state'],'unknown')

    def test_unchanged(self):
        p=page(); r=self.build([p],[p]); self.assertEqual(r['render_summary']['unchanged'],1)
        self.assertTrue(all(v==0 for k,v in r['rules'].items() if k.startswith('render:')))

    def test_unknown_no_false_removals(self):
        r=self.build([page(body='<a href="/a">A</a>')],[page(status=None)])
        self.assertEqual(r['rules']['render:capture_unknown'],1)
        self.assertEqual(r['rules']['render:links_removed'],0)
        self.assertGreaterEqual(r['unknown_rows'],1)
        self.assertEqual(r['render_summary']['unknown'],1)

    def test_headers_not_dom(self):
        old=page(); new=dict(old,x_robots_tag='noindex'); r=self.build([old],[new])
        self.assertEqual(r['rules']['render:meta_noindex_added'],0)

    def test_noindex_removal_and_template(self):
        old=page(head='<meta name="robots" content="none">'); new=page(head='<template><meta name="robots" content="none"></template>')
        r=self.build([old],[new]); self.assertEqual(r['rules']['render:meta_noindex_removed'],1)

    def test_scope_mismatch(self):
        with self.assertRaises(ValueError): self.build([page(),page('a')],[page()])
        self.assertFalse((self.bundle/'manifest.json').exists())

    def test_duplicate_and_query_rejected(self):
        for pages in ([page(),page()],[page(),page('a?q=1')]):
            self.inputs(pages,pages)
            with self.assertRaises(ValueError): rd.compare(self.raw,self.rendered,ROOT)

    def test_limits(self):
        self.inputs([page(),page('a')],[page(),page('a')])
        with patch.object(rd.d,'MAX_PAGES',1),self.assertRaises(ValueError): rd.compare(self.raw,self.rendered,ROOT)

    def test_tamper(self):
        self.build([page()],[page()]); (self.bundle/'rendered.jsonl').write_text('modified')
        with self.assertRaises(ValueError): n.verify(self.bundle)

    def test_invalid_mode(self):
        for kw in ({'rendered':self.rendered},{'root':ROOT},{'fixture':True,'rendered':self.rendered,'root':ROOT}):
            with self.assertRaises(ValueError): n.build(self.raw,self.bundle,**kw)
        self.assertFalse(self.bundle.exists())

    def test_status_change(self):
        r=self.build([page()],[page(status=201)])
        self.assertEqual(r['rules']['render:status_changed'],1)


if __name__=='__main__': unittest.main()
