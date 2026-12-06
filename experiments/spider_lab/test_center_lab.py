import csv
import json
from pathlib import Path
import tempfile
import unittest

import center_lab as c
import nexus_lab as n


class CenterTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name); self.bundle=self.root/'bundle'; source=self.root/'input.jsonl'
        records=[{'url':'https://example.com/','status':200,'html':'<html><head><meta name="robots" content="noindex"></head></html>'},
                 {'url':'https://example.com/a','status':200,'html':'<html><head></head></html>'},
                 {'url':'https://example.com/b','status':404}]
        source.write_text(''.join(json.dumps(x)+'\n' for x in records)); n.build(source,self.bundle)

    def test_all_pages_and_cursor(self):
        first=c.search(self.bundle,limit=2); second=c.search(self.bundle,after=first['next_after'],limit=2)
        self.assertEqual(len(first['rows']+second['rows']),3); self.assertIsNone(second['next_after'])
        self.assertEqual(len({r['url'] for r in first['rows']+second['rows']}),3)

    def test_combined_filters(self):
        r=c.search(self.bundle,rule='atlas:robots_noindex',prefix='https://example.com/',observed='yes',status=200)
        self.assertEqual([x['url'] for x in r['rows']],['https://example.com/'])
        self.assertEqual(c.search(self.bundle,status=404,observed='no')['rows'][0]['url'],'https://example.com/b')

    def test_literal_prefix(self):
        self.assertEqual(c.search(self.bundle,prefix="%' OR 1=1 --")['rows'],[])

    def test_invalid_filters(self):
        for kw in ({'rule':'bad'},{'limit':1001},{'status':True},{'observed':'bad'},{'after':'x'*2049}):
            with self.subTest(kw=kw),self.assertRaises(ValueError): c.search(self.bundle,**kw)

    def test_detail(self):
        r=c.detail(self.bundle,'https://example.com/')
        self.assertIn('atlas:robots_noindex',r['rules']); self.assertIn('noindex',r['observation']['html'])
        with self.assertRaises(ValueError): c.detail(self.bundle,'https://example.com/unknown')

    def test_tamper(self):
        (self.bundle/'report.html').write_text('modified')
        with self.assertRaises(ValueError): c.search(self.bundle)
        with self.assertRaises(ValueError): c.detail(self.bundle,'https://example.com/')

    def test_exports(self):
        rows=c.search(self.bundle)['rows']; target=self.root/'out.json'; c.export_page(target,rows,'json')
        self.assertEqual(json.loads(target.read_text()),rows)
        with self.assertRaises(FileExistsError): c.export_page(target,rows,'json')
        target=self.root/'out.csv'; c.export_page(target,rows,'csv')
        with target.open() as stream: self.assertEqual(len(list(csv.DictReader(stream))),3)

    def test_csv_formula_guard(self):
        target=self.root/'out.csv'; c.export_page(target,[dict(url='=1+1',status=200,observed=True,body_sha256=None)],'csv')
        with target.open() as stream: self.assertEqual(next(csv.DictReader(stream))['url'],"'=1+1")

    def test_export_limit(self):
        with self.assertRaises(ValueError): c.export_page(self.root/'out.csv',[{}]*1001,'csv')
        self.assertFalse((self.root/'out.csv').exists())


if __name__=='__main__': unittest.main()
