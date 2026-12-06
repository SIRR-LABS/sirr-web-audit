import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import nexus_lab as n
import ultra_lab as u


class NexusTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)

    def bundle(self,name,paths=('', 'a'),noindex='',missing=False):
        source=self.root/(name+'.jsonl'); target=self.root/name
        with source.open('x') as out:
            for path in paths:
                row={'url':'https://example.com/'+path,'status':200}
                if not missing:
                    row['html']='<html><head><link rel="canonical" href="/'+path+'">'+('<meta name="robots" content="noindex">' if path==noindex else '')+'</head><body>'+path+'</body></html>'
                out.write(json.dumps(row)+'\n')
        return target,n.build(source,target)

    def test_verify_and_evidence(self):
        path,r=self.bundle('a')
        self.assertEqual(r['pages'],2); self.assertEqual(len(r['rules']),18)
        self.assertEqual(n.verify(path)['input_sha256'],r['input_sha256'])
        row=n.issues(path,'atlas:robots_noindex')[0]
        self.assertEqual(row['url'],'https://example.com/'); self.assertEqual(row['status'],200)
        self.assertEqual(len(row['body_sha256']),64)
        ev=n.evidence(path,row['url']); self.assertEqual(ev['body_sha256'],row['body_sha256'])
        self.assertIn('noindex',ev['observation']['html'])
        with self.assertRaises(ValueError): n.evidence(path,'https://example.com/absent')

    def test_compare_equal_count_replacement(self):
        old,_=self.bundle('old',noindex=''); now,_=self.bundle('now',noindex='a')
        r=n.compare(now,old); self.assertEqual(r['state'],'comparable')
        self.assertEqual(r['added']['atlas:robots_noindex'],1)
        self.assertEqual(r['removed']['atlas:robots_noindex'],1)

    def test_scope_mismatch(self):
        old,_=self.bundle('old'); now,_=self.bundle('now',paths=('', 'b'))
        self.assertEqual(n.compare(now,old)['state'],'unknown')

    def test_incomplete_coverage(self):
        old,_=self.bundle('old'); now,_=self.bundle('now',missing=True)
        self.assertEqual(n.compare(now,old)['state'],'unknown')

    def test_tamper(self):
        path,_=self.bundle('a'); (path/'report.html').write_text('changed')
        with self.assertRaises(ValueError): n.verify(path)

    def test_extra_file(self):
        path,_=self.bundle('a'); (path/'extra').touch()
        with self.assertRaises(ValueError): n.verify(path)

    def test_exclusive_bundle(self):
        path,_=self.bundle('a'); original=(path/'manifest.json').read_bytes()
        with self.assertRaises(FileExistsError): n.build(self.root/'a.jsonl',path)
        self.assertEqual((path/'manifest.json').read_bytes(),original)

    def test_query_validation(self):
        path,_=self.bundle('a')
        for rule,limit in [('unknown',1),('atlas:robots_noindex',1001),('atlas:robots_noindex',True)]:
            with self.subTest(rule=rule,limit=limit),self.assertRaises(ValueError): n.issues(path,rule,limit)

    def test_fixture_pipeline(self):
        src=self.root/'crawl.db'; u.initialize(src,7); u.run(src,4,500)
        original=n.fingerprint(src); target=self.root/'fixture'; r=n.build(src,target,True)
        self.assertEqual(n.fingerprint(src),original)
        self.assertEqual(len(r['rules']),28); self.assertEqual(r['issue_rows'],14)
        self.assertEqual(r['affected_pages'],7); self.assertTrue(r['comparable_coverage'])
        rows=n.issues(target,'titan:description_missing',2)
        next_rows=n.issues(target,'titan:description_missing',2,rows[-1]['url'])
        self.assertEqual(len(rows+next_rows),4); self.assertEqual(len({x['url'] for x in rows+next_rows}),4)

    def test_partial_fixture(self):
        src=self.root/'crawl.db'; u.initialize(src,7); u.run(src,4,500,1)
        target=self.root/'fixture'; r=n.build(src,target,True)
        self.assertFalse(r['comparable_coverage']); self.assertEqual(r['unknown_rows'],1)
        self.assertEqual(n.compare(target,target)['state'],'unknown')

    def test_incomplete_build(self):
        source=self.root/'bad.jsonl'; source.write_text('bad')
        target=self.root/'bad'
        with self.assertRaises(ValueError): n.build(source,target)
        self.assertFalse((target/'manifest.json').exists())

    def test_input_budget(self):
        source=self.root/'big.jsonl'; source.write_text('abc')
        target=self.root/'big'
        with patch.object(n.a,'MAX_BYTES',2),self.assertRaises(ValueError): n.build(source,target)
        self.assertFalse((target/'manifest.json').exists())


if __name__=='__main__': unittest.main()
