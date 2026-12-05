import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
import sirr_evidence as e


def report():
    return {'tool':'SIRR WEB AUDIT','version':'0.1.0','requested_url':'https://example.com/',
            'final_url':'https://example.com/','status':200,'https':True,
            'security_headers':{'content-security-policy':{'present':True,'value':"default-src 'none'"}},
            'metadata':{'title':'Example','noindex_detected':False,'canonical_matches_final_url':True},
            'robots':{'status':200,'parsed':True,'estimated_page_permission':{'Googlebot':True}},
            'sitemap':{'status':200,'parsed':True,'entries':12}}


class EvidenceTests(unittest.TestCase):
    def test_roundtrip(self):
        r=report()
        self.assertEqual(e.unpack(e.seal(r)),r)

    def test_digest_stable(self):
        r=report()
        self.assertEqual(e.seal(r),e.seal(dict(reversed(list(r.items())))))

    def test_tampered_digest(self):
        x=e.seal(report()); x['report']['status']=500
        with self.assertRaises(ValueError): e.unpack(x)

    def test_schema(self):
        x=e.seal(report()); x['schema']='other'
        with self.assertRaises(ValueError): e.unpack(x)

    def test_gate_pass(self):
        self.assertTrue(e.evaluate(report(),True,['content-security-policy'],['Googlebot'])['gate_passed'])

    def test_gate_unknown(self):
        x=e.evaluate(report(),False,['strict-transport-security'])
        self.assertEqual(x['counts']['unknown'],1); self.assertFalse(x['gate_passed'])

    def test_gate_noindex(self):
        r=report(); r['metadata']['noindex_detected']=True
        self.assertFalse(e.evaluate(r,True)['gate_passed'])

    def test_same(self):
        self.assertEqual(e.compare(report(),report())['changes'],[])

    def test_different_target(self):
        r=report(); r['requested_url']='https://other.example/'
        with self.assertRaises(ValueError): e.compare(report(),r)

    def test_high_regressions(self):
        r=report(); r['status']=503; r['metadata']['noindex_detected']=True; r['security_headers']['content-security-policy']['present']=False
        self.assertEqual(e.compare(report(),r)['counts']['high'],3)

    def test_missing_not_false(self):
        r=report(); del r['metadata']['title']
        x=e.compare(report(),r)['changes'][0]
        self.assertEqual(x['severity'],'warning'); self.assertFalse(x['after']['available'])

    def test_robots_block_warning(self):
        r=report(); r['robots']['estimated_page_permission']['Googlebot']=False
        self.assertEqual(e.compare(report(),r)['counts']['warning'],1)

    def test_html_escape(self):
        r=report(); r['metadata']['title']='<script>alert(1)</script>'
        out=e.render(e.compare(report(),r))
        self.assertNotIn('<script>',out); self.assertIn('&lt;script&gt;',out)

    def test_bad_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'bad.json'
            for s in ('{"a":1,"a":2}','{"a":NaN}'):
                p.write_text(s)
                with self.assertRaises(ValueError): e.read_json(p)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            raw=Path(tmp)/'a.json'; sealed=Path(tmp)/'sealed.json'; changed=Path(tmp)/'b.json'
            raw.write_text(json.dumps(report())); r=report(); r['status']=500; changed.write_text(json.dumps(r))
            self.assertEqual(e.main(['seal',str(raw),'--output',str(sealed)]),0)
            self.assertEqual(e.main(['verify',str(sealed)]),0)
            self.assertEqual(e.main(['verify',str(raw)]),2)
            self.assertEqual(e.main(['seal',str(raw),'--output',str(sealed)]),2)
            self.assertEqual(e.main(['compare',str(sealed),str(changed)]),1)
            self.assertEqual(e.main(['check',str(raw),'--indexable']),0)


if __name__=='__main__':
    unittest.main()
