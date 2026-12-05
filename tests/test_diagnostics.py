import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import sirr_diagnostics as d
import sirr_evidence as e
from test_evidence import report


class DiagnosticsTests(unittest.TestCase):
    def find(self, r, id, **kwargs):
        return next(f for f in d.diagnose(r, **kwargs)['findings'] if f['id'] == id)

    def test_catalog(self):
        result = d.diagnose(report(), ai=True)
        ids = [f['id'] for f in result['findings']]
        self.assertEqual(len(ids),32)
        self.assertEqual(len(set(ids)),32)
        self.assertEqual(sum(result['counts'].values()),32)

    def test_security_only(self):
        result=d.diagnose(report(), profile='security')
        self.assertEqual(len(result['findings']),11)
        self.assertTrue(all(f['group']=='security' for f in result['findings']))

    def test_ai_opt_in(self):
        self.assertFalse(any(f['group']=='ai' for f in d.diagnose(report())['findings']))
        self.assertEqual(sum(f['group']=='ai' for f in d.diagnose(report(),ai=True)['findings']),3)

    def test_hsts(self):
        for value in ('max-age=31536000; includeSubDomains','max-age="123"','MAX-AGE=001'):
            self.assertTrue(d.hsts(value))
        for value in ('','max-age=0','max-age=-1','max-age=1;max-age=0','max-age="10','max-age=10"','max-age=1, max-age=2'):
            self.assertFalse(d.hsts(value))

    def test_hsts_http(self):
        r=report(); r['https']=False
        self.assertEqual(self.find(r,'SEC-001')['result'],'not_applicable')
        self.assertFalse(d.diagnose(r)['gate_passed'])

    def test_header_value_not_presence(self):
        r=report(); r['security_headers']['x-content-type-options']={'present':True,'value':'wrong'}
        self.assertEqual(self.find(r,'SEC-002')['result'],'fail')
        r['security_headers']['x-content-type-options']['value']='nosniff'
        self.assertEqual(self.find(r,'SEC-002')['result'],'pass')

    def test_noindex_policy(self):
        r=report(); r['metadata']['noindex_detected']=True
        self.assertIn('SEO-006',d.diagnose(r)['blocking_rules'])
        self.assertTrue(d.diagnose(r,profile='security')['gate_passed'])

    def test_unknown_strict(self):
        r=report(); del r['status']
        self.assertTrue(d.diagnose(r)['gate_passed'])
        self.assertFalse(d.diagnose(r,strict=True)['gate_passed'])
        self.assertEqual(self.find(r,'HTTP-001')['result'],'unknown')

    def test_malformed_status(self):
        r=report(); r['status']=True
        self.assertEqual(self.find(r,'HTTP-001')['result'],'unknown')

    def test_jsonld(self):
        r=report()
        for total,valid,expected in ((0,0,'not_applicable'),(2,1,'fail'),(2,2,'pass'),(1,2,'unknown'),(True,1,'unknown')):
            r['metadata'].update(jsonld_blocks=total,jsonld_valid_json_objects_or_arrays=valid)
            self.assertEqual(self.find(r,'DATA-002')['result'],expected)

    def test_sitemap(self):
        r=report(); r['sitemap']['duplicate_locations']=2
        self.assertEqual(self.find(r,'MAP-003')['result'],'fail')
        self.assertFalse(d.diagnose(r,fail_on='warning')['gate_passed'])

    def test_no_raw_value(self):
        r=report(); r['metadata']['title']='PRIVATE FIXTURE'
        self.assertNotIn('PRIVATE FIXTURE',json.dumps(d.diagnose(r)))
        self.assertEqual(d.diagnose(r)['evidence_sha256'],e.seal(r)['sha256'])

    def test_sarif(self):
        r=report(); r['status']=503
        result=d.sarif(d.diagnose(r))
        self.assertEqual(result['version'],'2.1.0')
        run=result['runs'][0]
        self.assertTrue(any(x['ruleId']=='HTTP-001' and x['level']=='error' for x in run['results']))
        self.assertTrue(all(x['ruleId'] in {y['id'] for y in run['tool']['driver']['rules']} for x in run['results']))

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            r=report(); r['status']=503
            source=Path(tmp)/'input.json'; source.write_text(json.dumps(e.seal(r)))
            dest=Path(tmp)/'result.sarif'
            args=[str(source),'--format','sarif','--output',str(dest)]
            self.assertEqual(d.main(args),1)
            self.assertEqual(json.loads(dest.read_text())['version'],'2.1.0')
            self.assertEqual(d.main(args),2)
            source.write_text('{}')
            self.assertEqual(d.main([str(source)]),2)


if __name__=='__main__':
    unittest.main()
