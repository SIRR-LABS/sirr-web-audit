import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sirr_intelligence_pro as ip
from test_correlation import ROOT, snapshot, performance, policy
from test_schema import vocab


class IntelligenceProTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cfg = self.root/'project.json'

    def project(self, snap=None, name='Fixture', **inputs):
        values = {'snapshot':snapshot() if snap is None else snap, **inputs}
        for key,value in values.items():
            (self.root/(key+'.json')).write_text(json.dumps(value),encoding='utf-8')
        self.cfg.write_text(json.dumps({'schema':'sirr-project/1','name':name,'inputs':{k:k+'.json' for k in values}}),encoding='utf-8')
        return self.cfg

    def test_clean_not_certified(self):
        r=ip.analyze(self.project())
        self.assertEqual(r['remediation_tasks'],[])
        self.assertEqual(r['gate'],'not_requested')
        self.assertEqual(r['coverage']['optional_inputs']['rendered'],'not_supplied')
        self.assertEqual(r['coverage']['html_observed_urls'],1)

    def test_high_first(self):
        r=ip.analyze(self.project(snapshot('<img><a href="/gone">Gone</a>',extra=[{'url':ROOT+'gone','status':410}])))
        self.assertEqual(r['remediation_tasks'][0]['topic'],'broken_link')
        self.assertEqual(r['remediation_tasks'][0]['priority'],'high')

    def test_group_indices(self):
        s=snapshot('<img><h3>Next</h3>'); r=ip.analyze(self.project(s))
        groups=r['evidence']['current']['groups']
        indices=[i for t in r['remediation_tasks'] for i in t['group_indices']]
        self.assertEqual(sorted(indices),list(range(len(groups))))
        for t in r['remediation_tasks']:
            self.assertTrue(all(groups[i]['topic']==t['topic'] for i in t['group_indices']))
            self.assertEqual(sum(t['observation_counts'].values()),sum(len(groups[i]['observations']) for i in t['group_indices']))

    def test_related_cues_one_task(self):
        s=snapshot(); s['pages'][0]['html']=s['pages'][0]['html'].replace(' lang="en"','')
        r=ip.analyze(self.project(s)); t=next(x for x in r['remediation_tasks'] if x['topic']=='language')
        self.assertEqual(t['observation_counts']['review'],2)
        self.assertEqual(t['affected_pages'],[ROOT])

    def test_new_count_priority(self):
        r=ip.analyze(self.project(snapshot('<img><button></button>'),baseline=snapshot('<img>')))
        self.assertEqual(r['remediation_tasks'][0]['topic'],'A11Y-005')
        self.assertEqual(r['history']['added_known_observation_counts'],1)
        self.assertEqual(r['gate'],'fail')

    def test_removed_only_history(self):
        r=ip.analyze(self.project(snapshot(),baseline=snapshot('<img>')))
        self.assertEqual(r['remediation_tasks'],[])
        self.assertEqual(r['history']['topics']['A11Y-001'],{'added':0,'removed':1})

    def test_scope_mismatch(self):
        r=ip.analyze(self.project(snapshot(extra=[{'url':ROOT+'x','status':404}]),baseline=snapshot()))
        self.assertFalse(r['history']['scope_comparable'])
        self.assertIsNone(r['history']['added_known_observation_counts'])
        self.assertEqual(r['gate'],'unknown')

    def test_unknown_page(self):
        r=ip.analyze(self.project(snapshot(status=503),baseline=snapshot()))
        self.assertEqual(r['coverage']['html_unobserved_urls'],[ROOT])
        self.assertFalse(r['page_profiles'][0]['html_observed'])
        self.assertTrue(r['history']['coverage_limited'])
        self.assertEqual(r['gate'],'unknown')

    def test_unknown_edge(self):
        r=ip.analyze(self.project(snapshot('<a href="/missing">Missing</a>')))
        self.assertEqual(r['coverage']['unknown_link_edges'],1)
        self.assertTrue(r['coverage']['correlation_coverage_incomplete'])
        self.assertFalse(any(t['topic']=='broken_link' for t in r['remediation_tasks']))

    def test_unknown_schema(self):
        r=ip.analyze(self.project(snapshot('<script type="application/ld+json">{"@context":"https://other.example/"}</script>'),vocabulary=vocab()))
        self.assertGreater(r['coverage']['unknown_observations'],0)
        self.assertTrue(any(t['priority']=='unknown' for t in r['remediation_tasks']))

    def test_performance(self):
        r=ip.analyze(self.project(performance=performance(value=20),policy=policy()))
        self.assertEqual(r['gate'],'fail')
        self.assertEqual(r['performance_checks'][0]['state'],'fail')

    def test_render(self):
        r=ip.analyze(self.project(rendered=snapshot('<h2>After</h2>')))
        self.assertEqual(r['render_summary']['changed'],1)
        self.assertEqual(r['gate'],'not_requested')

    def test_deterministic(self):
        path=self.project(snapshot('<img>'))
        self.assertEqual(ip.analyze(path),ip.analyze(path))

    def test_evidence_digest(self):
        r=ip.analyze(self.project(snapshot('<img>')))
        self.assertEqual(r['correlation_sha256'],ip.correlation.digest(r['evidence']))
        self.assertEqual(r['input_hashes']['snapshot']['canonical_sha256'],r['evidence']['current']['input_sha256'])

    def test_html_escaping(self):
        r=ip.analyze(self.project(name='<script>alert(1)</script>'))
        h=ip.executive(r)
        self.assertNotIn('<script>',h)
        self.assertIn('&lt;script&gt;',h)
        self.assertIn('default-src',h)

    def test_cli_gate(self):
        out=self.root/'report.json'; cfg=self.project(snapshot('<img>'),baseline=snapshot())
        self.assertEqual(ip.main([str(cfg),'--output',str(out)]),1)
        self.assertEqual(json.loads(out.read_bytes())['gate'],'fail')

    def test_no_overwrite(self):
        out=self.root/'report.json'; out.write_text('keep')
        with patch.object(ip,'analyze') as analyze:
            self.assertEqual(ip.main(['bad','--output',str(out)]),2)
            analyze.assert_not_called()
        self.assertEqual(out.read_text(),'keep')

    def test_output_budget(self):
        out=self.root/'report.json'; cfg=self.project()
        with patch.object(ip.command,'MAX_REPORT',1):
            self.assertEqual(ip.main([str(cfg),'--output',str(out)]),2)
        self.assertFalse(out.exists())

    def test_bad_path(self):
        self.project(); self.cfg.write_text(json.dumps({'schema':'sirr-project/1','name':'Fixture','inputs':{'snapshot':'../snapshot.json'}}))
        with self.assertRaises(ValueError): ip.analyze(self.cfg)

    def test_affected_page_spread(self):
        s=snapshot('<img>',extra=[{'url':ROOT+'second','status':200,'html':'<html lang="en"><title>Second</title><meta name="description" content="Second"><link rel="canonical" href="/second"><main><h1>Second</h1><img></main></html>'}])
        r=ip.analyze(self.project(s)); t=next(x for x in r['remediation_tasks'] if x['topic']=='A11Y-001')
        self.assertEqual(t['affected_pages'],[ROOT,ROOT+'second'])
        self.assertEqual(t['observation_counts']['review'],2)
