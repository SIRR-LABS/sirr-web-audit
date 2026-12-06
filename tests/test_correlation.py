import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sirr_correlation as c

ROOT = 'https://example.com/'
BASE = '<html lang="en"><title>Home</title><meta name="description" content="Home"><link rel="canonical" href="/"><main><h1>Home</h1>{}</main></html>'


def snapshot(body='', status=200, extra=()):
    return {'schema':'sirr-discovery-input/1','root':ROOT,'pages':[{'url':ROOT,'status':status,'html':BASE.format(body)},*extra]}


def performance(root=ROOT, value=5):
    return {'schema':'sirr-performance-input/1','root':root,'profile':{k:'fixture' for k in c.p.PROFILE},'runs':[{'id':'1','metrics':{'fixture_script_ms':value}}]}


def policy():
    return {'schema':'sirr-performance-policy/1','min_runs':1,'maximum':{'fixture_script_ms':10}}


class CorrelationTests(unittest.TestCase):
    def test_clean(self):
        r=c.analyze(snapshot())
        self.assertEqual(r['current']['group_count'],0)
        self.assertEqual(r['gate'],'not_requested')

    def test_group_shared_cue(self):
        s=snapshot(); s['pages'][0]['html']=BASE.format('').replace(' lang="en"','')
        r=c.analyze(s)
        group=next(x for x in r['current']['groups'] if x['topic']=='language')
        self.assertEqual({x['module'] for x in group['observations']},{'semantics','accessibility'})
        self.assertEqual(r['current']['observation_count'],2)

    def test_broken_priority(self):
        r=c.analyze(snapshot('<a href="/gone">Gone</a>',extra=[{'url':ROOT+'gone','status':410}]))
        self.assertEqual(r['current']['groups'][0]['topic'],'broken_link')
        self.assertEqual(r['current']['groups'][0]['priority'],'high')

    def test_unknown_links_not_broken(self):
        r=c.analyze(snapshot('<a href="/unknown">Unknown</a>'),baseline=snapshot())
        self.assertEqual(r['gate'],'unknown')
        self.assertEqual(r['current']['unknown_link_edges'],1)

    def test_regression(self):
        r=c.analyze(snapshot('<img>'),baseline=snapshot())
        self.assertEqual(r['gate'],'fail')
        self.assertEqual(r['changes'][0]['rule'],'A11Y-001')

    def test_improvement(self):
        self.assertEqual(c.analyze(snapshot(),baseline=snapshot('<img>'))['gate'],'pass')

    def test_scope_mismatch(self):
        self.assertEqual(c.analyze(snapshot(extra=[{'url':ROOT+'x','status':404}]),baseline=snapshot())['gate'],'unknown')

    def test_missing_capture(self):
        self.assertEqual(c.analyze(snapshot(status=503),baseline=snapshot())['gate'],'unknown')

    def test_bad_module_evidence(self):
        report=c.m.analyze(snapshot()); report['input_sha256']='wrong'
        with patch.object(c.m,'analyze',return_value=report),self.assertRaises(ValueError):
            c.analyze(snapshot())

    def test_render(self):
        r=c.analyze(snapshot(),rendered=snapshot('<h2>After</h2>'))
        self.assertEqual(r['render_comparison']['summary']['changed'],1)
        self.assertEqual(r['gate'],'not_requested')

    def test_render_scope(self):
        with self.assertRaises(ValueError):
            c.analyze(snapshot(extra=[{'url':ROOT+'x','status':404}]),rendered=snapshot())

    def test_performance_fail(self):
        self.assertEqual(c.analyze(snapshot(),baseline=snapshot(),performance=performance(value=20),policy=policy())['gate'],'fail')

    def test_performance_scope(self):
        with self.assertRaises(ValueError):
            c.analyze(snapshot(),performance=performance('https://other.example/'),policy=policy())

    def test_performance_pair(self):
        with self.assertRaises(ValueError): c.analyze(snapshot(),policy=policy())

    def test_deterministic(self):
        self.assertEqual(c.analyze(snapshot('<img>')),c.analyze(snapshot('<img>')))

    def test_budget(self):
        with patch.object(c,'MAX_FINDINGS',0),self.assertRaises(ValueError): c.analyze(snapshot('<img>'))

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'out.json'; out.write_text('keep')
            with patch.object(c.e,'read_json',return_value=snapshot()):
                self.assertEqual(c.main(['input','--output',str(out)]),2)
            self.assertEqual(out.read_text(),'keep')

    def test_schema_correlates_syntax(self):
        from test_schema import vocab
        r=c.analyze(snapshot('<script type="application/ld+json">{bad</script>'),vocabulary=vocab())
        group=next(x for x in r['current']['groups'] if x['topic']=='jsonld_syntax')
        self.assertEqual({x['module'] for x in group['observations']},{'schema','semantics'})
        self.assertEqual(group['priority'],'high')

    def test_schema_unknown(self):
        from test_schema import vocab
        r=c.analyze(snapshot('<script type="application/ld+json">{"@context":"https://other.example/"}</script>'),baseline=snapshot(),vocabulary=vocab())
        self.assertEqual(r['gate'],'unknown')

    def test_failure_precedes_unknown(self):
        r=c.analyze(snapshot('<img><a href="/missing">Missing</a>'),baseline=snapshot())
        self.assertEqual(r['gate'],'fail')
