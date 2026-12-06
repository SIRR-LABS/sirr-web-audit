import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sirr_performance as p

ROOT = 'https://example.com/'


def sample(values=(100,120,110), **kw):
    return {'schema':'sirr-performance-input/1','root':ROOT,
            'profile':{k:'fixture' for k in p.PROFILE},
            'runs':[{'id':str(i),'metrics':{'lcp_ms':v}} for i,v in enumerate(values)], **kw}


def policy(**kw):
    return {'schema':'sirr-performance-policy/1','maximum':{'lcp_ms':120}, **kw}


class PerformanceTests(unittest.TestCase):
    def test_median(self):
        r=p.analyze(sample(),policy())
        self.assertEqual(r['current']['metrics']['lcp_ms']['median'],110)
        self.assertEqual(r['gate'],'pass')

    def test_failure(self):
        self.assertEqual(p.analyze(sample((200,200,200)),policy())['gate'],'fail')

    def test_missing(self):
        self.assertEqual(p.analyze(sample((100,None,110)),policy())['gate'],'unknown')

    def test_minimum(self):
        self.assertEqual(p.analyze(sample((100,)),policy())['gate'],'unknown')

    def test_regression(self):
        r=p.analyze(sample(),policy(max_increase={'lcp_ms':5}),sample((100,100,100)))
        self.assertEqual(r['gate'],'fail')
        self.assertEqual(r['checks'][1]['observed'],10)

    def test_improvement(self):
        r=p.analyze(sample(),policy(max_increase={'lcp_ms':0}),sample((200,200,200)))
        self.assertEqual(r['gate'],'pass')

    def test_profile_mismatch(self):
        b=sample(); b['profile']['cache']='other'
        r=p.analyze(sample(),policy(max_increase={'lcp_ms':0}),b)
        self.assertFalse(r['comparable_profile']); self.assertEqual(r['gate'],'unknown')

    def test_root_mismatch(self):
        b=sample(root='https://other.example/')
        self.assertEqual(p.analyze(sample(),policy(max_increase={'lcp_ms':0}),b)['gate'],'unknown')

    def test_baseline_missing(self):
        self.assertEqual(p.analyze(sample(),policy(max_increase={'lcp_ms':0}))['gate'],'unknown')

    def test_invalid_numbers(self):
        for v in (-1,True,float('nan'),float('inf'),'1',10**100):
            with self.subTest(v=v),self.assertRaises(ValueError): p.summarize(sample((v,)))

    def test_duplicate_ids(self):
        a=sample(); a['runs'][1]['id']=a['runs'][0]['id']
        with self.assertRaises(ValueError): p.summarize(a)

    def test_resources(self):
        a=sample(); a['runs'][0]['resources']=[{'duration_ms':12,'transfer_bytes':10},{'duration_ms':8,'transfer_bytes':20}]
        m=p.summarize(a)['metrics']
        self.assertEqual(m['observed_transfer_bytes']['median'],30)
        self.assertEqual(m['slowest_resource_ms']['median'],12)
        self.assertEqual(m['resource_entries']['observed_runs'],1)

    def test_unknown_resources(self):
        a=sample(); a['runs'][0]['resources']=[{'duration_ms':None,'transfer_bytes':None}]
        m=p.summarize(a)['metrics']
        self.assertIsNone(m['observed_transfer_bytes']['median'])
        self.assertIsNone(m['slowest_resource_ms']['median'])
        self.assertEqual(m['resource_entries']['median'],1)

    def test_resource_budget(self):
        a=sample(); a['runs'][0]['resources']=[{'duration_ms':0,'transfer_bytes':0}]
        with patch.object(p,'MAX_RESOURCES',0),self.assertRaises(ValueError): p.summarize(a)

    def test_no_derived_override(self):
        a=sample(); a['runs'][0]['metrics']['resource_entries']=1
        with self.assertRaises(ValueError): p.summarize(a)

    def test_invalid_policy(self):
        for rules in ({'maximum':{}},{'maximum':{'wrong':1}},{'min_runs':True},{'maximum':{'lcp_ms':-1}}):
            with self.subTest(rules=rules),self.assertRaises(ValueError): p.analyze(sample(),policy(**rules))

    def test_fingerprints(self):
        r=p.analyze(sample(),policy())
        self.assertEqual(r,p.analyze(sample(),policy()))
        self.assertNotEqual(r['current']['input_sha256'],p.analyze(sample((1,2,3)),policy())['current']['input_sha256'])

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'out.json'; out.write_text('keep')
            with patch.object(p.e,'read_json',side_effect=[sample(),policy()]):
                self.assertEqual(p.main(['a','--policy','b','--output',str(out)]),2)
            self.assertEqual(out.read_text(),'keep')

    def test_exit_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'out.json'
            with patch.object(p.e,'read_json',side_effect=[sample((None,)),policy()]):
                self.assertEqual(p.main(['a','--policy','b','--output',str(out)]),3)
