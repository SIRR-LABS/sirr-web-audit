import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sirr_benchmark as b


def sample():
    return {'schema':'sirr-benchmark/1','config':b.settings('frontier',10,2,3),
            'profile':{'environment':'fixture'},'result':{'units':10},
            'measurements':[{'wall_seconds':x} for x in (1,2,3)]}


class BenchmarkTests(unittest.TestCase):
    def test_queue(self):
        r=b.run('frontier',17,3,2)
        self.assertEqual(r['result']['unique_claims'],17)
        self.assertEqual(r['result']['duplicates'],0)
        self.assertEqual(len(r['measurements']),2)

    def test_single_root(self):
        self.assertEqual(b.run('frontier',1,repeats=1)['result']['units'],1)

    def test_correlation(self):
        r=b.run('correlation',5,repeats=2)
        self.assertEqual(r['result']['observations'],0)
        self.assertEqual(r['result']['units'],5)

    def test_memory(self):
        r=b.run('correlation',2,repeats=1,trace_memory=True)
        self.assertGreater(r['traced_python_peak_bytes'],0)
        self.assertFalse(b.tracemalloc.is_tracing())

    def test_bounds(self):
        for args in [('frontier',100001,1,1),('frontier',1,9,1),('frontier',True,1,1),('correlation',251,1,1),('correlation',1,2,1),('frontier',1,1,6),('other',1,1,1)]:
            with self.subTest(args=args),self.assertRaises(ValueError): b.settings(*args)

    def test_nondeterminism(self):
        with patch.object(b,'queue_trial',side_effect=[({'units':1},{}),({'units':2},{})]),self.assertRaises(ValueError): b.run('frontier',1,repeats=2)

    def test_queue_invariant(self):
        with patch.object(b.frontier,'claim',return_value={'urls':[]}),self.assertRaises(ValueError): b.queue_trial(2,1)

    def test_gate_pass(self):
        self.assertEqual(b.compare(sample(),sample(),0)['gate'],'pass')

    def test_gate_fail(self):
        current=sample(); current['measurements']=[{'wall_seconds':x*2} for x in (1,2,3)]
        r=b.compare(current,sample(),10)
        self.assertEqual(r['gate'],'fail'); self.assertEqual(r['median_increase_pct'],100)

    def test_profile_mismatch(self):
        current=sample(); current['profile']['environment']='other'
        self.assertEqual(b.compare(current,sample(),10)['gate'],'unknown')

    def test_result_mismatch(self):
        current=sample(); current['result']['units']=9
        self.assertEqual(b.compare(current,sample(),10)['gate'],'unknown')

    def test_insufficient_repeats(self):
        current=sample(); current['config']['repeats']=2; current['measurements'].pop()
        self.assertEqual(b.compare(current,copy.deepcopy(current),10)['gate'],'unknown')

    def test_invalid_measurements(self):
        for v in (0,-1,True,float('nan'),float('inf'),'2'):
            current=sample(); current['measurements'][0]['wall_seconds']=v
            with self.subTest(v=v),self.assertRaises(ValueError): b.compare(current,sample(),10)

    def test_incomplete_measurements(self):
        current=sample(); current['measurements'].pop()
        with self.assertRaises(ValueError): b.compare(current,sample(),10)

    def test_invalid_policy(self):
        for v in (-1,1001,True,float('nan')):
            with self.subTest(v=v),self.assertRaises(ValueError): b.compare(sample(),sample(),v)

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'report.json'; out.write_text('keep')
            with patch.object(b,'run') as run:
                self.assertEqual(b.main(['run','frontier','--size','1','--output',str(out)]),2)
                run.assert_not_called()
            self.assertEqual(out.read_text(),'keep')
