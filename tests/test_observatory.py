import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor

import sirr_observatory as o


class ObservatoryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name); self.db=self.root/'history.db'; o.initialize(self.db)

    def config(self, slug='a', host='example.com', extra='', status=200):
        root='https://'+host+'/'
        directory=self.root/slug; directory.mkdir(exist_ok=True)
        snap={'schema':'sirr-discovery-input/1','root':root,'pages':[{'url':root,'status':status,'html':'<html lang="en"><title>Home</title><meta name="description" content="Home"><link rel="canonical" href="/"><main><h1>Home</h1>'+extra+'</main></html>'}]}
        (directory/'snapshot.json').write_text(json.dumps(snap))
        path=directory/'project.json'; path.write_text(json.dumps({'schema':'sirr-project/1','name':slug,'inputs':{'snapshot':'snapshot.json'}})); return path

    def test_empty(self):
        self.assertEqual(o.portfolio(self.db)['projects'],[])

    def test_init_exclusive(self):
        with self.assertRaises(FileExistsError): o.initialize(self.db)

    def test_missing_database(self):
        with self.assertRaises(ValueError): o.portfolio(self.root/'missing.db')

    def test_history(self):
        a=o.record(self.db,'a',self.config()); b=o.record(self.db,'a',self.config(extra='<img>'))
        r=o.portfolio(self.db); p=r['projects'][0]
        self.assertEqual([x['id'] for x in p['history']],[a['id'],b['id']]); self.assertEqual(p['trend'],{'state':'comparable','added_counts':1,'removed_counts':0})
        self.assertEqual(r['tasks'][0]['assessment_id'],b['id'])

    def test_removed_count(self):
        o.record(self.db,'a',self.config(extra='<img>')); o.record(self.db,'a',self.config())
        self.assertEqual(o.portfolio(self.db)['projects'][0]['trend']['removed_counts'],1)

    def test_unknown_coverage(self):
        o.record(self.db,'a',self.config()); o.record(self.db,'a',self.config(status=503))
        self.assertEqual(o.portfolio(self.db)['projects'][0]['trend']['state'],'unknown')

    def test_root_binding(self):
        o.record(self.db,'a',self.config())
        with self.assertRaises(ValueError): o.record(self.db,'a',self.config(host='other.example'))
        self.assertEqual(len(list(o.rows(self.db))),1)

    def test_separate_projects(self):
        o.record(self.db,'a',self.config(extra='<img>')); o.record(self.db,'b',self.config('b','other.example',extra='<button></button>'))
        r=o.portfolio(self.db); self.assertEqual(len(r['projects']),2); self.assertEqual({t['project'] for t in r['tasks']},{'a','b'})
        self.assertEqual(r['gate_counts'],{'not_requested':2})

    def test_invalid_id(self):
        with self.assertRaises(ValueError): o.record(self.db,'../a',self.config())

    def test_integrity(self):
        o.record(self.db,'a',self.config())
        with sqlite3.connect(self.db) as db: db.execute('UPDATE assessments SET payload=?',(b'{}',))
        with self.assertRaises(ValueError): o.portfolio(self.db)

    def test_capacity(self):
        o.record(self.db,'a',self.config())
        with patch.object(o,'MAX_RECORDS',1),self.assertRaises(ValueError): o.record(self.db,'a',self.config())
        self.assertEqual(len(list(o.rows(self.db))),1)

    def test_concurrent_capacity(self):
        cfg=self.config()
        def worker(_):
            try: o.record(self.db,'a',cfg); return True
            except ValueError: return False
        with patch.object(o,'MAX_RECORDS',2),ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(worker,range(4))),2)
        self.assertEqual(len(list(o.rows(self.db))),2)

    def test_get_and_exclusive_output(self):
        r=o.record(self.db,'a',self.config()); out=self.root/'out.json'
        args=[str(self.db),'get',str(r['id']),'--output',str(out)]
        self.assertEqual(o.main(args),0); self.assertEqual(json.loads(out.read_bytes())['root'],r['root']); self.assertEqual(o.main(args),2)

    def test_html_escape(self):
        r=o.portfolio(self.db); r['limitations']=['<script>bad</script>']
        self.assertIn('&lt;script&gt;',o.dashboard(r)); self.assertNotIn('<script>',o.dashboard(r))

    def test_scope_or_module_mismatch(self):
        _,report=next(iter(self._record_rows()))
        import copy
        other=copy.deepcopy(report); other['evidence']['current']['scope'].append('https://example.com/new')
        self.assertEqual(o.trend(report,other)['state'],'unknown')
        other=copy.deepcopy(report); other['evidence']['current']['module_reports']['discovery']['version']='other'
        self.assertEqual(o.trend(report,other)['state'],'unknown')

    def _record_rows(self):
        o.record(self.db,'a',self.config()); return list(o.rows(self.db))
