import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import titan_lab as t
import ultra_lab as u


class TitanTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.source=Path(tmp.name)/'crawl.db'; self.index=Path(tmp.name)/'index.db'
        u.initialize(self.source,31)

    def test_parser(self):
        values,links=t.inspect(b'<html lang="en"><title> A  B </title><title>X</title><meta name="DESCRIPTION" content="Example"><link rel="canonical" href="/"><h1>A</h1><a href="/p/1">A</a><a href="/p/1">B</a><a href="/p/99">C</a>',31)
        self.assertEqual(values,('A B',2,'Example',1,1,1,'en',1)); self.assertEqual(links,{'/p/1'})

    def test_full_graph(self):
        u.run(self.source,4,500)
        r=t.analyze(self.source,self.index)
        self.assertEqual(r['observed_pages'],31); self.assertEqual(r['unique_internal_edges'],61)
        self.assertEqual(r['observed_reachable_pages'],31); self.assertEqual(r['depth_counts'],{'0':1,'1':4,'2':16,'3':10})
        self.assertEqual(r['checks']['description_missing']['pages'],31)
        self.assertEqual(r['checks']['duplicate_title']['pages'],0)
        self.assertEqual(r['unobserved_target_edges'],0)
        with sqlite3.connect(self.index) as db: self.assertEqual(db.execute('SELECT count(*) FROM pages').fetchone()[0],31)

    def test_partial_not_broken(self):
        u.run(self.source,4,500,1)
        r=t.analyze(self.source,self.index)
        self.assertFalse(r['source_complete']); self.assertEqual(r['unobserved_target_edges'],4)
        self.assertEqual(r['checks']['unobserved_link_target']['pages'],1)

    def test_empty_checkpoint(self):
        r=t.analyze(self.source,self.index)
        self.assertEqual(r['observed_pages'],0); self.assertEqual(r['depth_counts'],{})

    def test_exclusive_index(self):
        self.index.write_bytes(b'keep')
        with self.assertRaises(FileExistsError): t.analyze(self.source,self.index)
        self.assertEqual(self.index.read_bytes(),b'keep')

    def test_source_tamper(self):
        u.run(self.source,4,500,1)
        with sqlite3.connect(self.source) as db: db.execute("UPDATE requests SET digest='bad' WHERE path='/'")
        with self.assertRaises(ValueError): t.analyze(self.source,self.index)
        self.assertFalse(self.index.exists())

    def test_edge_budget(self):
        u.run(self.source,4,500,1)
        with patch.object(t,'MAX_EDGES',1),self.assertRaises(ValueError): t.analyze(self.source,self.index)
        self.assertFalse(self.index.exists())

    def test_html_escape(self):
        r=t.analyze(self.source,self.index); r['limitations']=['<script>bad</script>']
        self.assertNotIn('<script>',t.dashboard(r)); self.assertIn('&lt;script&gt;',t.dashboard(r))

    def test_uncertain_refused(self):
        with sqlite3.connect(self.source) as db:
            db.execute("UPDATE job SET state='running'"); db.execute("INSERT INTO sessions(robots) VALUES('reserved')")
        with self.assertRaises(ValueError): t.analyze(self.source,self.index)
        self.assertFalse(self.index.exists())


if __name__=='__main__': unittest.main()
