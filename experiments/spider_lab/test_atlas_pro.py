import json
from pathlib import Path
import tempfile
import unittest

import atlas_lab as a
import nexus_lab as n
from test_atlas_lab import page, link, ROOT


class AtlasProTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name); self.source=self.root/'input.jsonl'; self.index=self.root/'index.db'

    def run_pages(self,*pages):
        self.source.write_text(''.join(json.dumps(p)+'\n' for p in pages))
        return a.analyze(self.source,self.index)

    def test_cycle_not_tail(self):
        self.run_pages(page(head=link('/a')),page('a',link('/b')),page('b',link('/a')))
        self.assertEqual(a.query(self.index,'canonical_cycle'),[ROOT+'a',ROOT+'b'])

    def test_self_not_cycle(self):
        r=self.run_pages(page(head=link('/')))
        self.assertEqual(r['checks']['canonical_cycle']['pages'],0)

    def test_ambiguous_not_cycle(self):
        r=self.run_pages(page(head=link('/a')+link('/b')),page('a',link('/')),page('b',link('/')))
        self.assertEqual(r['checks']['canonical_cycle']['pages'],0)

    def test_long_chain_no_recursion(self):
        edges={str(i):str(i+1) for i in range(99999)}; edges['99999']='99998'
        self.assertEqual(a.cycle_members(edges),{'99998','99999'})

    def test_success_without_body_unknown(self):
        r=self.run_pages(page(head=link('/a')+link('/a','fr')),dict(url=ROOT+'a',status=200))
        for rule in ('canonical_target_html_unknown','hreflang_target_html_unknown'):
            self.assertEqual(r['checks'][rule]['pages'],1)
        for rule in ('canonical_non_success','hreflang_non_success','hreflang_return_missing'):
            self.assertEqual(r['checks'][rule]['pages'],0)

    def test_hreflang_non_success(self):
        r=self.run_pages(page(head=link('/a','fr')),dict(url=ROOT+'a',status=404))
        self.assertEqual(r['checks']['hreflang_non_success']['pages'],1)

    def test_hreflang_noindex(self):
        r=self.run_pages(page(head=link('/a','fr')),page('a','<meta name="robots" content="noindex">'))
        self.assertEqual(r['checks']['hreflang_noindex']['pages'],1)

    def test_self_reference(self):
        r=self.run_pages(page(head=link('/','en')+link('/a','fr')),page('a',link('/','en')))
        self.assertEqual(r['checks']['hreflang_self_missing']['samples'],[ROOT+'a'])

    def test_external(self):
        r=self.run_pages(page(head=link('https://other.example/','fr')))
        self.assertEqual(r['checks']['hreflang_external']['pages'],1)
        self.assertEqual(r['checks']['hreflang_non_success']['pages'],0)

    def test_template_ignored(self):
        r=self.run_pages(page(head='<template><template><meta name="robots" content="noindex">'+link('/bad')+'</template></template>'+link('/')))
        for rule in ('robots_noindex','canonical_multiple','canonical_unobserved'):
            self.assertEqual(r['checks'][rule]['pages'],0)

    def test_unknown_propagates_to_nexus(self):
        self.run_pages(page(head=link('/a')+link('/a','fr')),dict(url=ROOT+'a',status=200))
        b=self.root/'bundle'; n.build(self.source,b)
        self.assertFalse(n.verify(b)['comparable_coverage'])
        self.assertEqual(n.issues(b,'atlas:canonical_target_html_unknown')[0]['url'],ROOT)

    def test_invalid_label_excluded_from_new_target_checks(self):
        r=self.run_pages(page(head=link('/a','???')),dict(url=ROOT+'a',status=404))
        self.assertEqual(r['checks']['hreflang_non_success']['pages'],0)
        self.assertEqual(r['checks']['hreflang_unsupported']['pages'],1)


if __name__=='__main__': unittest.main()
