import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import sirr_engine as e
import sirr_web_audit as w
import atlas_lab as a
import nexus_lab as n
import integration_lab as i

ROOT='https://example.com/'
ROBOTS=ROOT+'robots.txt'


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name); self.db=self.root/'engine.db'; self.source=self.root/'snapshot.json'; self.out=self.root/'bundle'
        e.initialize(self.db,ROOT,budget=5)

    def capture(self, interrupted=False):
        html='<html lang="en"><head><title>Home</title><link rel="canonical" href="/next"><link rel="alternate" hreflang="fr" href="/next"></head><body><h1>Home</h1><a href="/next">Next</a></body></html>'
        responses=[w.Response(ROBOTS,200,{'content-type':'text/plain'},b'User-agent: *\nDisallow:'),w.Response(ROOT,200,{'content-type':'text/html'},html.encode()),OSError('fixture') if interrupted else w.Response(ROOT+'next',404,{},b'')]
        fetch=Mock(side_effect=responses)
        e.run(self.db,authorized=True,fetcher=fetch,sleeper=Mock())
        self.assertEqual(fetch.call_count,3)
        self.source.write_text(json.dumps(e.export(self.db)),encoding='utf-8')

    def test_actual_engine_export(self):
        self.capture(); before=self.db.read_bytes(); raw=self.source.read_bytes()
        with patch.object(e,'run') as run,patch.object(e.c,'fetch_one') as fetch:
            report=i.build(self.source,self.out)
            run.assert_not_called(); fetch.assert_not_called()
        self.assertEqual(report['coverage']['exported_urls'],2)
        self.assertEqual(report['coverage']['known_status_urls'],2)
        self.assertEqual(n.issues(self.out/'nexus','atlas:canonical_non_success')[0]['url'],ROOT)
        self.assertEqual(i.verify(self.out),report)
        self.assertEqual(self.db.read_bytes(),before); self.assertEqual(self.source.read_bytes(),raw)

    def test_unknown_status_retained(self):
        self.capture(True); r=i.build(self.source,self.out)
        self.assertEqual(r['coverage']['unknown_status_urls'],1)
        self.assertIsNone(n.evidence(self.out/'nexus',ROOT+'next')['observation']['status'])
        for rule in ('canonical_unobserved','hreflang_unobserved'):
            self.assertEqual(n.issues(self.out/'nexus','atlas:'+rule)[0]['url'],ROOT)
        self.assertEqual(n.issues(self.out/'nexus','atlas:non_success'),[])
        self.assertFalse(n.verify(self.out/'nexus')['comparable_coverage'])

    def test_initial_unknown_root(self):
        self.source.write_text(json.dumps(e.export(self.db)))
        r=i.build(self.source,self.out); self.assertEqual(r['coverage']['known_status_urls'],0)
        self.assertEqual(r['coverage']['collection_state'],'ready')
        self.assertEqual(r['coverage']['full_site_coverage'],'not_established')

    def test_tampered_source(self):
        self.capture(); i.build(self.source,self.out)
        with (self.out/'snapshot.json').open('a') as f: f.write(' ')
        with self.assertRaises(ValueError): i.verify(self.out)

    def test_tampered_nested_bundle(self):
        self.capture(); i.build(self.source,self.out)
        (self.out/'nexus'/'report.html').write_text('changed')
        with self.assertRaises(ValueError): i.verify(self.out)

    def test_existing_destination(self):
        self.capture(); self.out.mkdir(); (self.out/'keep').write_text('keep')
        with self.assertRaises(FileExistsError): i.build(self.source,self.out)
        self.assertEqual((self.out/'keep').read_text(),'keep')

    def test_invalid_export(self):
        self.capture(); s=json.loads(self.source.read_bytes()); s['pages'][0]['url']='https://other.example/'
        self.source.write_text(json.dumps(s))
        with self.assertRaises(ValueError): i.build(self.source,self.out)
        self.assertFalse(self.out.exists())

    def test_invalid_unknown_html(self):
        self.capture(True); s=json.loads(self.source.read_bytes()); s['pages'][1]['html']='invented'
        self.source.write_text(json.dumps(s))
        with self.assertRaises(ValueError): i.build(self.source,self.out)

    def test_atlas_unknown_and_non_success(self):
        row,_=a.parse(b'{"url":"https://example.com/","status":null}'); self.assertEqual(row[1:4],(None,0,None))
        with self.assertRaises(ValueError): a.parse(b'{"url":"https://example.com/","status":true}')
        with self.assertRaises(ValueError): a.parse(b'{"url":"https://example.com/","status":null,"html":"x"}')

    def test_incomplete_build_no_marker(self):
        self.capture()
        with patch.object(n,'build',side_effect=ValueError('fixture')):
            with self.assertRaises(ValueError): i.build(self.source,self.out)
        with self.assertRaises(ValueError): i.verify(self.out)


if __name__=='__main__': unittest.main()
