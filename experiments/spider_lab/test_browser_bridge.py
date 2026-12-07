import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import browser_bridge as b
import center_lab as c
import sirr_evidence as ev

ROOT='https://example.com/'


class BrowserBridgeTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name); self.source=self.path/'fixture.json'; self.out=self.path/'bundle'
        self.fixture={'schema':'sirr-render-fixture/1','root':ROOT,'html':'<html><head><title>Raw</title></head><body></body></html>'}
        self.source.write_bytes(ev.canonical(self.fixture))
        dom='<html><head><title>Rendered</title><meta name="robots" content="noindex"></head><body><a href="/new">New</a></body></html>'
        manifest=b.browser.manifest(ROOT,dom)
        self.capture={'schema':'sirr-render-pro/1','fixture_sha256':hashlib.sha256(ev.canonical(self.fixture)).hexdigest(),
                      'rendered_manifest':manifest,'comparison':b.render.compare(b.browser.manifest(ROOT,self.fixture['html']),manifest),
                      'browser_version':'mock','mode':'inline','sandbox_requested':True,'page_errors':0,'replay_counts':{},'limitations':[]}

    def build(self):
        with patch.object(b.browser,'acquire',return_value=self.capture):
            return b.build(self.source,self.out,trusted=True)

    def test_bridge_and_explorer(self):
        before=self.source.read_bytes(); report=self.build()
        self.assertEqual(report,b.verify(self.out)); self.assertEqual(before,self.source.read_bytes())
        for rule in ('title_changed','meta_noindex_added','links_added'):
            self.assertEqual(report['report']['rules']['render:'+rule],1)
        detail=c.detail(self.out/'nexus',ROOT)
        self.assertEqual(detail['observation']['html'],self.fixture['html'])
        self.assertEqual(detail['rendered_observation']['html'],self.capture['rendered_manifest']['pages'][0]['html'])

    def test_trust_and_overwrite(self):
        with patch.object(b.browser,'acquire') as acquire:
            with self.assertRaises(ValueError): b.build(self.source,self.out)
            self.assertFalse(self.out.exists()); self.out.mkdir()
            with self.assertRaises(FileExistsError): b.build(self.source,self.out,trusted=True)
            acquire.assert_not_called()

    def test_capture_identity(self):
        self.capture['fixture_sha256']='0'*64
        with self.assertRaises(ValueError): self.build()
        self.assertFalse((self.out/'manifest.json').exists())

    def test_wrong_scope(self):
        self.capture['rendered_manifest']['pages'][0]['url']=ROOT+'other'
        with self.assertRaises(ValueError): self.build()

    def test_comparison_mismatch(self):
        self.capture['comparison']['summary']['changed']=99
        with self.assertRaises(ValueError): self.build()

    def test_tampered_nested_observations(self):
        self.build(); (self.out/'nexus'/'rendered.jsonl').write_text('tampered')
        with self.assertRaises(ValueError): b.verify(self.out)

    def test_tampered_capture(self):
        self.build(); (self.out/'capture.json').write_text('{}')
        with self.assertRaises(ValueError): b.verify(self.out)

    def test_verify_does_not_execute(self):
        self.build()
        with patch.object(b.browser,'acquire') as acquire:
            b.verify(self.out); acquire.assert_not_called()

    def test_failed_capture_not_valid(self):
        with patch.object(b.browser,'acquire',side_effect=ValueError('fixture failure')):
            with self.assertRaises(ValueError): b.build(self.source,self.out,trusted=True)
        self.assertFalse((self.out/'manifest.json').exists())
