import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sirr_accessibility as a

ROOT='https://example.com/'
BASE='<html lang="en"><title>Page</title><main><h1>Title</h1>{}</main></html>'


def manifest(html='',status=200,extra=()):
    return {'schema':'sirr-discovery-input/1','root':ROOT,'pages':[{'url':ROOT,'html':BASE.format(html),'status':status},*extra]}


def codes(html):
    return {f['id'] for f in a.analyze(manifest(html))['pages'][ROOT]['findings']}


class AccessibilityTests(unittest.TestCase):
    def test_clean_fixture(self):
        self.assertEqual(codes('<img alt=""><label for="x">Name</label><input id="x"><a href="/a">About</a>'),set())

    def test_missing_image(self):
        self.assertEqual(codes('<img src="a">'),{'A11Y-001'})

    def test_hidden_and_template(self):
        self.assertEqual(codes('<div hidden><img></div><template><input></template>'),set())

    def test_missing_language_title_main(self):
        m=manifest(); m['pages'][0]['html']='<p>Hello</p>'
        self.assertEqual({f['id'] for f in a.analyze(m)['pages'][ROOT]['findings']},{'A11Y-002','A11Y-003','A11Y-010'})

    def test_heading_gap(self):
        self.assertEqual(codes('<h3>Gap</h3>'),{'A11Y-004'})

    def test_unlabeled_form(self):
        self.assertEqual(codes('<input><select></select><textarea></textarea>'),{'A11Y-005'})

    def test_wrapping_label(self):
        self.assertEqual(codes('<label>Name<input></label>'),set())

    def test_aria_reference(self):
        self.assertEqual(codes('<input aria-labelledby="x"><span id="x">Name</span>'),set())
        self.assertEqual(codes('<input aria-labelledby="missing">'),{'A11Y-005','A11Y-006'})

    def test_duplicate_id(self):
        self.assertEqual(codes('<span id="x"></span><span id="x"></span>'),{'A11Y-007'})

    def test_link_image_alt(self):
        self.assertEqual(codes('<a href="/a"><img alt="About"></a>'),set())
        self.assertEqual(codes('<a href="/a"></a>'),{'A11Y-009'})

    def test_tabindex_and_frame(self):
        self.assertEqual(codes('<button tabindex="2">Go</button><iframe></iframe>'),{'A11Y-008','A11Y-011'})

    def test_builtin_input(self):
        self.assertEqual(codes('<input type="submit"><input type="hidden"><input type="button" value="Go">'),set())

    def test_position(self):
        f=a.analyze(manifest('\n<img>'))['pages'][ROOT]['findings'][0]
        self.assertEqual((f['line'],f['column'],f['tag']),(2,1,'img'))

    def test_unknown_page(self):
        self.assertIsNone(a.analyze(manifest(status=404))['pages'][ROOT]['findings'])

    def test_regression(self):
        r=a.compare(manifest('<img>'),manifest())
        self.assertEqual(r['gate'],'fail'); self.assertEqual(r['changes'][0]['delta'],1)

    def test_improvement(self):
        self.assertEqual(a.compare(manifest(),manifest('<img>'))['gate'],'pass')

    def test_unknown_gate(self):
        self.assertEqual(a.compare(manifest(status=503),manifest())['gate'],'unknown')

    def test_scope_mismatch(self):
        self.assertEqual(a.compare(manifest(extra=[{'url':ROOT+'a','status':200,'html':''}]),manifest())['gate'],'unknown')

    def test_budget(self):
        with patch.object(a,'MAX_ELEMENTS',1),self.assertRaises(ValueError): a.analyze(manifest())

    def test_depth_budget(self):
        with patch.object(a,'MAX_DEPTH',1),self.assertRaises(ValueError): a.analyze(manifest())

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'out.json'; out.write_text('keep')
            with patch.object(a.e,'read_json',return_value=manifest()):
                self.assertEqual(a.main(['input','--output',str(out)]),2)
            self.assertEqual(out.read_text(),'keep')
