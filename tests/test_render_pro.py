import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import sirr_render_pro as r

ROOT = 'https://example.com/'


def fixture(**kw):
    return {'schema':'sirr-render-fixture/1','root':ROOT,'html':'<h1>Fixture</h1>', **kw}


def asset(url=ROOT+'a.js', mime='application/javascript', body='void 0'):
    return {'url':url,'mime':mime,'body':body}


def route(url, kind='script', method='GET'):
    out = Mock()
    out.request.url = url
    out.request.resource_type = kind
    out.request.method = method
    return out


class RenderProTests(unittest.TestCase):
    def test_prepare(self):
        root, html, responses = r.prepare(fixture(assets=[asset()]))
        self.assertEqual(root, ROOT)
        self.assertEqual(responses[ROOT][1], html)
        self.assertEqual(len(responses), 2)

    def test_invalid_schema(self):
        with self.assertRaises(ValueError): r.prepare({})

    def test_cross_origin(self):
        with self.assertRaises(ValueError): r.prepare(fixture(assets=[asset('https://other.example/a.js')]))

    def test_duplicate(self):
        with self.assertRaises(ValueError): r.prepare(fixture(assets=[asset(), asset()]))

    def test_unsupported_asset(self):
        for item in (asset(mime='text/html'),asset(url=ROOT+'a.js?q=1'),asset(url=ROOT)):
            with self.subTest(item=item), self.assertRaises(ValueError): r.prepare(fixture(assets=[item]))

    def test_byte_limit(self):
        with patch.object(r,'MAX_BYTES',2), self.assertRaises(ValueError): r.prepare(fixture())

    def test_asset_limit(self):
        with patch.object(r,'MAX_ASSETS',0), self.assertRaises(ValueError): r.prepare(fixture(assets=[asset()]))

    def test_explicit_trust(self):
        with self.assertRaises(ValueError): r.acquire(fixture())

    def test_settle_limit(self):
        with self.assertRaises(ValueError): r.acquire(fixture(),trusted=True,settle_ms=2001)

    def test_inline_rejects_assets(self):
        with self.assertRaises(ValueError): r.acquire(fixture(assets=[asset()]),trusted=True)

    def test_replay_once(self):
        root, _, responses = r.prepare(fixture(assets=[asset()]))
        replay = r.Replay(root,responses)
        doc = route(root,'document'); replay.route(doc); doc.fulfill.assert_called_once()
        again = route(root,'document'); replay.route(again); again.abort.assert_called_once()
        js = route(ROOT+'a.js'); replay.route(js); js.fulfill.assert_called_once()
        self.assertEqual(dict(replay.counts),{'fulfilled':2,'blocked':1})

    def test_replay_block(self):
        root, _, responses = r.prepare(fixture(assets=[asset()]))
        replay = r.Replay(root,responses)
        for req in (route('https://other.example/'),route(ROOT+'unknown'),route(ROOT+'a.js',method='POST'),route(ROOT+'a.js','document')):
            replay.route(req); req.abort.assert_called_once(); req.fulfill.assert_not_called()

    def test_event_budget(self):
        replay = r.Replay(ROOT,{})
        with patch.object(r,'MAX_EVENTS',0):
            req = route(ROOT); replay.route(req); req.abort.assert_called_once()
        self.assertTrue(replay.exceeded)

    def test_websocket_blocked(self):
        replay = r.Replay(ROOT,{})
        ws = Mock(); replay.websocket(ws); ws.on_message.assert_called_once(); ws.connect_to_server.assert_not_called()
        self.assertEqual(replay.counts['websocket_blocked'],1)

    def test_manifest(self):
        self.assertEqual(r.manifest(ROOT,'a')['pages'][0]['status'],200)

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'out.json'; out.write_text('keep')
            with patch.object(r,'acquire') as acquire:
                self.assertEqual(r.main(['input.json','--trusted-fixture','--output',str(out)]),2)
                acquire.assert_not_called()
            self.assertEqual(out.read_text(),'keep')
