"""Render trusted local fixtures with Chromium and compare raw and rendered HTML."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

import sirr_crawl as crawl
import sirr_discovery as discovery
import sirr_evidence as evidence
import sirr_render as render

VERSION = '0.16.0'
MAX_BYTES = 512_000
MAX_ASSETS = 32
MAX_EVENTS = 128
MIME = {'application/javascript', 'text/javascript', 'text/css', 'application/json', 'text/plain'}


def prepare(data):
    if not isinstance(data, dict) or data.get('schema') != 'sirr-render-fixture/1':
        raise ValueError('Expected sirr-render-fixture/1')
    if len(evidence.canonical(data)) > evidence.MAX_INPUT:
        raise ValueError('Fixture input limit exceeded')
    root = crawl.safe_url(data.get('root'))
    html = data.get('html')
    assets = data.get('assets', [])
    if not root or not isinstance(html, str) or not isinstance(assets, list) or len(assets) > MAX_ASSETS:
        raise ValueError('Invalid fixture root, HTML or assets')
    total = len(html.encode('utf-8'))
    responses = {root: ('text/html; charset=utf-8', html)}
    for item in assets:
        if not isinstance(item, dict):
            raise ValueError('Invalid asset')
        url, mime, body = item.get('url'), item.get('mime'), item.get('body')
        if (not isinstance(url, str) or crawl.safe_url(url) != url or discovery.origin(url) != discovery.origin(root)
                or url in responses or not isinstance(mime, str) or mime not in MIME or not isinstance(body, str)):
            raise ValueError('Unsupported, duplicate or out-of-origin asset')
        total += len(body.encode('utf-8'))
        responses[url] = (mime + '; charset=utf-8', body)
    if total > MAX_BYTES:
        raise ValueError('Fixture byte budget exceeded')
    return root, html, responses


class Replay:
    def __init__(self, root, responses):
        self.root, self.responses = root, responses
        self.counts = Counter()
        self.events = 0
        self.document_served = False
        self.exceeded = False

    def route(self, route):
        req = route.request
        self.events += 1
        if self.events > MAX_EVENTS:
            self.exceeded = True
            route.abort(); return
        document = req.resource_type == 'document'
        allowed = (req.method == 'GET' and req.url in self.responses and
                   ((document and req.url == self.root and not self.document_served)
                    or (not document and req.url != self.root)))
        if not allowed:
            self.counts['blocked'] += 1
            route.abort(); return
        if document:
            self.document_served = True
        self.counts['fulfilled'] += 1
        mime, body = self.responses[req.url]
        route.fulfill(status=200, content_type=mime, body=body)

    def websocket(self, ws):
        self.events += 1
        if self.events > MAX_EVENTS:
            self.exceeded = True
        self.counts['websocket_blocked'] += 1
        # Without connect_to_server, Playwright mocks the socket locally.
        ws.on_message(lambda _message: None)


def manifest(root, html):
    return {'schema':'sirr-discovery-input/1','root':root,'pages':[{'url':root,'status':200,'html':html}]}


def acquire(data, *, trusted=False, browser_path=None, settle_ms=200, allow_unsandboxed=False, mode='inline'):
    if trusted is not True:
        raise ValueError('Only explicitly trusted local fixtures may be executed')
    if type(settle_ms) is not int or not 0 <= settle_ms <= 2000 or type(allow_unsandboxed) is not bool:
        raise ValueError('Invalid browser configuration')
    root, raw, responses = prepare(data)
    if mode not in ('inline', 'replay') or (mode == 'inline' and len(responses) != 1):
        raise ValueError('Inline mode accepts self-contained HTML only; replay is experimental')
    try:
        from playwright.sync_api import sync_playwright, Error
    except ImportError as exc:
        raise ValueError('Install the optional browser dependency and a reviewed Chromium browser') from exc
    replay = Replay(root, responses if mode == 'replay' else {})
    page_errors = 0
    def error(_):
        nonlocal page_errors
        page_errors += 1
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=browser_path, headless=True,
                                         chromium_sandbox=not allow_unsandboxed, timeout=10000)
            try:
                context = browser.new_context(offline=True, service_workers='block', accept_downloads=False,
                                              permissions=[], viewport={'width':1280,'height':720})
                try:
                    context.route('**/*', replay.route)
                    context.route_web_socket('**/*', replay.websocket)
                    page = context.new_page()
                    page.set_default_timeout(5000)
                    page.on('pageerror', error)
                    context.on('page', lambda extra: extra.close() if extra != page else None)
                    if mode == 'replay':
                        page.goto(root, wait_until='load', timeout=5000)
                    else:
                        page.set_content(raw, wait_until='load', timeout=5000)
                    page.wait_for_timeout(settle_ms)
                    expected = root if mode == 'replay' else 'about:blank'
                    if page.url != expected or (mode == 'replay' and not replay.document_served) or replay.exceeded:
                        raise ValueError('Navigation changed or replay budget exceeded')
                    dom = page.content()
                    if len(dom.encode('utf-8')) > discovery.MAX_HTML:
                        raise ValueError('Rendered HTML exceeds output limit')
                    version = browser.version
                finally:
                    context.close()
            finally:
                browser.close()
    except Error as exc:
        raise ValueError('Browser execution failed: ' + str(exc)[:500]) from exc
    raw_input, rendered_input = manifest(root, raw), manifest(root, dom)
    comparison = render.compare(raw_input, rendered_input)
    return {'schema':'sirr-render-pro/1','version':VERSION,'browser_version':version,
            'fixture_sha256':hashlib.sha256(evidence.canonical(data)).hexdigest(),
            'mode':mode,'sandbox_requested':not allow_unsandboxed,'replay_counts':dict(sorted(replay.counts.items())),
            'page_errors':page_errors,'settle_ms':settle_ms,'rendered_manifest':rendered_input,
            'comparison':comparison,
            'limitations':['Trusted local fixtures only; synthetic HTTP status, no live website collection.',
                           'Inline mode executes at about:blank; root is an analysis label, not the browser origin. Replay mode is experimental.',
                           'Browser offline mode and request interception are not a network or process security sandbox.',
                           'No guarantee of complete event interception, script completion, hard execution deadline or memory isolation.',
                           'Never execute untrusted HTML or scripts; use a separate restricted OS environment.']}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('fixture', type=Path); p.add_argument('--output', type=Path, required=True)
    p.add_argument('--trusted-fixture', action='store_true'); p.add_argument('--browser-path')
    p.add_argument('--mode', choices=('inline','replay'), default='inline')
    p.add_argument('--settle-ms', type=int, default=200)
    p.add_argument('--allow-unsandboxed', action='store_true', help='Trusted fixtures only; disables Chromium sandbox request')
    p.add_argument('--version', action='version', version=VERSION)
    a = p.parse_args(argv)
    try:
        if not a.trusted_fixture:
            raise ValueError('Explicit --trusted-fixture required')
        with a.output.open('x', encoding='utf-8') as out:
            result = acquire(evidence.read_json(a.fixture), trusted=True, browser_path=a.browser_path,
                             settle_ms=a.settle_ms, allow_unsandboxed=a.allow_unsandboxed, mode=a.mode)
            out.write(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False)+'\n')
        return 0
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        print('Render replay failed: '+str(exc), file=sys.stderr); return 2


if __name__ == '__main__':
    raise SystemExit(main())
