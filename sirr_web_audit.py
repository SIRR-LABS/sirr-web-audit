"""SIRR WEB AUDIT: bounded, read-only checks of public web resources."""
from __future__ import annotations

import argparse
import http.client
import html
import ipaddress
import json
import re
import socket
import ssl
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

VERSION = '0.1.0'
LIMIT = 1_000_000
AGENT = f'SIRR-Web-Audit/{VERSION}'
REDIRECTS = {301, 302, 303, 307, 308}


class AuditError(Exception):
    pass


def target(value: str):
    if any(ord(c) < 33 or ord(c) == 127 for c in value):
        raise AuditError('URL contains whitespace or control characters')
    try:
        u = urlsplit(value)
        port = u.port
        host = u.hostname
    except ValueError as exc:
        raise AuditError('Invalid URL') from exc
    if u.scheme not in {'http', 'https'} or not host or u.username is not None or u.password is not None:
        raise AuditError('Use an HTTP(S) URL without credentials')
    if port not in {None, 80 if u.scheme == 'http' else 443}:
        raise AuditError('Only standard HTTP(S) ports are supported')
    if u.query or u.fragment:
        raise AuditError('Query strings and fragments are not supported')
    try:
        host = host.encode('idna').decode('ascii').lower()
    except UnicodeError as exc:
        raise AuditError('Invalid hostname') from exc
    if '%' in host or '\\' in host:
        raise AuditError('Invalid hostname')
    netloc = f'[{host}]' if ':' in host else host
    return urlsplit(urlunsplit((u.scheme, netloc, u.path or '/', '', '')))


def public_addresses(host: str, port: int):
    records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = list(dict.fromkeys(rec[4][0] for rec in records))
    if not addresses or any(not ipaddress.ip_address(a).is_global or ipaddress.ip_address(a).is_multicast for a in addresses):
        raise AuditError('Destination must resolve exclusively to public unicast IP addresses')
    return addresses


class PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host, port, address, timeout):
        super().__init__(host, port, timeout=timeout)
        self.address = address

    def connect(self):
        self.sock = socket.create_connection((self.address, self.port), self.timeout)


class PinnedHTTPS(PinnedHTTP):
    def connect(self):
        super().connect()
        try:
            self.sock = ssl.create_default_context().wrap_socket(self.sock, server_hostname=self.host)
        except BaseException:
            self.sock.close()
            raise


@dataclass
class Response:
    url: str
    status: int
    headers: dict[str, str]
    body: bytes
    redirects: list[dict] = field(default_factory=list)


def fetch(url: str, timeout: float = 8, max_redirects: int = 5) -> Response:
    initial = target(url)
    current = initial
    history = []
    for _ in range(max_redirects + 1):
        if current.hostname != initial.hostname:
            raise AuditError('Cross-host redirect not followed; audit its destination separately')
        port = 443 if current.scheme == 'https' else 80
        addresses = public_addresses(current.hostname, port)
        cls = PinnedHTTPS if current.scheme == 'https' else PinnedHTTP
        conn = cls(current.hostname, port, addresses[0], timeout)
        try:
            conn.request('GET', current.path, headers={'User-Agent': AGENT, 'Accept-Encoding': 'identity', 'Connection': 'close'})
            res = conn.getresponse()
            headers = {}
            for key, val in res.getheaders():
                key = key.lower()
                headers[key] = headers.get(key, '') + (', ' if key in headers else '') + val
            if res.status in REDIRECTS and headers.get('location'):
                dest = target(urljoin(current.geturl(), headers['location']))
                if current.scheme == 'https' and dest.scheme != 'https':
                    raise AuditError('HTTPS downgrade redirect refused')
                history.append({'from': current.geturl(), 'to': dest.geturl(), 'status': res.status})
                current = dest
                continue
            if headers.get('content-encoding', 'identity').lower() != 'identity':
                raise AuditError('Compressed response not supported')
            body = res.read(LIMIT + 1)
            if len(body) > LIMIT:
                raise AuditError('Response exceeds 1 MB limit')
            return Response(current.geturl(), res.status, headers, body, history)
        finally:
            conn.close()
    raise AuditError('Redirect limit exceeded')


class Metadata(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ''
        self.in_title = False
        self.meta = {}
        self.canonicals = []
        self.h1 = 0
        self.jsonld = []
        self.script = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'title':
            self.in_title = True
        elif tag == 'meta':
            key = a.get('name') or a.get('property')
            if key:
                self.meta.setdefault(key.lower(), []).append(a.get('content') or '')
        elif tag == 'link' and 'canonical' in (a.get('rel') or '').lower().split():
            self.canonicals.append(a.get('href') or '')
        elif tag == 'h1':
            self.h1 += 1
        elif tag == 'script' and (a.get('type') or '').lower() == 'application/ld+json':
            self.script = []

    def handle_data(self, data):
        if self.in_title:
            self.title += data
        if self.script is not None:
            self.script.append(data)

    def handle_endtag(self, tag):
        if tag == 'title':
            self.in_title = False
        elif tag == 'script' and self.script is not None:
            try:
                item = json.loads(''.join(self.script))
                self.jsonld.append(isinstance(item, (dict, list)))
            except (ValueError, RecursionError):
                self.jsonld.append(False)
            self.script = None


def inspect_html(res: Response) -> dict:
    m = Metadata()
    m.feed(res.body.decode('utf-8', errors='replace'))
    m.close()
    canonical = [urljoin(res.url, c) if c.strip() else '' for c in m.canonicals]
    robots = m.meta.get('robots', []) + m.meta.get('googlebot', []) + m.meta.get('bingbot', [])
    robots += [res.headers.get('x-robots-tag', '')]
    return {'title': m.title.strip(), 'description': m.meta.get('description', []),
            'h1_count': m.h1, 'canonical_urls': canonical,
            'canonical_matches_final_url': canonical == [res.url],
            'robots_directives': robots,
            'noindex_detected': any(re.search(r'\bnoindex\b', x, re.I) for x in robots),
            'jsonld_blocks': len(m.jsonld), 'jsonld_valid_json_objects_or_arrays': sum(m.jsonld),
            'open_graph_title': m.meta.get('og:title', []),
            'open_graph_description': m.meta.get('og:description', []),
            'viewport': m.meta.get('viewport', [])}


SECURITY_HEADERS = ('strict-transport-security', 'content-security-policy', 'x-content-type-options',
                    'x-frame-options', 'referrer-policy', 'permissions-policy',
                    'cross-origin-opener-policy', 'cross-origin-resource-policy')


def inspect_headers(res: Response) -> dict:
    return {name: {'present': bool(res.headers.get(name)), 'value': res.headers.get(name, '')}
            for name in SECURITY_HEADERS}


def inspect_robots(res: Response, page: str) -> dict:
    if res.status != 200:
        return {'status': res.status, 'parsed': False}
    content = res.body.decode('utf-8', errors='replace')
    if 'html' in res.headers.get('content-type', '').lower():
        return {'status': res.status, 'parsed': False, 'reason': 'HTML response'}
    parser = RobotFileParser()
    parser.parse(content.splitlines())
    bots = ('Googlebot', 'bingbot', 'OAI-SearchBot', 'GPTBot', 'Claude-SearchBot', 'PerplexityBot')
    return {'status': res.status, 'parsed': True,
            'declared_sitemaps': parser.site_maps() or [],
            'estimated_page_permission': {bot: parser.can_fetch(bot, page) for bot in bots},
            'note': 'Local robots parser estimate; not a live crawler or indexing test.'}


def inspect_sitemap(res: Response) -> dict:
    result = {'status': res.status, 'parsed': False}
    if res.status != 200:
        return result
    # Only accept UTF-8 and reject declarations before using the XML parser.
    try:
        source = res.body.decode('utf-8-sig')
        if '\x00' in source or re.search(r'<!\s*(?:DOCTYPE|ENTITY)\b', source, re.I):
            raise ValueError('NUL characters, XML entities and DTD declarations are not allowed')
        root = ET.fromstring(source)
    except (UnicodeError, ET.ParseError, ValueError) as exc:
        result['reason'] = str(exc)
        return result
    ns = '{http://www.sitemaps.org/schemas/sitemap/0.9}'
    if root.tag not in {ns+'urlset', ns+'sitemapindex'}:
        result['reason'] = 'Unexpected sitemap XML root or namespace'
        return result
    kind = 'urlset' if root.tag.endswith('urlset') else 'sitemapindex'
    node = 'url' if kind == 'urlset' else 'sitemap'
    locations = [((el.findtext(ns+'loc') or '').strip()) for el in root.findall(ns+node)]
    result.update(parsed=True, kind=kind, entries=len(locations), empty_locations=locations.count(''),
                  duplicate_locations=len(locations)-len(set(locations)),
                  note='Child sitemaps and listed URLs are not fetched.')
    return result


def audit(url: str, timeout: float = 8, fetcher=fetch) -> dict:
    start = target(url).geturl()
    res = fetcher(start, timeout)
    report = {'tool': 'SIRR WEB AUDIT', 'version': VERSION, 'requested_url': start,
              'final_url': res.url, 'status': res.status, 'redirects': res.redirects,
              'https': urlsplit(res.url).scheme == 'https', 'security_headers': inspect_headers(res)}
    if 'html' in res.headers.get('content-type', '').lower():
        report['metadata'] = inspect_html(res)
    else:
        report['metadata'] = {'skipped': 'Response content type is not HTML'}
    for name, path, inspector in [('robots', '/robots.txt', lambda r: inspect_robots(r, res.url)),
                                   ('sitemap', '/sitemap.xml', inspect_sitemap)]:
        try:
            report[name] = inspector(fetcher(urljoin(res.url, path), timeout))
        except (AuditError, OSError, http.client.HTTPException, ValueError) as exc:
            report[name] = {'error': str(exc)}
    report['limitations'] = ['Header presence does not prove security or correct configuration.',
        'Metadata and robots observations do not prove search indexing, AI citations or ranking.',
        'No JavaScript rendering, vulnerability exploitation, authentication or recursive crawling.',
        'UTF-8 decoding only; sitemap check uses the conventional /sitemap.xml location.']
    return report


def render_html(report: dict) -> str:
    data = html.escape(json.dumps(report, ensure_ascii=False, indent=2))
    return ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" '
            'content="width=device-width,initial-scale=1"><title>SIRR WEB AUDIT</title>'
            '<style>body{background:#10151c;color:#e8edf2;font:16px system-ui;margin:2rem}'
            'h1{color:#57d9ce}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#1b2632;padding:1rem}</style>'
            '<h1>SIRR WEB AUDIT</h1><p>Observed HTTP response and discoverability signals</p><pre>'
            + data + '</pre></html>')


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('url', help='Public HTTP(S) URL you are authorized to inspect')
    p.add_argument('--timeout', type=float, default=8, help='Socket timeout in seconds (1–30)')
    p.add_argument('--format', choices=['json', 'html'], default='json')
    p.add_argument('--output', type=Path, help='Create a new report file; never overwrite an existing file')
    p.add_argument('--version', action='version', version=VERSION)
    args = p.parse_args(argv)
    if not 1 <= args.timeout <= 30:
        p.error('timeout must be between 1 and 30 seconds')
    try:
        report = audit(args.url, args.timeout)
        data = render_html(report) if args.format == 'html' else json.dumps(report, ensure_ascii=False, indent=2)
        if args.output:
            with args.output.open('x', encoding='utf-8') as out:
                out.write(data + '\n')
        else:
            print(data)
        return 0 if 200 <= report['status'] < 300 else 1
    except (AuditError, OSError, http.client.HTTPException, ValueError) as exc:
        print(f'Audit failed: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
