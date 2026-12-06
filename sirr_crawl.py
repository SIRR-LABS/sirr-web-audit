"""Explicitly authorized, bounded HTTPS collection for SIRR DISCOVERY."""
from __future__ import annotations

import argparse
from collections import deque
import http.client
import json
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlsplit

import sirr_discovery as d
import sirr_web_audit as w

VERSION = '0.10.0'
AGENT = 'SIRR-Crawl/0.10.0'
BODY_LIMIT = 256_000
TOTAL_HTML = 800_000


def safe_url(value, base=None):
    address = d.url(value, base)
    if not address:
        return None
    u = urlsplit(address)
    if (u.scheme != 'https' or not re.fullmatch(r'/[A-Za-z0-9._~/\-]*', u.path)
            or '//' in u.path or any(p in ('.', '..') for p in u.path.split('/'))):
        return None
    return address



def read_body(response, headers):
    """Retain bounded, explicitly framed identity bodies, not partial captures."""
    if response.msg.defects:
        raise ValueError('Malformed response headers')
    if headers.get('content-encoding', 'identity').strip().lower() != 'identity':
        raise ValueError('Unsupported content encoding')
    length = headers.get('content-length')
    transfer = headers.get('transfer-encoding')
    if length is not None and transfer is not None:
        raise ValueError('Conflicting response framing')
    if transfer is not None:
        if transfer.strip().lower() != 'chunked' or not response.chunked:
            raise ValueError('Unsupported transfer encoding')
        body = response.read(BODY_LIMIT + 1)
    elif length is not None:
        # Bound the numeric field before conversion; reject duplicate lengths.
        if not re.fullmatch(r'[0-9]{1,10}', length.strip()):
            raise ValueError('Invalid Content-Length')
        expected = int(length)
        if expected > BODY_LIMIT:
            raise ValueError('Response body exceeds limit')
        if response.length != expected:
            raise ValueError('Inconsistent Content-Length')
        body = response.read(expected)
        if len(body) != expected:
            raise ValueError('Truncated response body')
    else:
        # A disconnect cannot be distinguished from a complete close-delimited body.
        raise ValueError('Explicit response framing required')
    if len(body) > BODY_LIMIT:
        raise ValueError('Response body exceeds limit')
    return body


def fetch_one(address, timeout):
    """One GET, validated public DNS, pinned IP, verified TLS, no redirects."""
    if safe_url(address) != address:
        raise ValueError('Unsupported HTTPS URL')
    u = urlsplit(address)
    addresses = w.public_addresses(u.hostname, 443)
    conn = w.PinnedHTTPS(u.hostname, 443, addresses[0], timeout)
    response = None
    try:
        conn.request('GET', u.path, headers={'User-Agent': AGENT, 'Accept-Encoding': 'identity', 'Connection': 'close'})
        response = conn.getresponse()
        headers = {}
        for name, value in response.getheaders():
            key = name.lower()
            headers[key] = headers.get(key, '') + (', ' if key in headers else '') + value
        body = b''
        if response.status == 200 and headers.get('content-type', '').split(';')[0].strip().lower() in ('text/html', 'text/plain'):
            body = read_body(response, headers)
        return w.Response(address, response.status, headers, body)
    finally:
        try:
            if response is not None:
                response.close()
        finally:
            conn.close()


def robots_policy(response):
    """Conservative subset: union of all groups' simple disallow prefixes."""
    if (response.status != 200 or response.headers.get('content-type', '').split(';')[0].strip().lower() != 'text/plain'
            or len(response.body) > BODY_LIMIT):
        raise ValueError('Readable HTTP 200 text/plain robots.txt required')
    blocked = []
    delay = 1
    seen_agent = False
    for raw in response.body.decode('utf-8-sig').splitlines():
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        name, sep, value = line.partition(':')
        name, value = name.strip().lower(), value.strip()
        if not sep:
            raise ValueError('Unsupported robots syntax')
        if name == 'user-agent' and value:
            seen_agent = True
        elif name == 'sitemap':
            continue
        elif name == 'allow' and seen_agent:
            continue  # Never use an Allow exception to override a restriction.
        elif name == 'disallow' and seen_agent:
            if value:
                if not re.fullmatch(r'/[A-Za-z0-9._~/\-]*', value):
                    raise ValueError('Unsupported robots disallow pattern')
                blocked.append(value)
        elif name == 'crawl-delay' and seen_agent:
            if not re.fullmatch(r'[0-9]{1,2}', value) or int(value) > 30:
                raise ValueError('Unsupported crawl delay')
            delay = max(delay, int(value))
        else:
            raise ValueError('Unsupported robots directive')
    if not seen_agent:
        raise ValueError('No robots user-agent group')
    return tuple(blocked), delay


def collect(root, *, authorized=False, max_requests=10, max_depth=2, delay=1, timeout=8,
            fetcher=fetch_one, sleeper=time.sleep):
    if authorized is not True:
        raise ValueError('Explicit authorization required')
    root = safe_url(root)
    if not root:
        raise ValueError('Use a supported HTTPS URL')
    if (type(max_requests) is not int or not 2 <= max_requests <= 25
            or type(max_depth) is not int or not 0 <= max_depth <= 4
            or type(delay) is not int or not 1 <= delay <= 30
            or type(timeout) is not int or not 1 <= timeout <= 15):
        raise ValueError('Invalid collection budget')
    robots_url = d.origin(root)[0] + '://' + d.origin(root)[1] + '/robots.txt'
    if root == robots_url:
        raise ValueError('Choose a page, not robots.txt')
    policy = fetcher(robots_url, timeout)
    blocked, policy_delay = robots_policy(policy)
    interval = max(delay, policy_delay)
    def permitted(address):
        return not any(urlsplit(address).path.startswith(p) for p in blocked)
    if not permitted(root):
        raise ValueError('Root blocked by conservative robots policy')
    queue = deque([(root, 0)])
    seen = {root, robots_url}
    pages = []
    attempts = 1
    total_html = total_links = 0
    stop = 'queue_exhausted'
    while queue and attempts < max_requests:
        address, depth = queue.popleft()
        if not permitted(address):
            continue
        sleeper(interval)
        attempts += 1
        row = {'url': address, 'status': None, 'html': None}
        pages.append(row)
        try:
            res = fetcher(address, timeout)
            if res.url != address or type(res.status) is not int or not 100 <= res.status <= 599:
                raise ValueError('Unexpected response identity')
            row['status'] = res.status
            if res.status in (429, 503):
                stop = 'server_backpressure'
                break
            if res.status != 200 or res.headers.get('content-type', '').split(';')[0].strip().lower() != 'text/html':
                continue
            if len(res.body) > BODY_LIMIT or total_html + len(res.body) > TOTAL_HTML:
                stop = 'html_budget'
                break
            source = res.body.decode('utf-8')
            parser = d.Page()
            parser.feed(source)
            parser.close()
            count = len(parser.links) + len(parser.canonicals)
            if total_links + count > d.MAX_LINKS:
                stop = 'link_budget'
                break
            total_links += count
            total_html += len(res.body)
            row['html'] = source
            if depth >= max_depth:
                continue
            base = safe_url(parser.base, address) if parser.base is not None else address
            if not base or d.origin(base) != d.origin(root):
                continue
            for href in parser.links:
                dest = safe_url(href, base)
                if (dest and d.origin(dest) == d.origin(root) and dest not in seen
                        and permitted(dest) and len(seen) < max_requests):
                    seen.add(dest)
                    queue.append((dest, depth + 1))
        except (OSError, http.client.HTTPException, w.AuditError, ValueError, RecursionError):
            # Fail closed on transport or parser error; retain the attempt as unknown or status-only.
            stop = 'capture_error'
            break
    else:
        if attempts >= max_requests:
            stop = 'request_budget'
    return {'schema': 'sirr-discovery-input/1', 'root': root, 'pages': pages,
            'collection': {'version': VERSION, 'requests_attempted': attempts, 'max_requests': max_requests,
                           'max_depth': max_depth, 'delay_seconds': interval, 'stop_reason': stop,
                           'note': 'Bounded snapshot; no redirects, sitemap fetching, browser rendering or completeness claim.'}}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('root')
    p.add_argument('--authorized', action='store_true', help='Confirm permission to collect this public origin')
    p.add_argument('--max-requests', type=int, default=10)
    p.add_argument('--max-depth', type=int, default=2)
    p.add_argument('--delay', type=int, default=1)
    p.add_argument('--timeout', type=int, default=8)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args(argv)
    try:
        # Reserve output first, so an existing destination cannot trigger a crawl.
        with args.output.open('x', encoding='utf-8') as out:
            manifest = collect(args.root, authorized=args.authorized, max_requests=args.max_requests,
                               max_depth=args.max_depth, delay=args.delay, timeout=args.timeout)
            out.write(json.dumps(manifest, ensure_ascii=True, separators=(',', ':'), allow_nan=False) + '\n')
        return 0 if manifest['collection']['stop_reason'] in ('queue_exhausted', 'request_budget') else 1
    except (OSError, http.client.HTTPException, w.AuditError, ValueError, RecursionError) as exc:
        print('Collection failed: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
