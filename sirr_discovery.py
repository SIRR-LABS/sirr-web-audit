"""Offline site graph analysis from explicitly supplied HTTP/HTML snapshots."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict, deque
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import sys
from urllib.parse import urljoin, urlsplit, urlunsplit

import sirr_evidence as evidence

VERSION = '0.9.0'
MAX_PAGES = 250
MAX_LINKS = 10000
MAX_HTML = 1_000_000
MAX_URL = 2048


def url(value, base=None):
    if not isinstance(value, str) or len(value) > MAX_URL or any(ord(c) < 33 or ord(c) == 127 or c == '\\' for c in value):
        return None
    try:
        u = urlsplit(urljoin(base, value) if base else value)
        if u.scheme not in ('http', 'https') or not u.hostname or u.username is not None or u.password is not None or u.query:
            return None
        if u.port not in (None, 80 if u.scheme == 'http' else 443):
            return None
        host = u.hostname.encode('idna').decode('ascii').lower()
        if '%' in host:
            return None
        netloc = '[' + host + ']' if ':' in host else host
        result = urlunsplit((u.scheme, netloc, u.path or '/', '', ''))
        return result if len(result) <= MAX_URL else None
    except (ValueError, UnicodeError):
        return None


def origin(value):
    u = urlsplit(value)
    return u.scheme, u.netloc


class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.canonicals = []
        self.base = None
        self.text = []
        self.hidden = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ('head', 'script', 'style', 'template'):
            self.hidden.append(tag)
        if tag == 'base' and self.base is None and a.get('href') is not None:
            self.base = a['href']
        if tag in ('a', 'area') and a.get('href') is not None:
            self.links.append(a['href'])
        if tag == 'link' and 'canonical' in (a.get('rel') or '').lower().split():
            self.canonicals.append(a.get('href') or '')
        if len(self.links) + len(self.canonicals) > MAX_LINKS:
            raise ValueError('Page link observation budget exceeded')

    def handle_endtag(self, tag):
        if self.hidden and self.hidden[-1] == tag:
            self.hidden.pop()

    def handle_data(self, data):
        if not self.hidden:
            self.text.append(data)


def analyze(manifest):
    if not isinstance(manifest, dict) or manifest.get('schema') != 'sirr-discovery-input/1':
        raise ValueError('Expected sirr-discovery-input/1 manifest')
    root = url(manifest.get('root'))
    entries = manifest.get('pages')
    sitemap = manifest.get('sitemap_urls', [])
    if not root or not isinstance(entries, list) or not 1 <= len(entries) <= MAX_PAGES:
        raise ValueError('Invalid root or page count')
    if not isinstance(sitemap, list) or len(sitemap) > MAX_LINKS:
        raise ValueError('Invalid sitemap URL list')
    pages = {}
    parsed = {}
    groups = defaultdict(list)
    total = 0
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError('Invalid page entry')
        address = url(entry.get('url'))
        status = entry.get('status')
        source = entry.get('html')
        if not address or origin(address) != origin(root) or address in pages:
            raise ValueError('Invalid, out-of-origin or duplicate page URL')
        if status is not None and (type(status) is not int or not 100 <= status <= 599):
            raise ValueError('Invalid HTTP status')
        if source is not None and (not isinstance(source, str) or len(source.encode('utf-8')) > MAX_HTML):
            raise ValueError('Invalid or oversized HTML')
        row = {'status': status, 'html_observed': False, 'sha256': None, 'text_sha256': None}
        pages[address] = row
        if source is None or status is None or not 200 <= status < 300:
            continue
        p = Page()
        p.feed(source)
        p.close()
        total += len(p.links) + len(p.canonicals)
        if total > MAX_LINKS:
            raise ValueError('Site link observation budget exceeded')
        parsed[address] = p
        row['html_observed'] = True
        row['sha256'] = hashlib.sha256(source.encode('utf-8')).hexdigest()
        visible = ' '.join(' '.join(p.text).split())
        if visible:
            digest = hashlib.sha256(visible.encode('utf-8')).hexdigest()
            row['text_sha256'] = digest
            groups[digest].append(address)
    if root not in pages:
        raise ValueError('Root must be in the snapshot')
    graph = defaultdict(set)
    canonical = {}
    ignored = 0
    external = 0
    issues = []
    for address, p in sorted(parsed.items()):
        base = url(p.base, address) if p.base is not None else address
        for href in p.links:
            dest = url(href, base) if base else None
            if dest is None:
                ignored += 1
            elif origin(dest) != origin(root):
                external += 1
            else:
                graph[address].add(dest)
        candidates = [url(href, base) if href and base else None for href in p.canonicals]
        if len(candidates) != 1 or candidates[0] is None:
            issues.append({'url': address, 'kind': 'canonical_missing_or_ambiguous'})
        else:
            dest = candidates[0]
            canonical[address] = dest
            if origin(dest) != origin(root):
                issues.append({'url': address, 'kind': 'canonical_external', 'target': dest})
            elif dest not in pages or pages[dest]['status'] is None:
                issues.append({'url': address, 'kind': 'canonical_unverified', 'target': dest})
            elif not 200 <= pages[dest]['status'] < 300:
                issues.append({'url': address, 'kind': 'canonical_non_2xx', 'target': dest})
    edges = []
    incoming = Counter()
    for source, targets in sorted(graph.items()):
        for dest in sorted(targets):
            status = pages.get(dest, {}).get('status')
            state = 'unknown' if status is None else ('success' if 200 <= status < 300 else 'broken' if status in (404, 410) else 'non_2xx')
            edges.append({'from': source, 'to': dest, 'state': state, 'status': status})
            incoming[dest] += 1
    depths = {root: 0}
    queue = deque([root])
    while queue:
        source = queue.popleft()
        for dest in sorted(graph[source]):
            if dest not in depths:
                depths[dest] = depths[source] + 1
                queue.append(dest)
    cycles = set()
    for start in sorted(canonical):
        path = []
        seen = {}
        current = start
        while current in canonical and canonical[current] != current:
            if current in seen:
                cycles.add(tuple(sorted(path[seen[current]:])))
                break
            seen[current] = len(path)
            path.append(current)
            current = canonical[current]
    sitemap_set = set()
    invalid_sitemap = 0
    for item in sitemap:
        dest = url(item)
        if not dest or origin(dest) != origin(root):
            invalid_sitemap += 1
        else:
            sitemap_set.add(dest)
    for address, row in sorted(pages.items()):
        row.update(depth=depths.get(address), inbound_links=incoming[address], canonical=canonical.get(address))
    return {'schema': 'sirr-discovery/1', 'version': VERSION, 'root': root,
            'pages': dict(sorted(pages.items())), 'edges': edges,
            'link_states': {s: sum(e['state'] == s for e in edges) for s in ('success', 'broken', 'non_2xx', 'unknown')},
            'canonical_findings': issues, 'canonical_cycles': [list(c) for c in sorted(cycles)],
            'duplicate_text_groups': sorted(sorted(v) for v in groups.values() if len(v) > 1),
            'unreachable_snapshot_pages': sorted(set(pages) - set(depths)),
            'sitemap': {'supplied': 'sitemap_urls' in manifest, 'invalid_or_external': invalid_sitemap,
                        'uncaptured': sorted(sitemap_set - set(pages)),
                        'unreachable': sorted(sitemap_set - set(depths)),
                        'captured_not_listed': sorted(set(pages) - sitemap_set) if 'sitemap_urls' in manifest else []},
            'ignored_link_references': ignored, 'external_link_references': external,
            'input_sha256': hashlib.sha256(evidence.canonical(manifest)).hexdigest(),
            'limitations': ['Offline snapshot only; no requests, rendered DOM or live crawling.',
                            'Unknown links are not broken links; statuses are supplied, not independently verified.',
                            'Query URLs and unsupported URL forms are excluded; fragments are discarded.',
                            'Reachability is relative to supplied HTML, not a site-wide orphan guarantee.',
                            'Text hashes use approximate non-head/script/style/template text, not semantic similarity.']}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('manifest', type=Path)
    p.add_argument('--output', type=Path)
    p.add_argument('--version', action='version', version=VERSION)
    args = p.parse_args(argv)
    try:
        report = analyze(evidence.read_json(args.manifest))
        data = json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False) + '\n'
        if args.output:
            with args.output.open('x', encoding='utf-8') as out:
                out.write(data)
        else:
            print(data, end='')
        return 0
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        print('Discovery failed: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
