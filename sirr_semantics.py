"""Offline HTML metadata and literal JSON-LD observations from discovery snapshots."""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import sys

import sirr_discovery as discovery
import sirr_evidence as evidence

VERSION = '0.11.0'
MAX_OBSERVATIONS = 20000
MAX_DEPTH = 40
MAX_VALUE = 2048


def normalize(value):
    return ' '.join(value.split()).casefold()


class Budget:
    def __init__(self):
        self.used = 0

    def take(self):
        self.used += 1
        if self.used > MAX_OBSERVATIONS:
            raise ValueError('Semantic observation budget exceeded')


class Metadata(HTMLParser):
    def __init__(self, budget):
        super().__init__(convert_charrefs=True)
        self.budget = budget
        self.titles = []
        self.descriptions = []
        self.headings = []
        self.blocks = []
        self.hidden = []
        self.capture = None
        self.parts = []
        self.lang = None
        self.capture_script = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if self.hidden:
            if tag == 'template' and self.hidden[-1] == 'template':
                self.hidden.append(tag)
            return
        if tag in ('script', 'style', 'template'):
            self.hidden.append(tag)
            if tag == 'script' and (a.get('type') or '').strip().lower() == 'application/ld+json':
                self.budget.take()
                self.blocks.append([])
                self.capture_script = True
            return
        if tag == 'html' and self.lang is None:
            self.lang = a.get('lang') or ''
        if tag == 'meta' and (a.get('name') or '').lower() == 'description':
            self.budget.take()
            self.descriptions.append(a.get('content') or '')
        if tag == 'title' or tag in ('h1', 'h2', 'h3', 'h4', 'h5', 'h6'):
            self.finish()
            self.budget.take()
            self.capture = tag

    def handle_data(self, data):
        if self.hidden:
            if self.hidden[-1] == 'script' and self.blocks and self.capture_script:
                self.blocks[-1].append(data)
        elif self.capture:
            self.parts.append(data)


    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if self.hidden:
            if tag == self.hidden[-1]:
                self.hidden.pop()
                if tag == 'script':
                    self.capture_script = False
            return
        if tag == self.capture:
            self.finish()

    def finish(self):
        if self.capture == 'title':
            self.titles.append(' '.join(''.join(self.parts).split()))
        elif self.capture:
            self.headings.append((int(self.capture[1]), ' '.join(''.join(self.parts).split())))
        self.capture = None
        self.parts = []

    def close(self):
        super().close()
        self.finish()


def literal(value):
    return value if isinstance(value, str) and 0 < len(value) <= MAX_VALUE else None


def inspect_blocks(blocks, budget):
    valid = invalid = 0
    types = set()
    entities = set()
    edges = set()
    contexts = set()
    for parts in blocks:
        try:
            obj = json.loads(''.join(parts), object_pairs_hook=evidence.unique_object,
                             parse_constant=evidence.reject_constant)
            # Reject non-finite overflow numbers as well as nonstandard JSON constants.
            evidence.canonical(obj)
            if not isinstance(obj, (dict, list)):
                raise ValueError('Not a JSON-LD object or array')
        except (ValueError, RecursionError):
            invalid += 1
            continue
        valid += 1
        stack = [(obj, 0)]
        while stack:
            node, depth = stack.pop()
            budget.take()
            if depth > MAX_DEPTH:
                raise ValueError('JSON-LD nesting budget exceeded')
            if isinstance(node, list):
                stack.extend((v, depth + 1) for v in node)
            elif isinstance(node, dict):
                ident = literal(node.get('@id'))
                ts = node.get('@type', [])
                for t in ts if isinstance(ts, list) else [ts]:
                    if literal(t):
                        types.add(t)
                        if ident:
                            entities.add((ident, t))
                context = node.get('@context')
                for c in context if isinstance(context, list) else [context]:
                    if literal(c):
                        contexts.add(c)
                for prop, value in node.items():
                    if prop == '@context':
                        continue
                    stack.append((value, depth + 1))
                    if ident and not prop.startswith('@') and literal(prop):
                        for child in value if isinstance(value, list) else [value]:
                            target = literal(child.get('@id')) if isinstance(child, dict) else None
                            if target:
                                edges.add((ident, prop, target))
    return {'valid_object_or_array_blocks': valid, 'invalid_blocks': invalid,
            'literal_types': sorted(types), 'literal_context_urls_or_terms': sorted(contexts),
            'typed_ids': [{'id': i, 'type': t} for i, t in sorted(entities)],
            'explicit_id_relationships': [{'from': a, 'property': p, 'to': b} for a, p, b in sorted(edges)]}


def analyze(manifest):
    # Reuse the existing same-origin snapshot validator and resource limits.
    if len(evidence.canonical(manifest)) > evidence.MAX_INPUT:
        raise ValueError('Manifest exceeds 8 MB canonical input limit')
    graph = discovery.analyze(manifest)
    budget = Budget()
    pages = {}
    findings = []
    groups = {'title': defaultdict(list), 'description': defaultdict(list)}
    for entry in manifest['pages']:
        address = discovery.url(entry['url'])
        source = entry.get('html')
        if not graph['pages'][address]['html_observed']:
            pages[address] = {'state': 'unknown'}
            continue
        parser = Metadata(budget)
        parser.feed(source)
        parser.close()
        data = inspect_blocks(parser.blocks, budget)
        levels = [n for n, _ in parser.headings]
        gaps = [{'position': i + 1, 'from': levels[i-1], 'to': level}
                for i, level in enumerate(levels) if i and level > levels[i-1] + 1]
        pages[address] = {'state': 'observed', 'html_sha256': graph['pages'][address]['sha256'],
                          'titles': parser.titles, 'descriptions': parser.descriptions,
                          'heading_levels': levels, 'heading_gaps': gaps,
                          'html_lang': parser.lang, 'jsonld': data}
        def finding(code, path, message):
            findings.append({'url': address, 'id': code, 'evidence_path': path, 'guidance': message})
        for field, values, code in [('title', parser.titles, 'SEM-001'), ('description', parser.descriptions, 'SEM-002')]:
            if len(values) != 1 or not normalize(values[0]):
                finding(code, 'titles' if field == 'title' else 'descriptions', 'Review missing, blank or multiple metadata values.')
            else:
                groups[field][normalize(values[0])].append(address)
        if levels.count(1) != 1:
            finding('SEM-003', 'heading_levels', 'Review H1 count; one H1 is a convention, not an indexing requirement.')
        if gaps:
            finding('SEM-004', 'heading_gaps', 'Review skipped heading levels for document structure.')
        if not parser.lang or not parser.lang.strip():
            finding('SEM-005', 'html_lang', 'Review the document language declaration.')
        if data['invalid_blocks']:
            finding('SEM-006', 'jsonld.invalid_blocks', 'Review JSON-LD syntax or top-level shape; not schema validation.')
    duplicates = {field: sorted(sorted(v) for v in values.values() if len(v) > 1)
                  for field, values in groups.items()}
    return {'schema': 'sirr-semantics/1', 'version': VERSION, 'root': graph['root'],
            'input_sha256': hashlib.sha256(evidence.canonical(manifest)).hexdigest(),
            'pages': dict(sorted(pages.items())), 'duplicate_metadata_groups': duplicates,
            'findings': sorted(findings, key=lambda f: (f['url'], f['id'])),
            'limitations': ['Offline approximate HTML parser; no JavaScript or CSS rendering.',
                            'Literal JSON-LD terms and explicit IDs only; no context expansion, identity resolution or schema validation.',
                            'No ranking, rich result, AI citation or accessibility compliance guarantees.',
                            'Unknown snapshots are excluded from duplicate metadata analysis.']}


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
        print('Semantics failed: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
