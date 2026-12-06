"""Compare raw and rendered HTML snapshots without executing target code."""
from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path
import sys

import sirr_discovery as discovery
import sirr_evidence as evidence
import sirr_semantics as semantics

VERSION = '0.12.0'


def observations(manifest):
    graph = discovery.analyze(manifest)
    semantic = semantics.analyze(manifest)
    links = defaultdict(set)
    for edge in graph['edges']:
        links[edge['from']].add(edge['to'])
    result = {}
    for entry in manifest['pages']:
        address = discovery.url(entry['url'])
        page = graph['pages'][address]
        row = {'status': page['status'], 'observed': page['html_observed']}
        if row['observed']:
            p = discovery.Page()
            p.feed(entry['html'])
            p.close()
            s = semantic['pages'][address]
            row.update(html_sha256=page['sha256'], text_sha256=page['text_sha256'],
                       titles=s['titles'], descriptions=s['descriptions'],
                       heading_levels=s['heading_levels'], html_lang=s['html_lang'],
                       canonical_references=p.canonicals, canonical=page['canonical'],
                       base_reference=p.base, jsonld=s['jsonld'],
                       internal_links=sorted(links[address]))
        result[address] = row
    return graph, result


def compare(raw, rendered):
    """Compare two bounded, caller-supplied manifests for the same root."""
    if (not isinstance(raw, dict) or not isinstance(rendered, dict)
            or len(evidence.canonical(raw)) > evidence.MAX_INPUT
            or len(evidence.canonical(rendered)) > evidence.MAX_INPUT):
        raise ValueError('Invalid or oversized input manifest')
    left, a = observations(raw)
    right, b = observations(rendered)
    if left['root'] != right['root']:
        raise ValueError('Raw and rendered roots must match')
    pages = {}
    totals = {'changed': 0, 'unchanged': 0, 'unknown': 0}
    for address in sorted(a.keys() | b.keys()):
        x, y = a.get(address), b.get(address)
        row = {'raw': x, 'rendered': y, 'changes': [], 'links_added': [], 'links_removed': []}
        if not x or not y or not x['observed'] or not y['observed']:
            row['state'] = 'unknown'
        else:
            for key in sorted(x.keys() - {'observed', 'internal_links'}):
                if x[key] != y[key]:
                    row['changes'].append(key)
            row['links_added'] = sorted(set(y['internal_links']) - set(x['internal_links']))
            row['links_removed'] = sorted(set(x['internal_links']) - set(y['internal_links']))
            if row['links_added'] or row['links_removed']:
                row['changes'].append('internal_links')
            row['state'] = 'changed' if row['changes'] else 'unchanged'
        totals[row['state']] += 1
        pages[address] = row
    return {'schema': 'sirr-render/1', 'version': VERSION, 'root': left['root'],
            'raw_input_sha256': left['input_sha256'], 'rendered_input_sha256': right['input_sha256'],
            'summary': totals, 'pages': pages,
            'limitations': ['Caller-supplied snapshots; this tool does not launch a browser or execute scripts.',
                            'Differences may arise from serialization, timing, personalization or other capture conditions; they do not prove JavaScript causation.',
                            'HTML text fingerprints are approximate and not computed browser visibility.',
                            'JSON-LD comparison covers literal extracted observations, not all property values or complete schema validation.',
                            'Only supported same-origin links are compared; missing or unsuccessful captures remain unknown.',
                            'Fingerprints do not authenticate provenance or establish indexing or AI visibility.']}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw', type=Path)
    parser.add_argument('rendered', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--version', action='version', version=VERSION)
    args = parser.parse_args(argv)
    try:
        report = compare(evidence.read_json(args.raw), evidence.read_json(args.rendered))
        payload = json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False) + '\n'
        if args.output:
            with args.output.open('x', encoding='utf-8') as out:
                out.write(payload)
        else:
            print(payload, end='')
        return 0
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        print('Render comparison failed: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
