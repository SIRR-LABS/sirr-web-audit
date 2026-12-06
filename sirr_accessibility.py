"""Bounded offline accessibility observations and count-based regression gates."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from html.parser import HTMLParser
import json
from pathlib import Path
import sys

import sirr_discovery as d
import sirr_evidence as e

VERSION = '0.18.0'
MAX_ELEMENTS = 20000
MAX_DEPTH = 128
VOID = set('area base br col embed hr img input link meta param source track wbr'.split())
SKIP = {'script', 'style', 'template', 'noscript'}
RULES = {
    'A11Y-001': ('1.1.1', 'Review image without an alt attribute or explicit naming cue.'),
    'A11Y-002': ('3.1.1', 'Review missing or blank document language declaration.'),
    'A11Y-003': ('2.4.2', 'Review missing or blank page title.'),
    'A11Y-004': ('1.3.1', 'Review skipped heading levels.'),
    'A11Y-005': ('4.1.2', 'Review control without an observed naming cue.'),
    'A11Y-006': ('4.1.2', 'Review unresolved or ambiguous ARIA ID reference.'),
    'A11Y-007': ('1.3.1', 'Review duplicate ID and possible relationship ambiguity.'),
    'A11Y-008': ('2.4.3', 'Review positive tabindex and keyboard focus order.'),
    'A11Y-009': ('2.4.4', 'Review link without an observed naming cue.'),
    'A11Y-010': ('1.3.1', 'Review missing main landmark in the parsed snapshot.'),
    'A11Y-011': ('4.1.2', 'Review iframe without an observed title.'),
}


class Parser(HTMLParser):
    def __init__(self, budget):
        super().__init__(convert_charrefs=True)
        self.nodes, self.stack, self.budget = [], [], budget

    def handle_starttag(self, tag, attrs):
        if self.stack and self.stack[-1]['skip']:
            skip = True
        else:
            skip = tag in SKIP
        self.budget[0] += 1
        if self.budget[0] > MAX_ELEMENTS or len(self.stack) >= MAX_DEPTH:
            raise ValueError('Accessibility parser budget exceeded')
        a = {k: v or '' for k, v in attrs}
        parent = self.stack[-1] if self.stack else None
        hidden = bool(parent and parent['hidden']) or 'hidden' in a or a.get('aria-hidden','').lower() == 'true'
        node = {'tag':tag, 'attrs':a, 'parent':parent, 'hidden':hidden, 'skip':skip,
                'text':False, 'line':self.getpos()[0], 'column':self.getpos()[1] + 1}
        if not skip:
            self.nodes.append(node)
            if tag == 'img' and a.get('alt','').strip() and not hidden:
                self.handle_data(a['alt'])
        if tag not in VOID:
            self.stack.append(node)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        for i in range(len(self.stack)-1, -1, -1):
            if self.stack[i]['tag'] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if data.strip() and self.stack and not self.stack[-1]['skip'] and not self.stack[-1]['hidden']:
            for node in self.stack:
                node['text'] = True


def inspect(source, budget):
    parser = Parser(budget)
    parser.feed(source); parser.close()
    nodes = parser.nodes
    ids, labels, findings = defaultdict(list), set(), []
    for n in nodes:
        a = n['attrs']
        if a.get('id'):
            ids[a['id']].append(n)
        if n['tag'] == 'label' and n['text'] and a.get('for'):
            labels.add(a['for'])
    def report(rule, n=None):
        criterion, guidance = RULES[rule]
        findings.append({'id':rule,'wcag_related':criterion,'guidance':guidance,
                         'line':n['line'] if n else None,'column':n['column'] if n else None,
                         'tag':n['tag'] if n else None})
    def named(n):
        a = n['attrs']
        return bool(a.get('aria-label','').strip() or a.get('title','').strip() or
                    (a.get('aria-labelledby','').split() and all(len(ids[x]) == 1 for x in a['aria-labelledby'].split())))
    def labeled(n):
        a = n['attrs']
        if named(n) or (a.get('id') in labels and len(ids[a['id']]) == 1):
            return True
        parent = n['parent']
        while parent:
            if parent['tag'] == 'label' and parent['text'] and not parent['attrs'].get('for'):
                return True
            parent = parent['parent']
        return False
    if not any(n['tag']=='html' and n['attrs'].get('lang','').strip() for n in nodes):
        report('A11Y-002')
    if not any(n['tag']=='title' and n['text'] for n in nodes):
        report('A11Y-003')
    if not any(not n['hidden'] and (n['tag']=='main' or n['attrs'].get('role')=='main') for n in nodes):
        report('A11Y-010')
    previous = None
    for n in nodes:
        tag, a = n['tag'], n['attrs']
        if a.get('id') and len(ids[a['id']]) > 1:
            report('A11Y-007', n)
        if n['hidden']:
            continue
        if tag == 'img' and 'alt' not in a and not named(n) and a.get('role') not in ('none','presentation'):
            report('A11Y-001', n)
        if tag in ('h1','h2','h3','h4','h5','h6'):
            level = int(tag[1])
            if previous is not None and level > previous + 1:
                report('A11Y-004', n)
            previous = level
        kind = a.get('type','').lower()
        if tag in ('input','select','textarea','button') and not (tag=='input' and kind in ('hidden','submit','reset')):
            cue = (tag=='button' and n['text']) or (tag=='input' and kind=='button' and a.get('value','').strip()) or (tag=='input' and kind=='image' and a.get('alt','').strip())
            if not cue and not labeled(n):
                report('A11Y-005', n)
        if tag=='a' and 'href' in a and not n['text'] and not named(n):
            report('A11Y-009', n)
        for attr in ('aria-labelledby','aria-describedby','aria-controls','aria-owns'):
            if attr in a and (not a[attr].split() or any(len(ids[x]) != 1 for x in a[attr].split())):
                report('A11Y-006', n)
                break
        try:
            if int(a.get('tabindex','0')) > 0:
                report('A11Y-008', n)
        except ValueError:
            pass
        if tag=='iframe' and not a.get('title','').strip():
            report('A11Y-011', n)
    return findings


def analyze(manifest):
    if len(e.canonical(manifest)) > e.MAX_INPUT:
        raise ValueError('Manifest exceeds input limit')
    graph = d.analyze(manifest)
    pages, budget = {}, [0]
    for entry in manifest['pages']:
        url = d.url(entry['url'])
        row = graph['pages'][url]
        if not row['html_observed']:
            pages[url] = {'state':'unknown','findings':None}
        else:
            findings = inspect(entry['html'],budget)
            counts = Counter(f['id'] for f in findings)
            pages[url] = {'state':'observed','html_sha256':row['sha256'],'findings':findings,
                          'counts':dict(sorted(counts.items()))}
    return {'schema':'sirr-accessibility/1','version':VERSION,'root':graph['root'],
            'input_sha256':graph['input_sha256'],'pages':dict(sorted(pages.items())),
            'observed_elements':budget[0],
            'limitations':['Approximate static HTML parser, not a browser accessibility tree or accessible-name algorithm.',
                           'All findings are review cues, not proven WCAG failures; absence is not conformance.',
                           'No computed CSS, contrast, keyboard interaction, screen reader or manual evaluation.',
                           'Count changes can hide replaced issues; review individual observations.']}


def compare(current, baseline):
    now, before = analyze(current), analyze(baseline)
    if now['root'] != before['root'] or now['pages'].keys() != before['pages'].keys():
        return {'gate':'unknown','reason':'snapshot_scope_mismatch','current':now,'baseline':before,'changes':[]}
    changes, unknown = [], False
    for url, a in now['pages'].items():
        b = before['pages'][url]
        if a['state'] != 'observed' or b['state'] != 'observed':
            unknown = True
            continue
        for rule in RULES:
            old, new = b['counts'].get(rule,0), a['counts'].get(rule,0)
            if old != new:
                changes.append({'url':url,'id':rule,'before':old,'after':new,'delta':new-old})
    gate = 'fail' if any(c['delta']>0 for c in changes) else 'unknown' if unknown else 'pass'
    return {'gate':gate,'reason':'count_comparison_only','current':now,'baseline':before,'changes':changes}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('current',type=Path); p.add_argument('--baseline',type=Path); p.add_argument('--output',type=Path)
    p.add_argument('--version',action='version',version=VERSION)
    a=p.parse_args(argv)
    try:
        current=e.read_json(a.current)
        result=compare(current,e.read_json(a.baseline)) if a.baseline else analyze(current)
        payload=json.dumps(result,indent=2,ensure_ascii=True,allow_nan=False)+'\n'
        if a.output:
            with a.output.open('x',encoding='utf-8') as out: out.write(payload)
        else: print(payload,end='')
        return {'fail':1,'unknown':3}.get(result.get('gate'),0)
    except (OSError,ValueError,TypeError,RecursionError) as exc:
        print('Accessibility analysis failed: '+str(exc),file=sys.stderr); return 2


if __name__=='__main__':
    raise SystemExit(main())
