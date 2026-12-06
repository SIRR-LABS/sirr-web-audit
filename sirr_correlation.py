"""Unify bounded offline website analyses and explicitly scoped regression gates."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import sys

import sirr_accessibility as a
import sirr_discovery as d
import sirr_evidence as e
import sirr_performance as p
import sirr_render as r
import sirr_schema as s
import sirr_semantics as m

VERSION = '0.19.0'
# Group related observations, without asserting that they describe the same defect.
RELATED = {'SEM-001':'title','A11Y-003':'title','SEM-004':'headings',
           'A11Y-004':'headings','SEM-005':'language','A11Y-002':'language',
           'SEM-006':'jsonld_syntax','SCHEMA-001':'jsonld_syntax'}
MAX_FINDINGS = 50000


def digest(value):
    return hashlib.sha256(e.canonical(value)).hexdigest()


def collect(snapshot, vocabulary=None):
    if len(e.canonical(snapshot)) > e.MAX_INPUT:
        raise ValueError('Snapshot exceeds input budget')
    graph = d.analyze(snapshot)
    root, fingerprint = graph['root'], digest(snapshot)
    modules = {'discovery':graph,'semantics':m.analyze(snapshot),'accessibility':a.analyze(snapshot)}
    if vocabulary is not None:
        modules['schema'] = s.analyze(snapshot,vocabulary)
    scope = set(graph['pages'])
    for name, report in modules.items():
        if report['root'] != root or report['input_sha256'] != fingerprint or set(report['pages']) != scope:
            raise ValueError('Inconsistent module evidence: '+name)
    unknown = sorted(url for url,row in graph['pages'].items() if not row['html_observed'])
    groups = defaultdict(list)
    counters = Counter()
    total = 0
    def add(module, code, url, detail, priority='review', target=None):
        nonlocal total
        key = (url, RELATED.get(code,code))
        if total >= MAX_FINDINGS:
            raise ValueError('Correlation finding budget exceeded')
        total += 1
        counters[(url,module,code,target or '',priority)] += 1
        groups[key].append({'module':module,'rule':code,'priority':priority,'detail':detail})
    for edge in graph['edges']:
        if edge['state'] == 'broken':
            add('discovery','broken_link',edge['from'],edge,'high',edge['to'])
    for item in graph['canonical_findings']:
        add('discovery',item['kind'],item['url'],item,target=item.get('target'))
    for cycle in graph['canonical_cycles']:
        for url in cycle:
            add('discovery','canonical_cycle',url,cycle,'high')
    for field, lists in modules['semantics']['duplicate_metadata_groups'].items():
        for members in lists:
            for url in members:
                add('semantics','duplicate_'+field,url,members)
    for members in graph['duplicate_text_groups']:
        for url in members:
            add('discovery','duplicate_text',url,members)
    for item in modules['semantics']['findings']:
        add('semantics',item['id'],item['url'],item)
    for url,row in modules['accessibility']['pages'].items():
        for item in row['findings'] or []:
            add('accessibility',item['id'],url,item)
    for item in modules.get('schema',{}).get('findings',[]):
        priority = 'unknown' if item['severity']=='unknown' else 'high' if item['severity']=='error' else 'review'
        add('schema',item['id'],item['url'],item,priority)
    results = [{'url':url,'topic':topic,'priority':min((x['priority'] for x in obs),key=('high','review','unknown').index),
                'observations':obs} for (url,topic),obs in sorted(groups.items())]
    results.sort(key=lambda x:(('high','review','unknown').index(x['priority']),x['url'],x['topic']))
    incomplete = bool(unknown or graph['link_states']['unknown'] or any(k[-1]=='unknown' for k in counters))
    report = {'root':root,'input_sha256':fingerprint,'scope':sorted(scope),'unknown_pages':unknown,
              'unknown_link_edges':graph['link_states']['unknown'],'coverage_incomplete':incomplete,
              'module_reports':{name:{'version':value['version'],'sha256':digest(value)} for name,value in modules.items()},
              'groups':results,'observation_count':sum(counters.values()),'group_count':len(results)}
    return report,counters


def analyze(snapshot, *, baseline=None, vocabulary=None, rendered=None, performance=None, policy=None, performance_baseline=None):
    now, counts = collect(snapshot,vocabulary)
    checks, changes = [], []
    before = None
    if baseline is not None:
        before, old = collect(baseline,vocabulary)
        if now['root'] != before['root'] or now['scope'] != before['scope']:
            state = 'unknown'
        else:
            for key in sorted(counts.keys() | old.keys()):
                delta = counts[key]-old[key]
                if delta:
                    url,module,rule,target,priority = key
                    changes.append({'url':url,'module':module,'rule':rule,'target':target or None,'priority':priority,'delta':delta})
            state = 'fail' if any(x['delta']>0 and x['priority']!='unknown' for x in changes) else 'unknown' if now['coverage_incomplete'] or before['coverage_incomplete'] else 'pass'
        checks.append({'name':'snapshot_regression','state':state})
    comparison = None
    if rendered is not None:
        comparison = r.compare(snapshot,rendered)
        if sorted(d.analyze(rendered)['pages']) != now['scope']:
            raise ValueError('Rendered scope differs from raw snapshot')
    perf = None
    if performance is not None or policy is not None or performance_baseline is not None:
        if performance is None or policy is None:
            raise ValueError('Performance input and policy must be supplied together')
        perf = p.analyze(performance,policy,performance_baseline)
        if perf['current']['root'] != now['root']:
            raise ValueError('Performance root differs from snapshot')
        checks.append({'name':'performance_policy','state':perf['gate']})
    states = {x['state'] for x in checks}
    gate = 'fail' if 'fail' in states else 'unknown' if 'unknown' in states else 'pass' if checks else 'not_requested'
    return {'schema':'sirr-correlation/1','version':VERSION,'current':now,'baseline':before,
            'vocabulary_sha256':digest(vocabulary) if vocabulary is not None else None,
            'render_comparison':comparison,'performance':perf,'changes':changes,'checks':checks,'gate':gate,
            'limitations':['Grouped review cues are not proven shared root causes; priority is a local heuristic.',
                           'Regression checks cover selected normalized observation counts only; equal counts can hide replaced issues.',
                           'Rendering comparison is informational, not a gate; performance shares a root label but is independently supplied evidence.',
                           'No live collection, full compliance, ranking or authenticated provenance claims.']}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot',type=Path)
    for key in ('baseline','vocabulary','rendered','performance','policy','performance-baseline','output'):
        parser.add_argument('--'+key,type=Path)
    parser.add_argument('--version',action='version',version=VERSION)
    args=parser.parse_args(argv)
    try:
        kwargs={key:e.read_json(getattr(args,key)) for key in ('baseline','vocabulary','rendered','performance','policy','performance_baseline') if getattr(args,key) is not None}
        report=analyze(e.read_json(args.snapshot),**kwargs)
        payload=json.dumps(report,indent=2,ensure_ascii=True,allow_nan=False)+'\n'
        if args.output:
            with args.output.open('x',encoding='utf-8') as out: out.write(payload)
        else: print(payload,end='')
        return {'fail':1,'unknown':3}.get(report['gate'],0)
    except (OSError,ValueError,TypeError,RecursionError,OverflowError) as exc:
        print('Correlation failed: '+str(exc),file=sys.stderr); return 2


if __name__=='__main__':
    raise SystemExit(main())
