"""Evidence-linked remediation portfolio and executive brief for offline projects."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import html
import json
from pathlib import Path
import sys

import sirr_command as command
import sirr_correlation as correlation
import sirr_evidence as evidence

VERSION = '0.25.0'
PRIORITIES = ('high', 'review', 'unknown')
ACTIONS = {
    'broken_link': ('navigation', 'Inspect the captured 404/410 target and update or remove the affected link.'),
    'canonical_cycle': ('indexability', 'Review the canonical chain and choose consistent preferred destinations.'),
    'canonical_missing_or_ambiguous': ('indexability', 'Review whether an unambiguous canonical declaration is appropriate.'),
    'canonical_external': ('indexability', 'Confirm that the external canonical target is intentional.'),
    'canonical_unverified': ('indexability', 'Acquire authorized evidence for the canonical destination before deciding.'),
    'canonical_non_2xx': ('indexability', 'Review the captured non-success canonical destination.'),
    'duplicate_text': ('content', 'Review duplicate visible-text fingerprints; distinguish intentional variants.'),
    'duplicate_title': ('content', 'Review duplicate page titles in context.'),
    'duplicate_description': ('content', 'Review duplicate page descriptions in context.'),
    'title': ('content', 'Review the document title and its relevance to the page.'),
    'SEM-002': ('content', 'Review the page description and its usefulness.'),
    'SEM-003': ('structure', 'Review the heading structure; one H1 is a convention, not a ranking requirement.'),
    'headings': ('structure', 'Review heading hierarchy in context, including the rendered document.'),
    'language': ('accessibility', 'Confirm the correct primary document language.'),
    'jsonld_syntax': ('structured_data', 'Inspect the JSON-LD syntax and supported top-level shape.'),
    'A11Y-001': ('accessibility', 'Review image alternatives in context; decorative images may need empty alt text.'),
    'A11Y-005': ('accessibility', 'Review control names using the rendered accessibility tree and keyboard.'),
    'A11Y-006': ('accessibility', 'Review ARIA reference targets and accessible relationships.'),
    'A11Y-007': ('accessibility', 'Review duplicate identifiers and affected relationships.'),
    'A11Y-008': ('accessibility', 'Review keyboard focus order and positive tabindex.'),
    'A11Y-009': ('accessibility', 'Review link names and context in the rendered document.'),
    'A11Y-010': ('accessibility', 'Review the main landmark and document structure.'),
    'A11Y-011': ('accessibility', 'Review iframe titles and purpose.'),
}
MAX_HTML_TASKS = 100


def advice(topic):
    if topic in ACTIONS:
        return ACTIONS[topic]
    if topic.startswith('SCHEMA-'):
        return 'structured_data', 'Review the supplied vocabulary and supported JSON-LD profile; verify against the intended standard.'
    return 'other', 'Inspect the linked observations before choosing a remediation.'


def analyze(config_path):
    config, loaded, hashes = command.project(config_path)
    source = correlation.analyze(loaded.pop('snapshot'), **loaded)
    current, baseline = source['current'], source['baseline']
    comparable = baseline is not None and current['root'] == baseline['root'] and current['scope'] == baseline['scope']
    change_counts = defaultdict(Counter)
    for change in source['changes']:
        key = correlation.RELATED.get(change['rule'], change['rule'])
        if change['priority'] != 'unknown':
            change_counts[key]['added' if change['delta'] > 0 else 'removed'] += abs(change['delta'])
    topics = defaultdict(list)
    for i, group in enumerate(current['groups']):
        topics[group['topic']].append((i, group))
    tasks = []
    for topic, groups in topics.items():
        counts = Counter(o['priority'] for _, g in groups for o in g['observations'])
        priority = next(p for p in PRIORITIES if counts[p])
        category, action = advice(topic)
        tasks.append({'topic':topic, 'category':category, 'priority':priority, 'action':action,
                      'affected_pages':sorted({g['url'] for _,g in groups}),
                      'observation_counts':{p:counts[p] for p in PRIORITIES},
                      'count_changes':dict(added=change_counts[topic]['added'], removed=change_counts[topic]['removed']) if comparable else None,
                      'group_indices':[i for i,_ in groups]})
    tasks.sort(key=lambda t:(PRIORITIES.index(t['priority']), -((t['count_changes'] or {}).get('added',0)), -len(t['affected_pages']), t['topic']))
    for i,task in enumerate(tasks,1):
        task['order'] = i
    pages = defaultdict(Counter)
    for g in current['groups']:
        pages[g['url']][g['priority']] += 1
    unknown = set(current['unknown_pages'])
    coverage = {'snapshot_urls':len(current['scope']), 'html_observed_urls':len(current['scope'])-len(unknown),
                'html_unobserved_urls':sorted(unknown),'unknown_link_edges':current['unknown_link_edges'],
                'unknown_observations':sum(t['observation_counts']['unknown'] for t in tasks),
                'correlation_coverage_incomplete':current['coverage_incomplete'],
                'optional_inputs':{k:('supplied' if k in hashes else 'not_supplied') for k in ('baseline','vocabulary','rendered','performance','performance_baseline','policy')}}
    history = {'scope_comparable':comparable, 'coverage_limited':current['coverage_incomplete'] or (baseline is not None and baseline['coverage_incomplete']),
               'added_known_observation_counts':sum(x['added'] for x in change_counts.values()) if comparable else None,
               'removed_known_observation_counts':sum(x['removed'] for x in change_counts.values()) if comparable else None,
               'topics':{k:dict(added=v['added'],removed=v['removed']) for k,v in sorted(change_counts.items())} if comparable else None}
    return {'schema':'sirr-intelligence-pro/1','version':VERSION,'project':config['name'],'root':current['root'],
            'project_sha256':correlation.digest(config),'input_hashes':hashes,'correlation_sha256':correlation.digest(source),
            'gate':source['gate'],'checks':source['checks'],'coverage':coverage,'history':history,
            'page_profiles':[{'url':url,'html_observed':url not in unknown,'group_counts':{p:pages[url][p] for p in PRIORITIES}} for url in current['scope']],
            'remediation_tasks':tasks,'performance_checks':source['performance']['checks'] if source['performance'] else [],
            'render_summary':source['render_comparison']['summary'] if source['render_comparison'] else None,
            'evidence':source,
            'limitations':['Priority is inherited from correlation heuristics, then sorted by added known count and affected page count; not measured business impact.',
                           'One task per topic is a review queue, not a shared root cause or an automatic fix. Group indices are zero-based into evidence.current.groups.',
                           'Count changes do not prove that individual defects were introduced or fixed. Unknown coverage limits comparisons.',
                           'Optional inputs may be absent; no observations does not imply a healthy site. No ranking, compliance, live collection or authenticated provenance claim.']}


def executive(report):
    esc = lambda value: html.escape(str(value),quote=True)
    cov = report['coverage']
    tasks = report['remediation_tasks']
    rows = ''.join('<tr><td>'+str(t['order'])+'</td><td>'+esc(t['priority'])+'</td><td>'+esc(t['topic'])+'</td><td>'+str(len(t['affected_pages']))+'</td><td>'+esc(t['action'])+'</td></tr>' for t in tasks[:MAX_HTML_TASKS])
    checks = ''.join('<li>'+esc(c['name'])+': '+esc(c['state'])+'</li>' for c in report['checks'])
    optional = ''.join('<li>'+esc(k)+': '+esc(v)+'</li>' for k,v in cov['optional_inputs'].items())
    perf = ''.join('<li>'+esc(c['metric'])+' / '+esc(c['kind'])+': '+esc(c['state'])+' (observed '+esc(c['observed'])+', limit '+esc(c['limit'])+' '+esc(c['unit'])+')</li>' for c in report['performance_checks'])
    limits = ''.join('<li>'+esc(v)+'</li>' for v in report['limitations'])
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
            '<meta name="viewport" content="width=device-width,initial-scale=1"><title>SIRR Intelligence Pro</title><style>body{font:16px system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;background:#111820;color:#e2e8f0}h1,h2{color:#fff}table{border-collapse:collapse;width:100%;overflow-wrap:anywhere}td,th{padding:.65rem;border-bottom:1px solid #52606d;text-align:left}code{overflow-wrap:anywhere}</style></head><body>'
            '<h1>SIRR Intelligence Pro — '+esc(report['project'])+'</h1><p>'+esc(report['root'])+'</p><h2>Quality gate: '+esc(report['gate'])+'</h2><ul>'+checks+'</ul>'
            '<h2>Coverage</h2><p>HTML observed: '+str(cov['html_observed_urls'])+' / '+str(cov['snapshot_urls'])+' supplied URLs; unknown link edges: '+str(cov['unknown_link_edges'])+'; unknown observations: '+str(cov['unknown_observations'])+'. Correlation coverage incomplete: '+esc(cov['correlation_coverage_incomplete'])+'.</p><ul>'+optional+'</ul>'
            '<h2>Remediation portfolio ('+str(len(tasks))+' topics; first '+str(MAX_HTML_TASKS)+')</h2><table><thead><tr><th>Order</th><th>Priority</th><th>Topic</th><th>Pages</th><th>Review action</th></tr></thead><tbody>'+rows+'</tbody></table>'
            '<h2>Count history</h2><p>'+esc(report['history'])+'</p><h2>Performance budgets</h2><ul>'+perf+'</ul><h2>Limitations</h2><ul>'+limits+'</ul><p>Full evidence, affected URLs and report fingerprint are in the JSON output. Review sensitive evidence before sharing.</p></body></html>')


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('project',type=Path)
    p.add_argument('--version',action='version',version=VERSION)
    p.add_argument('--format',choices=('json','html'),default='json')
    p.add_argument('--output',type=Path,required=True)
    a = p.parse_args(argv)
    try:
        if a.output.exists() or a.output.is_symlink():
            raise ValueError('Output already exists')
        report = analyze(a.project)
        payload = (evidence.canonical(report)+b'\n') if a.format=='json' else executive(report).encode('utf-8')
        if len(payload)>command.MAX_REPORT:
            raise ValueError('Intelligence report exceeds output budget')
        with a.output.open('xb') as stream:
            stream.write(payload)
        return {'fail':1,'unknown':3}.get(report['gate'],0)
    except (OSError,ValueError,TypeError,KeyError,RecursionError,OverflowError) as exc:
        print('Intelligence analysis failed: '+str(exc),file=sys.stderr)
        return 2


if __name__=='__main__':
    raise SystemExit(main())
