"""Offline performance observations, repeat-run summaries and regression gates."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import statistics
import sys

import sirr_discovery as d
import sirr_evidence as e

VERSION = '0.17.0'
UNITS = {'ttfb_ms':'ms','fcp_ms':'ms','lcp_ms':'ms','inp_ms':'ms','cls':'score',
         'load_ms':'ms','fixture_script_ms':'ms','dom_nodes':'count',
         'resource_entries':'count','observed_transfer_bytes':'bytes','slowest_resource_ms':'ms'}
DERIVED = {'resource_entries','observed_transfer_bytes','slowest_resource_ms'}
PROFILE = {'browser','environment','scenario','mode','viewport','cache','method'}
MAX_RUNS = 30
MAX_RESOURCES = 2000
MAX_VALUE = 10**12


def bounded(data):
    if not isinstance(data, dict) or len(e.canonical(data)) > e.MAX_INPUT:
        raise ValueError('Invalid or oversized JSON object')


def number(value, integer=False):
    if type(value) not in (int,float) or not 0 <= value <= MAX_VALUE or not math.isfinite(value):
        raise ValueError('Invalid nonnegative numeric observation')
    if integer and type(value) is not int:
        raise ValueError('Count or byte observation must be an integer')
    return value


def label(value):
    return isinstance(value,str) and 0 < len(value.strip()) <= 256 and len(value) <= 256


def summarize(data):
    bounded(data)
    if data.get('schema') != 'sirr-performance-input/1':
        raise ValueError('Expected sirr-performance-input/1')
    root, profile, runs = d.url(data.get('root')), data.get('profile'), data.get('runs')
    if not root or not isinstance(profile,dict) or set(profile) != PROFILE or not all(label(v) for v in profile.values()):
        raise ValueError('Expected URL and complete comparable capture profile')
    if not isinstance(runs,list) or not 1 <= len(runs) <= MAX_RUNS:
        raise ValueError('Invalid run count')
    observations = {key:[] for key in UNITS}
    ids, detail = set(), []
    resource_count = 0
    for run in runs:
        if not isinstance(run,dict) or not label(run.get('id')) or run['id'] in ids:
            raise ValueError('Invalid or duplicate run ID')
        ids.add(run['id'])
        metrics = run.get('metrics')
        if not isinstance(metrics,dict) or set(metrics) - (UNITS.keys() - DERIVED):
            raise ValueError('Unsupported metric')
        values = {k:number(v,UNITS[k]=='count') for k,v in metrics.items() if v is not None}
        resources = run.get('resources')
        if resources is not None:
            if not isinstance(resources,list):
                raise ValueError('Expected resource observations or null')
            resource_count += len(resources)
            if resource_count > MAX_RESOURCES:
                raise ValueError('Resource observation budget exceeded')
            durations, sizes = [], []
            for item in resources:
                if not isinstance(item,dict) or set(item) != {'duration_ms','transfer_bytes'}:
                    raise ValueError('Invalid resource observation')
                durations.append(number(item['duration_ms']) if item['duration_ms'] is not None else None)
                sizes.append(number(item['transfer_bytes'],True) if item['transfer_bytes'] is not None else None)
            values['resource_entries'] = len(resources)
            if all(v is not None for v in sizes):
                values['observed_transfer_bytes'] = number(sum(sizes),True)
            if durations and all(v is not None for v in durations):
                values['slowest_resource_ms'] = max(durations)
        for key,value in values.items():
            observations[key].append(value)
        detail.append({'id':run['id'],'observations':values})
    metrics = {}
    for key,values in observations.items():
        metrics[key] = {'unit':UNITS[key],'observed_runs':len(values),'total_runs':len(runs),
                        'median':statistics.median(values) if values else None,
                        'min':min(values) if values else None,'max':max(values) if values else None}
    return {'root':root,'profile':profile,'run_count':len(runs),'metrics':metrics,'runs':detail,
            'input_sha256':hashlib.sha256(e.canonical(data)).hexdigest()}


def analyze(current, policy, baseline=None):
    bounded(policy)
    if policy.get('schema') != 'sirr-performance-policy/1':
        raise ValueError('Expected sirr-performance-policy/1')
    minimum, limits, deltas = policy.get('min_runs',3), policy.get('maximum',{}), policy.get('max_increase',{})
    if type(minimum) is not int or not 1 <= minimum <= MAX_RUNS:
        raise ValueError('Invalid minimum run count')
    for rules in (limits,deltas):
        if not isinstance(rules,dict) or set(rules) - UNITS.keys():
            raise ValueError('Invalid policy metric')
        for value in rules.values():
            number(value)
    if not limits and not deltas:
        raise ValueError('At least one performance budget required')
    now = summarize(current)
    before = summarize(baseline) if baseline is not None else None
    comparable = before is not None and now['root']==before['root'] and now['profile']==before['profile']
    def usable(summary,key):
        m = summary['metrics'][key]
        return m['observed_runs'] == m['total_runs'] and m['total_runs'] >= minimum
    checks = []
    for kind,rules in (('maximum',limits),('max_increase',deltas)):
        for key,limit in sorted(rules.items()):
            observed = None
            if usable(now,key):
                if kind == 'maximum':
                    observed = now['metrics'][key]['median']
                elif comparable and usable(before,key):
                    observed = now['metrics'][key]['median'] - before['metrics'][key]['median']
            state = 'unknown' if observed is None else 'pass' if observed <= limit else 'fail'
            checks.append({'metric':key,'kind':kind,'unit':UNITS[key],'limit':limit,'observed':observed,'state':state})
    gate = 'fail' if any(c['state']=='fail' for c in checks) else 'unknown' if any(c['state']=='unknown' for c in checks) else 'pass'
    return {'schema':'sirr-performance/1','version':VERSION,'current':now,'baseline':before,
            'comparable_profile':comparable,'policy_sha256':hashlib.sha256(e.canonical(policy)).hexdigest(),
            'checks':checks,'gate':gate,
            'limitations':['Caller-supplied laboratory observations; no network or browser execution by this analyzer.',
                           'Matching profile labels do not prove equivalent hardware, load or capture conditions.',
                           'Resource metrics cover supplied entries only; zero transfer bytes can reflect cache or unavailable cross-origin data.',
                           'FCP/LCP/CLS/INP are supplied observations, not computed or independently verified; no field Core Web Vitals or ranking claim.',
                           'Median budgets and absolute median changes are operator policies, not statistical significance tests.']}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('current',type=Path); p.add_argument('--policy',type=Path,required=True)
    p.add_argument('--baseline',type=Path); p.add_argument('--output',type=Path)
    p.add_argument('--version',action='version',version=VERSION)
    a=p.parse_args(argv)
    try:
        report=analyze(e.read_json(a.current),e.read_json(a.policy),e.read_json(a.baseline) if a.baseline else None)
        payload=json.dumps(report,indent=2,ensure_ascii=True,allow_nan=False)+'\n'
        if a.output:
            with a.output.open('x',encoding='utf-8') as out: out.write(payload)
        else: print(payload,end='')
        return 0 if report['gate']=='pass' else 1 if report['gate']=='fail' else 3
    except (OSError,ValueError,TypeError,RecursionError,OverflowError) as exc:
        print('Performance analysis failed: '+str(exc),file=sys.stderr); return 2


if __name__=='__main__':
    raise SystemExit(main())
