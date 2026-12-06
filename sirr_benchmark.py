"""Repeatable bounded offline synthetic benchmarks; never issue network requests."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import platform
import sqlite3
import statistics
import sys
import tempfile
import time
import tracemalloc

import sirr_correlation as correlation
import sirr_discovery as discovery
import sirr_evidence as evidence
import sirr_frontier as frontier

VERSION = '0.23.0'
ROOT = 'https://example.com/'
LIMITS = {'frontier': frontier.CAPACITY, 'correlation': discovery.MAX_PAGES}


def settings(workload, size, workers, repeats):
    if workload not in LIMITS:
        raise ValueError('Unknown workload')
    frontier.integer(size, 1, LIMITS[workload])
    frontier.integer(workers, 1, 8 if workload == 'frontier' else 1)
    frontier.integer(repeats, 1, 5)
    return dict(workload=workload, size=size, workers=workers, repeats=repeats)


def queue_trial(size, workers):
    urls = [ROOT] + [ROOT+'p/'+str(i) for i in range(1, size)]
    with tempfile.TemporaryDirectory(prefix='sirr-benchmark-') as tmp:
        db = Path(tmp)/'queue.db'
        start = time.perf_counter()
        frontier.initialize(db, ROOT, size)
        for i in range(1, size, 998):
            batch = urls[i:i+998]
            if frontier.enqueue(db, batch+[ROOT,batch[0]])['added'] != len(batch):
                raise ValueError('Unexpected enqueue count')
        inserted = time.perf_counter()-start
        start = time.perf_counter()
        def worker():
            claimed = []
            while True:
                batch = frontier.claim(db, 1000, 3600)['urls']
                if not batch:
                    return claimed
                claimed.extend(batch)
                if len(claimed) > size:
                    raise ValueError('Claim budget exceeded')
        with ThreadPoolExecutor(max_workers=workers) as pool:
            claimed = [u for batch in pool.map(lambda _: worker(), range(workers)) for u in batch]
        allocated = time.perf_counter()-start
        state = frontier.status(db)
        if len(claimed) != size or set(claimed) != set(urls) or state['counts'] != dict(pending=0, leased=size, done=0, failed=0):
            raise ValueError('Queue membership or state invariant failed')
        return {'units':size,'unique_claims':len(set(claimed)),'duplicates':len(claimed)-len(set(claimed)),
                'dataset_sha256':correlation.digest(urls)}, {'enqueue_seconds':inserted,'claim_seconds':allocated,'database_bytes':db.stat().st_size}


def correlation_trial(size, workers):
    urls = [ROOT]+[ROOT+'p/'+str(i) for i in range(1,size)]
    pages = []
    for i,url in enumerate(urls):
        link = '<a href="'+urls[i+1]+'">Next</a>' if i+1<size else ''
        html = f'<html lang="en"><title>Page {i}</title><meta name="description" content="Description {i}"><link rel="canonical" href="{url}"><main><h1>Page {i}</h1>{link}</main></html>'
        pages.append({'url':url,'status':200,'html':html})
    snapshot = {'schema':'sirr-discovery-input/1','root':ROOT,'pages':pages}
    report = correlation.analyze(snapshot)
    current = report['current']
    if current['scope'] != sorted(urls) or current['coverage_incomplete'] or current['observation_count'] != 0:
        raise ValueError('Synthetic correlation invariant failed')
    return {'units':size,'dataset_sha256':correlation.digest(snapshot),'report_sha256':correlation.digest(report),'observations':0}, {}


def profile():
    return {'python':platform.python_version(),'system':platform.system(),'machine':platform.machine(),
            'processor':platform.processor(),'logical_cpus':os.cpu_count(),'sqlite':sqlite3.sqlite_version}


def run(workload, size, workers=1, repeats=3, trace_memory=False):
    config = settings(workload,size,workers,repeats)
    if type(trace_memory) is not bool or tracemalloc.is_tracing():
        raise ValueError('Invalid memory profiling state')
    trial = queue_trial if workload=='frontier' else correlation_trial
    measurements, result = [], None
    for _ in range(repeats):
        wall, cpu = time.perf_counter(), time.process_time()
        observed, details = trial(size,workers)
        row = {'wall_seconds':time.perf_counter()-wall,'process_cpu_seconds':time.process_time()-cpu,**details}
        if result is not None and observed != result:
            raise ValueError('Nonrepeatable workload result')
        result = observed
        measurements.append(row)
    peak = None
    if trace_memory:
        tracemalloc.start()
        try:
            observed, _ = trial(size,workers)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        if observed != result:
            raise ValueError('Memory trial result differs')
    return {'schema':'sirr-benchmark/1','version':VERSION,'config':config,'profile':profile(),'result':result,
            'measurements':measurements,'median_wall_seconds':statistics.median(m['wall_seconds'] for m in measurements),
            'median_cpu_seconds':statistics.median(m['process_cpu_seconds'] for m in measurements),'traced_python_peak_bytes':peak,
            'limitations':['Synthetic offline workloads only; queue claims are not fetches or settlements.',
                           'Wall/CPU time includes fixture preparation and correctness checks; memory is a separate traced trial, not total process RSS.',
                           'Profile labels do not establish identical hardware, filesystem or load. No competitor comparison.']}


def compare(current, baseline, maximum):
    if type(maximum) not in (int,float) or not 0 <= maximum <= 1000:
        raise ValueError('Invalid maximum percentage increase')
    def median(report):
        if not isinstance(report,dict) or report.get('schema') != 'sirr-benchmark/1':
            raise ValueError('Unsupported benchmark report')
        cfg = report['config']
        if cfg != settings(**cfg) or not isinstance(report['profile'],dict) or not isinstance(report['result'],dict):
            raise ValueError('Invalid report configuration')
        rows = report['measurements']
        if not isinstance(rows,list) or len(rows) != cfg['repeats']:
            raise ValueError('Incomplete measurements')
        values = [x['wall_seconds'] for x in rows]
        if any(type(v) not in (int,float) or not 0 < v <= 86400 or not math.isfinite(v) for v in values):
            raise ValueError('Invalid elapsed time')
        return statistics.median(values)
    now, old = median(current), median(baseline)
    comparable = all(current[k]==baseline[k] for k in ('config','profile','result')) and current['config']['repeats']>=3
    delta = (now/old-1)*100 if comparable else None
    if delta is not None and not math.isfinite(delta):
        raise ValueError('Elapsed-time ratio exceeds numeric range')
    return {'schema':'sirr-benchmark-comparison/1','gate':'unknown' if delta is None else 'fail' if delta>maximum else 'pass',
            'median_increase_pct':delta,'max_increase_pct':maximum,'note':'Caller-supplied timings; exact workload/result/profile match and at least three runs required; not a significance test.'}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version',action='version',version=VERSION)
    sub = p.add_subparsers(dest='action',required=True)
    go = sub.add_parser('run'); go.add_argument('workload',choices=LIMITS); go.add_argument('--size',type=int,required=True)
    go.add_argument('--workers',type=int,default=1); go.add_argument('--repeats',type=int,default=3); go.add_argument('--trace-memory',action='store_true'); go.add_argument('--output',type=Path,required=True)
    check = sub.add_parser('compare'); check.add_argument('current',type=Path); check.add_argument('baseline',type=Path); check.add_argument('--max-increase-pct',type=float,required=True); check.add_argument('--output',type=Path,required=True)
    a = p.parse_args(argv)
    try:
        with a.output.open('x',encoding='utf-8') as stream:
            report = run(a.workload,a.size,a.workers,a.repeats,a.trace_memory) if a.action=='run' else compare(evidence.read_json(a.current),evidence.read_json(a.baseline),a.max_increase_pct)
            stream.write(json.dumps(report,indent=2,allow_nan=False)+'\n')
        return {'fail':1,'unknown':3}.get(report.get('gate'),0)
    except (OSError,ValueError,TypeError,KeyError,OverflowError,RecursionError,sqlite3.Error) as exc:
        print('Benchmark failed: '+str(exc),file=sys.stderr); return 2


if __name__=='__main__':
    raise SystemExit(main())
