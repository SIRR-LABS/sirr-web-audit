"""Verified offline reliability analytics and multi-page deployment gates."""
from __future__ import annotations

import argparse
import json
import sqlite3
import statistics
import sys
import time
from pathlib import Path

import sirr_evidence as e
import sirr_intelligence as i

VERSION = '0.6.0'
MAX_HISTORY = 5000
MAX_EVENTS = 100000
MAX_SET = 100


def percent(numerator, denominator):
    return round(100 * numerator / denominator, 2) if denominator else None


def counts():
    return dict.fromkeys(('samples', 'http_2xx', 'http_non_2xx', 'http_unknown',
                          'comparisons', 'high_change_records', 'warning_change_records',
                          'policy_observed', 'policy_possible'), 0)


def reliability(db, limit=1000):
    if type(limit) is not int or not 1 <= limit <= MAX_HISTORY:
        raise ValueError(f'History limit must be 1–{MAX_HISTORY}')
    state = i.verify(db)
    targets = {}
    query = 'SELECT * FROM (SELECT * FROM observations ORDER BY id DESC LIMIT ?) ORDER BY id'
    for row in db.execute(query, (limit,)):
        report, _ = i.decode(row)
        target = row['target']
        if target not in targets:
            targets[target] = counts()
        item = targets[target]
        item['samples'] += 1
        status = report.get('status')
        key = ('http_2xx' if 200 <= status < 300 else 'http_non_2xx') if type(status) is int and 100 <= status <= 599 else 'http_unknown'
        item[key] += 1
        policy = e.evaluate(report, True, e.HEADERS, e.BOTS)
        # Coverage measures presence, not success or semantic validity.
        item['policy_observed'] += sum(f['observed']['available'] for f in policy['findings'])
        item['policy_possible'] += len(policy['findings'])
        earlier = db.execute('SELECT * FROM observations WHERE target=? AND id<? ORDER BY id DESC LIMIT 1',
                             (target, row['id'])).fetchone()
        if earlier:
            delta = e.compare(i.decode(earlier)[0], report)['counts']
            item['comparisons'] += 1
            item['high_change_records'] += int(delta['high'] > 0)
            item['warning_change_records'] += int(delta['warning'] > 0)
    total = counts()
    for item in targets.values():
        for key in total:
            total[key] += item[key]
    def summarize(item):
        return {**item, 'sampled_http_success_pct': percent(item['http_2xx'], item['http_2xx'] + item['http_non_2xx']),
                'observation_coverage_pct': percent(item['policy_observed'], item['policy_possible'])}
    return {'kind': 'reliability', 'integrity': state, 'window': 'newest imported observations',
            'truncated': total['samples'] < state['records'], 'total': summarize(total),
            'targets': [{'url': target, **summarize(item)} for target, item in sorted(targets.items())],
            'note': 'Sampled HTTP success is not uptime. Failed captures have no observation; coverage is field presence only. Comparisons can use a prior observation outside the selected window.'}


def incidents(db, as_of=None):
    i.verify(db)
    now = int(time.time()) if as_of is None else as_of
    if type(now) is not int or now < 0:
        raise ValueError('as_of must be a nonnegative Unix timestamp')
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    required = {'sentinel_targets', 'sentinel_attempts', 'sentinel_incidents', 'sentinel_events'}
    if not required & tables:
        return {'kind': 'incidents', 'available': False, 'note': 'Sentinel not initialized'}
    if not required <= tables:
        raise ValueError('Incomplete Sentinel schema')
    if db.execute('SELECT COUNT(*) FROM sentinel_events').fetchone()[0] > MAX_EVENTS:
        raise ValueError('Incident event limit exceeded')
    opened, durations, recovered, uncertain = {}, [], 0, 0
    events = db.execute('''SELECT e.*, a.url AS attempt_url, a.started AS started, a.state AS state
                           FROM sentinel_events e LEFT JOIN sentinel_attempts a ON e.attempt=a.id ORDER BY e.id''')
    for row in events:
        if row['attempt_url'] != row['url'] or row['state'] not in ('completed', 'failed') or type(row['started']) is not int:
            raise ValueError('Invalid incident attempt reference')
        key = (row['url'], row['signal'])
        if row['transition'] == 'opened' and row['observed'] in ('fail', 'unknown') and key not in opened:
            opened[key] = row['started']
        elif row['transition'] == 'resolved' and row['observed'] == 'pass' and key in opened:
            start = opened.pop(key)
            recovered += 1
            if row['started'] >= start:
                durations.append(row['started'] - start)
            else:
                uncertain += 1
        else:
            raise ValueError('Inconsistent incident transition journal')
    active = {(r[0], r[1]) for r in db.execute('SELECT url,signal FROM sentinel_incidents')}
    if active != set(opened):
        raise ValueError('Incident journal and current state disagree')
    return {'kind': 'incidents', 'available': True, 'as_of': now, 'resolved': recovered,
            'duration_samples': len(durations), 'uncertain_duration_samples': uncertain,
            'median_observed_span_seconds': statistics.median(durations) if durations else None,
            'max_observed_span_seconds': max(durations, default=None),
            'attempt_counts': {r[0]: r[1] for r in db.execute('SELECT state,COUNT(*) FROM sentinel_attempts GROUP BY state')},
            'open': [{'url': url, 'signal': signal, 'first_attempt_started': start,
                      'observed_age_seconds': now - start if now >= start else None}
                     for (url, signal), start in sorted(opened.items())],
            'note': 'Spans use attempt start times, not actual outage durations or MTTR. Operational tables are not hash-chained; consistency checks are not authentication.'}


def load_set(db, ids):
    if not 1 <= len(ids) <= MAX_SET or len(set(ids)) != len(ids) or any(type(x) is not int or x <= 0 for x in ids):
        raise ValueError('Each set requires 1–100 distinct positive record IDs')
    result = {}
    for ident in ids:
        row = db.execute('SELECT * FROM observations WHERE id=?', (ident,)).fetchone()
        if row is None:
            raise ValueError(f'Record {ident} not found')
        if row['target'] in result:
            raise ValueError('Duplicate target in deployment set')
        result[row['target']] = ident
    return result


def deployment(db, before_ids, after_ids, fail_on='high', indexable=False, headers=(), bots=()):
    if fail_on not in ('warning', 'high') or not set(headers) <= set(e.HEADERS) or not set(bots) <= set(e.BOTS):
        raise ValueError('Unsupported deployment policy')
    integrity = i.verify(db)
    before, after = load_set(db, before_ids), load_set(db, after_ids)
    rows = []
    for url in sorted(before.keys() | after.keys()):
        if url not in before or url not in after:
            rows.append({'url': url, 'passed': False, 'reason': 'missing baseline or candidate'})
            continue
        bid, aid = before[url], after[url]
        if aid <= bid:
            raise ValueError('Candidate record must be imported after baseline')
        b, be = i.decode(db.execute('SELECT * FROM observations WHERE id=?', (bid,)).fetchone())
        a, ae = i.decode(db.execute('SELECT * FROM observations WHERE id=?', (aid,)).fetchone())
        delta = e.compare(b, a)
        policy = e.evaluate(a, indexable, headers, bots)
        regression = any(e.RANK[x['severity']] >= e.RANK[fail_on] for x in delta['changes'])
        rows.append({'url': url, 'before_id': bid, 'after_id': aid, 'before_sha256': be['sha256'], 'after_sha256': ae['sha256'],
                     'passed': not regression and policy['gate_passed'], 'regressions': delta['counts'],
                     'signals': [{'id': x['id'], 'severity': x['severity']} for x in delta['changes']],
                     'policy': [{'id': x['id'], 'result': x['result']} for x in policy['findings']]})
    return {'kind': 'deployment', 'integrity': integrity, 'fail_on': fail_on,
            'gate_passed': all(r['passed'] for r in rows), 'targets': rows,
            'note': 'Explicit saved-record comparison; import order is not independently verified capture order. Passing does not certify a deployment.'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', action='version', version=VERSION)
    parser.add_argument('--db', type=Path, required=True)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('reliability').add_argument('--limit', type=int, default=1000)
    sub.add_parser('incidents').add_argument('--as-of', type=int)
    gate = sub.add_parser('deployment')
    gate.add_argument('--before', type=int, action='append', required=True)
    gate.add_argument('--after', type=int, action='append', required=True)
    gate.add_argument('--fail-on', choices=('warning', 'high'), default='high')
    gate.add_argument('--indexable', action='store_true')
    gate.add_argument('--require-header', choices=e.HEADERS, action='append', default=[])
    gate.add_argument('--require-bot', choices=e.BOTS, action='append', default=[])
    args = parser.parse_args(argv)
    try:
        with i.connect(args.db) as db:
            if args.command == 'reliability':
                result = reliability(db, args.limit)
            elif args.command == 'incidents':
                result = incidents(db, args.as_of)
            else:
                result = deployment(db, args.before, args.after, args.fail_on, args.indexable, args.require_header, args.require_bot)
        print(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))
        return int(result.get('gate_passed') is False)
    except (OSError, sqlite3.Error, ValueError, TypeError, RecursionError) as exc:
        print('Analytics failed: '+str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
