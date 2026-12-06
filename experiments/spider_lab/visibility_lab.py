"""Measure supplied search and answer citation observations, never inferred rankings."""
from datetime import datetime
import hashlib
import re
from urllib.parse import urlsplit

import sirr_evidence as ev

MAX_CASES = 250
MAX_RESULTS = 50
SURFACES = ('organic', 'answer_citations')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def fields(row, names):
    require(isinstance(row, dict) and set(row) == set(names.split()), 'Unexpected record fields')


def string(value, limit):
    require(isinstance(value, str) and 0 < len(value) <= limit and value == value.strip()
            and not any(ord(c) < 32 or ord(c) == 127 for c in value), 'Invalid text field')
    return value


def host(value):
    string(value, 253)
    require(value == value.lower() and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
            for label in value.split('.')) and '.' in value, 'Expected lowercase ASCII DNS host')
    return value


def url_host(value):
    string(value, 2048)
    require(value.isascii() and not any(c.isspace() or c == '\\' for c in value), 'Unsupported result URL')
    u = urlsplit(value)
    require(u.scheme in ('http', 'https') and u.hostname is not None and u.username is None
            and u.password is None and u.port in (None, 80 if u.scheme == 'http' else 443), 'Unsupported result URL')
    return host(u.hostname)


def digest(value):
    return hashlib.sha256(ev.canonical(value)).hexdigest()


def timestamp(value):
    string(value, 20)
    require(re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', value), 'Expected UTC timestamp')
    return datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ')


def prepare(data):
    fields(data, 'schema target_host captured_at plan observations')
    require(data['schema'] == 'sirr-visibility-input/1', 'Unsupported visibility input')
    target = host(data['target_host']); timestamp(data['captured_at'])
    plan, observations = data['plan'], data['observations']
    require(isinstance(plan, list) and 1 <= len(plan) <= MAX_CASES, 'Plan size exceeded')
    require(isinstance(observations, list) and len(observations) <= len(plan), 'Observation count exceeded')
    specs = {}; contexts = set()
    for item in plan:
        fields(item, 'id query surface provider locale profile depth')
        ident = string(item['id'], 80)
        for key in ('query', 'provider', 'locale', 'profile'):
            string(item[key], 512 if key == 'query' else 120)
        require(item['surface'] in SURFACES, 'Unsupported surface')
        depth = item['depth']
        require((type(depth) is int and 1 <= depth <= MAX_RESULTS) if item['surface'] == 'organic' else depth is None,
                'Organic depth required; answer citations are unranked')
        context = tuple(item[k] for k in ('query', 'surface', 'provider', 'locale', 'profile', 'depth'))
        require(ident not in specs and context not in contexts, 'Duplicate planned measurement')
        specs[ident] = item; contexts.add(context)
    rows = {}; seen = set()
    for item in observations:
        fields(item, 'id state urls evidence_ref')
        ident = string(item['id'], 80)
        require(ident in specs and ident not in seen, 'Unplanned or duplicate observation')
        seen.add(ident)
        require(item['state'] in ('complete', 'unknown'), 'Unsupported observation state')
        spec = specs[ident]; urls = item['urls']; ref = item['evidence_ref']
        if item['state'] == 'unknown':
            require(urls is None and ref is None, 'Unknown observation cannot assert results')
            continue
        string(ref, 256)
        limit = spec['depth'] if spec['surface'] == 'organic' else MAX_RESULTS
        require(isinstance(urls, list) and len(urls) <= limit, 'Result budget exceeded')
        hosts = [url_host(url) for url in urls]
        matches = [index for index, h in enumerate(hosts) if h == target]
        rows[ident] = {'state': 'present' if matches else 'absent',
                       'matching_urls': list(dict.fromkeys(urls[index] for index in matches)),
                       'first_position': matches[0]+1 if matches and spec['surface'] == 'organic' else None,
                       'evidence_ref': ref, 'observation_sha256': digest(item)}
    return specs, rows


def ratio(n, d):
    return round(100*n/d, 2) if d else None


def assess(data):
    specs, rows = prepare(data)
    groups = {}
    details = []
    for ident, spec in sorted(specs.items()):
        row = rows.get(ident, {'state': 'unknown', 'matching_urls': [], 'first_position': None,
                               'evidence_ref': None, 'observation_sha256': None})
        key = (spec['surface'], spec['provider'], spec['locale'], spec['profile'], spec['depth'])
        group = groups.setdefault(key, dict.fromkeys(('planned', 'present', 'absent', 'unknown'), 0))
        group['planned'] += 1; group[row['state']] += 1
        details.append({**spec, **row})
    summary = []
    for key, group in sorted(groups.items()):
        observed = group['present']+group['absent']
        summary.append({**dict(zip(('surface', 'provider', 'locale', 'profile', 'depth'), key)), **group,
                        'observed': observed, 'coverage_pct': ratio(observed, group['planned']),
                        'sample_presence_pct': ratio(group['present'], observed)})
    return {'schema': 'sirr-visibility-report/1', 'target_host': data['target_host'],
            'captured_at': data['captured_at'], 'input_sha256': digest(data),
            'plan_sha256': digest([specs[k] for k in sorted(specs)]), 'groups': summary, 'cases': details,
            'limitations': ['Supplied observations and evidence references are not independently verified.',
                            'Exact host only; no redirect or subdomain inference.',
                            'Organic positions refer to the supplied ordered result window only.',
                            'Answer citations are unranked; absence does not establish absence of a brand mention.',
                            'Sample presence is not market share, traffic, or a global SEO/AEO/GEO score.']}


def compare(before, after):
    a, b = assess(before), assess(after)
    if a['target_host'] != b['target_host'] or a['plan_sha256'] != b['plan_sha256']:
        return {'schema': 'sirr-visibility-comparison/1', 'state': 'unknown', 'reason': 'Target or measurement plan differs'}
    require(timestamp(a['captured_at']) < timestamp(b['captured_at']), 'Capture times must increase')
    pairs = []; counts = dict.fromkeys(('gained', 'lost', 'retained', 'still_absent', 'unknown'), 0)
    for left, right in zip(a['cases'], b['cases']):
        old, new = left['state'], right['state']
        state = 'unknown' if 'unknown' in (old, new) else {
            ('absent', 'present'): 'gained', ('present', 'absent'): 'lost',
            ('present', 'present'): 'retained', ('absent', 'absent'): 'still_absent'}[(old, new)]
        counts[state] += 1
        delta = right['first_position']-left['first_position'] if state == 'retained' and left['surface'] == 'organic' else None
        pairs.append({'id': left['id'], 'surface': left['surface'], 'state': state,
                      'before': old, 'after': new, 'position_delta': delta,
                      'before_evidence': left['observation_sha256'], 'after_evidence': right['observation_sha256']})
    return {'schema': 'sirr-visibility-comparison/1', 'state': 'unknown' if counts['unknown'] == len(pairs) else 'partial' if counts['unknown'] else 'complete',
            'baseline_sha256': a['input_sha256'], 'current_sha256': b['input_sha256'], 'counts': counts, 'cases': pairs,
            'note': 'Matched supplied samples only; negative organic position delta means earlier position. Unknown pairs cannot establish gains or losses.'}
