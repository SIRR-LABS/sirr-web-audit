"""Offline evidence, policy gates and regression analysis for SIRR WEB AUDIT."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import html
import json
import math
import sys
from pathlib import Path

VERSION = '0.2.0'
SCHEMA = 'sirr-evidence/1'
MAX_INPUT = 8_000_000
HEADERS = ('strict-transport-security', 'content-security-policy', 'x-content-type-options',
           'x-frame-options', 'referrer-policy', 'permissions-policy',
           'cross-origin-opener-policy', 'cross-origin-resource-policy')
BOTS = ('Googlebot', 'bingbot', 'OAI-SearchBot', 'GPTBot', 'Claude-SearchBot', 'PerplexityBot')
RANK = {'info': 0, 'warning': 1, 'high': 2}
MISSING = object()


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError('Duplicate JSON key')
        out[key] = value
    return out


def reject_constant(value):
    raise ValueError('Non-finite JSON constant: ' + value)


def finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError('Non-finite JSON number')
    return number


def read_json(path):
    with Path(path).open('rb') as stream:
        raw = stream.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise ValueError('Input exceeds 8 MB')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object,
                      parse_constant=reject_constant, parse_float=finite_float)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('ascii')


def validate(report):
    if not isinstance(report, dict) or report.get('tool') != 'SIRR WEB AUDIT':
        raise ValueError('Expected a SIRR WEB AUDIT JSON report')
    if not isinstance(report.get('requested_url'), str) or not report['requested_url']:
        raise ValueError('Missing requested URL')
    if not isinstance(report.get('version'), str):
        raise ValueError('Missing audit version')
    return report


def seal(report):
    validate(report)
    payload = {'schema': SCHEMA, 'report': report}
    return {**payload, 'sha256': hashlib.sha256(canonical(payload)).hexdigest()}


def unpack(value):
    if isinstance(value, dict) and 'schema' in value:
        if set(value) != {'schema', 'report', 'sha256'} or value['schema'] != SCHEMA:
            raise ValueError('Invalid evidence envelope')
        expected = seal(value['report'])['sha256']
        if not isinstance(value['sha256'], str) or not hmac.compare_digest(expected, value['sha256']):
            raise ValueError('Evidence digest mismatch')
        return value['report']
    return validate(value)


def at(data, *keys):
    for key in keys:
        if not isinstance(data, dict) or key not in data:
            return MISSING
        data = data[key]
    return data


def observable(value):
    return {'available': value is not MISSING, 'value': None if value is MISSING else value}


def evaluate(report, require_indexable=False, required_headers=(), required_bots=()):
    validate(report)
    findings = []

    def check(code, path, predicate, message):
        value = at(report, *path)
        try:
            result = 'unknown' if value is MISSING else ('pass' if predicate(value) else 'fail')
        except (TypeError, ValueError):
            result = 'unknown'
        findings.append({'id': code, 'result': result, 'message': message, 'observed': observable(value)})

    check('http.success', ('status',), lambda x: type(x) is int and 200 <= x < 300, 'Primary HTTP response is 2xx')
    check('transport.https', ('https',), lambda x: x is True, 'Final URL uses HTTPS')
    for name in sorted(set(required_headers)):
        check('header.' + name, ('security_headers', name, 'present'), lambda x: x is True, 'Required header is present')
    if require_indexable:
        check('index.noindex', ('metadata', 'noindex_detected'), lambda x: x is False, 'No noindex signal observed')
        check('index.canonical', ('metadata', 'canonical_matches_final_url'), lambda x: x is True, 'Single canonical matches final URL')
        check('index.title', ('metadata', 'title'), lambda x: isinstance(x, str) and bool(x.strip()), 'Page title is nonempty')
    for bot in sorted(set(required_bots)):
        check('robots.' + bot, ('robots', 'estimated_page_permission', bot), lambda x: x is True, 'Local robots parser estimates access permitted')
    counts = {s: sum(f['result'] == s for f in findings) for s in ('pass', 'fail', 'unknown')}
    return {'kind': 'policy', 'target': report['requested_url'], 'counts': counts,
            'findings': findings, 'gate_passed': not (counts['fail'] or counts['unknown'])}


def compare(before, after):
    validate(before)
    validate(after)
    if before['requested_url'] != after['requested_url']:
        raise ValueError('Baseline and candidate requested URLs differ')
    changes = []

    def diff(code, path, severity):
        old, new = at(before, *path), at(after, *path)
        if old is MISSING and new is MISSING:
            return
        if old is not MISSING and new is not MISSING and canonical(old) == canonical(new):
            return
        level = 'warning' if new is MISSING else ('info' if old is MISSING else severity(old, new))
        changes.append({'id': code, 'severity': level, 'before': observable(old), 'after': observable(new)})

    def lost(old, new):
        return 'high' if old is True and new is not True else 'info'

    def nonempty(old, new):
        return 'warning' if old and not new else 'info'

    diff('http.status', ('status',), lambda a,b: 'high' if type(b) is not int or not 200 <= b < 300 else 'info')
    diff('transport.https', ('https',), lost)
    diff('http.final_url', ('final_url',), lambda a,b: 'warning')
    diff('audit.version', ('version',), lambda a,b: 'warning')
    diff('http.redirects', ('redirects',), lambda a,b: 'info')
    for name in HEADERS:
        diff('header.' + name + '.present', ('security_headers', name, 'present'), lost)
        diff('header.' + name + '.value', ('security_headers', name, 'value'), lambda a,b: 'warning')
    diff('index.noindex', ('metadata','noindex_detected'), lambda a,b: 'high' if b is True else 'info')
    diff('index.canonical', ('metadata','canonical_matches_final_url'), lost)
    for key in ('title','description','canonical_urls','h1_count','jsonld_blocks','jsonld_valid_json_objects_or_arrays','open_graph_title','open_graph_description','viewport'):
        diff('metadata.' + key, ('metadata',key), nonempty)
    for bot in BOTS:
        diff('robots.' + bot, ('robots','estimated_page_permission',bot), lambda a,b: 'warning' if a is True and b is False else 'info')
    for part in ('robots','sitemap'):
        diff(part+'.status', (part,'status'), lambda a,b: 'warning')
        diff(part+'.parsed', (part,'parsed'), lambda a,b: 'warning' if b is not True else 'info')
        diff(part+'.error', (part,'error'), lambda a,b: 'warning' if b else 'info')
    for key in ('kind','entries','duplicate_locations','empty_locations'):
        diff('sitemap.'+key, ('sitemap',key), lambda a,b: 'warning')
    changes.sort(key=lambda x: (-RANK[x['severity']], x['id']))
    return {'kind':'comparison', 'target':before['requested_url'],
            'baseline_sha256':seal(before)['sha256'], 'candidate_sha256':seal(after)['sha256'],
            'counts':{s:sum(x['severity']==s for x in changes) for s in RANK}, 'changes':changes,
            'note':'Changes are observations, not verified vulnerabilities. Missing evidence is not proof of absence.'}


def render(result):
    esc = lambda x: html.escape(str(x), quote=True)
    rows = result.get('changes', result.get('findings', []))
    cards = ''.join(f'<div class="card"><b>{esc(k.upper())}</b><strong>{esc(v)}</strong></div>' for k,v in result.get('counts',{}).items())
    body = ''.join('<tr><td>'+esc(r['id'])+'</td><td>'+esc(r.get('severity',r.get('result')))+'</td><td><pre>'+esc(json.dumps(r,ensure_ascii=False,indent=2))+'</pre></td></tr>' for r in rows)
    return ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>SIRR EVIDENCE</title><style>body{background:#10151c;color:#e7edf4;font:15px system-ui;margin:2rem}'
            'h1{color:#51d5cc}.cards{display:flex;gap:1rem;flex-wrap:wrap}.card{background:#1a2634;padding:1rem;min-width:7rem}'
            'strong{display:block;font-size:2rem}table{width:100%;border-collapse:collapse;margin-top:2rem}td,th{padding:.7rem;text-align:left;vertical-align:top;border-bottom:1px solid #334155}pre{white-space:pre-wrap;overflow-wrap:anywhere;max-width:65vw}</style>'
            '<h1>SIRR EVIDENCE</h1><p>'+esc(result.get('target',''))+'</p><div class="cards">'+cards+'</div>'
            '<p>Offline observations; not a vulnerability assessment or proof of origin.</p><table><thead><tr><th>Signal</th><th>Result</th><th>Evidence</th></tr></thead><tbody>'+body+'</tbody></table></html>')


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version', action='version', version=VERSION)
    sub = p.add_subparsers(dest='command', required=True)
    for name in ('seal','verify','check','compare'):
        q = sub.add_parser(name)
        q.add_argument('input', type=Path)
        if name == 'compare':
            q.add_argument('candidate', type=Path)
            q.add_argument('--fail-on', choices=('warning','high'), default='high')
        if name == 'check':
            q.add_argument('--indexable', action='store_true')
            q.add_argument('--require-header', choices=HEADERS, action='append', default=[])
            q.add_argument('--require-bot', choices=BOTS, action='append', default=[])
        if name != 'verify':
            q.add_argument('--output', type=Path)
        if name in ('check','compare'):
            q.add_argument('--format', choices=('json','html'), default='json')
    args = p.parse_args(argv)
    try:
        data = read_json(args.input)
        report = unpack(data)
        code = 0
        if args.command == 'verify':
            if not isinstance(data, dict) or data.get('schema') != SCHEMA:
                raise ValueError('Verification requires a sealed envelope')
            print('Digest verified: '+data['sha256'])
            return 0
        if args.command == 'seal':
            result = seal(report)
        elif args.command == 'check':
            result = evaluate(report, args.indexable, args.require_header, args.require_bot)
            code = 0 if result['gate_passed'] else 1
        else:
            result = compare(report, unpack(read_json(args.candidate)))
            code = int(any(RANK[x['severity']] >= RANK[args.fail_on] for x in result['changes']))
        output = render(result) if getattr(args,'format','json') == 'html' else json.dumps(result,indent=2,ensure_ascii=True)
        if args.output:
            with args.output.open('x', encoding='utf-8') as out:
                out.write(output+'\n')
        else:
            print(output)
        return code
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        print('Evidence failed: '+str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
