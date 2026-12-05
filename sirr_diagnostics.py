"""Offline, policy-aware diagnostic rules for SIRR WEB AUDIT reports."""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import sirr_evidence as e

VERSION = '0.7.0'
MDN = 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/'
GOOGLE = 'https://developers.google.com/search/docs/'
RANK = {'info': 0, 'warning': 1, 'high': 2}


@dataclass(frozen=True)
class Rule:
    id: str
    group: str
    severity: str
    path: tuple
    valid: Callable
    check: Callable
    guidance: str
    reference: str = ''


def integer(x):
    return type(x) is int and x >= 0


def text(x):
    return isinstance(x, str)


def boolean(x):
    return type(x) is bool


def strings(x):
    return isinstance(x, list) and all(text(v) for v in x)


def nonempty(x):
    return bool(x.strip())


def one_text(x):
    return len(x) == 1 and nonempty(x[0])


def hsts(x):
    # Positive max-age only; no claim about preload or policy strength.
    values = [v.strip() for v in x.split(';') if re.match(r'^\s*max-age\s*=', v, re.I)]
    return len(values) == 1 and bool(re.fullmatch(r'max-age\s*=\s*"?0*[1-9][0-9]*"?', values[0], re.I)) and values[0].count('"') in (0, 2)


def referrer(x):
    known = {'no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin'}
    return x.strip().lower() in known


def hdr(id, name, severity, check, guidance):
    return Rule(id, 'security', severity, ('security_headers', name, 'value'), text, check, guidance, MDN+name)


def meta(id, field, severity, valid, check, guidance, reference=''):
    return Rule(id, 'public', severity, ('metadata', field), valid, check, guidance, reference)


RULES = (
    Rule('HTTP-001', 'security', 'high', ('status',), lambda x: type(x) is int and 100 <= x <= 599, lambda x: 200 <= x < 300, 'Inspect the final non-success HTTP response.'),
    Rule('HTTP-002', 'security', 'high', ('https',), boolean, lambda x: x is True, 'Serve the intended page over verified HTTPS.'),
    Rule('HTTP-003', 'security', 'info', ('redirects',), lambda x: isinstance(x, list), lambda x: len(x) <= 1, 'Review unnecessary redirect hops; a redirect is not inherently unsafe.'),
    hdr('SEC-001', 'strict-transport-security', 'warning', hsts, 'Review a positive HSTS max-age on HTTPS responses; assess deployment readiness before enabling.'),
    hdr('SEC-002', 'x-content-type-options', 'warning', lambda x: x.strip().lower() == 'nosniff', 'Use nosniff with correct MIME types.'),
    hdr('SEC-003', 'content-security-policy', 'warning', nonempty, 'Review a suitable enforced CSP; presence does not prove directive safety.'),
    hdr('SEC-004', 'x-frame-options', 'info', lambda x: x.strip().upper() in ('DENY','SAMEORIGIN'), 'Review framing policy; a suitable CSP frame-ancestors directive can be an alternative.'),
    hdr('SEC-005', 'referrer-policy', 'info', referrer, 'Consider an explicit privacy-conscious referrer policy; this is a conservative preference, not a validity test.'),
    hdr('SEC-006', 'permissions-policy', 'info', nonempty, 'Review browser feature permissions appropriate to the application.'),
    hdr('SEC-007', 'cross-origin-opener-policy', 'info', nonempty, 'Review opener isolation needs and compatibility.'),
    hdr('SEC-008', 'cross-origin-resource-policy', 'info', nonempty, 'Review resource isolation needs and compatibility.'),
    meta('SEO-001', 'title', 'warning', text, nonempty, 'Provide a descriptive nonempty page title.', GOOGLE+'appearance/title-link'),
    meta('SEO-002', 'description', 'info', strings, one_text, 'Review the number and content of description tags.', GOOGLE+'appearance/snippet'),
    meta('SEO-003', 'h1_count', 'info', integer, lambda x: x == 1, 'Review heading hierarchy; one H1 is a convention, not an indexing requirement.'),
    meta('SEO-004', 'canonical_urls', 'warning', strings, one_text, 'Review missing, empty or multiple canonical links.', GOOGLE+'crawling-indexing/consolidate-duplicate-urls'),
    meta('SEO-005', 'canonical_matches_final_url', 'warning', boolean, lambda x: x is True, 'Confirm the intended canonical; self-canonicalization is this profile preference, not a universal requirement.', GOOGLE+'crawling-indexing/consolidate-duplicate-urls'),
    meta('SEO-006', 'noindex_detected', 'high', boolean, lambda x: x is False, 'Review observed noindex signals if the page is intended for indexing.', GOOGLE+'crawling-indexing/robots-meta-tag'),
    meta('SEO-007', 'viewport', 'info', strings, one_text, 'Review the mobile viewport configuration.'),
    meta('SEO-008', 'open_graph_title', 'info', strings, one_text, 'Review social preview title metadata.'),
    meta('SEO-009', 'open_graph_description', 'info', strings, one_text, 'Review social preview description metadata.'),
    Rule('DATA-001', 'public', 'info', ('metadata','jsonld_blocks'), integer, lambda x: x > 0, 'Consider relevant structured data where appropriate; not every page needs JSON-LD.'),
    Rule('ROB-001', 'public', 'warning', ('robots','parsed'), boolean, lambda x: x is True, 'Review robots response and parser limitations; a missing robots file does not necessarily block crawling.'),
    Rule('ROB-002', 'public', 'warning', ('robots','estimated_page_permission','Googlebot'), boolean, lambda x: x is True, 'Review Googlebot rules if search discovery is intended; local parser estimate only.'),
    Rule('ROB-003', 'public', 'warning', ('robots','estimated_page_permission','bingbot'), boolean, lambda x: x is True, 'Review bingbot rules if search discovery is intended; local parser estimate only.'),
    Rule('MAP-001', 'public', 'warning', ('sitemap','parsed'), boolean, lambda x: x is True, 'Review the conventional sitemap.xml response; a sitemap may exist elsewhere.', GOOGLE+'crawling-indexing/sitemaps/overview'),
    Rule('MAP-002', 'public', 'info', ('sitemap','entries'), integer, lambda x: x > 0, 'Review an empty sitemap or sitemap index.'),
    Rule('MAP-003', 'public', 'warning', ('sitemap','duplicate_locations'), integer, lambda x: x == 0, 'Remove unintended duplicate sitemap locations.'),
    Rule('MAP-004', 'public', 'warning', ('sitemap','empty_locations'), integer, lambda x: x == 0, 'Review missing or empty sitemap location elements.'),
    *(Rule('AI-'+str(n).zfill(3), 'ai', 'warning', ('robots','estimated_page_permission', bot), boolean, lambda x: x is True, 'Review intentional '+bot+' access policy; local parser estimate only.') for n,bot in enumerate(('OAI-SearchBot','Claude-SearchBot','PerplexityBot'),1)),
)


def diagnose(report, profile='public', ai=False, fail_on='high', strict=False):
    e.validate(report)
    if profile not in ('public','security') or fail_on not in RANK:
        raise ValueError('Unsupported profile or threshold')
    enabled = {'security', profile} | ({'ai'} if ai else set())
    findings = []
    def add(rule, result):
        findings.append({'id':rule.id,'group':rule.group,'severity':rule.severity,'result':result,'evidence_path':'.'.join(rule.path),'guidance':rule.guidance,'reference':rule.reference})
    for rule in RULES:
        if rule.group not in enabled:
            continue
        value = e.at(report, *rule.path)
        # Unknown includes fields absent from an older, incomplete or malformed capture.
        result = 'unknown' if value is e.MISSING or not rule.valid(value) else ('pass' if rule.check(value) else 'fail')
        if rule.id == 'SEC-001' and report.get('https') is False:
            result = 'not_applicable'
        add(rule, result)
    if profile == 'public':
        rule = meta('DATA-002','jsonld_valid_json_objects_or_arrays','warning',integer,lambda x: True,'Review JSON-LD parsing; syntax does not establish schema validity.')
        total = e.at(report,'metadata','jsonld_blocks')
        valid = e.at(report,'metadata','jsonld_valid_json_objects_or_arrays')
        result = 'unknown' if not integer(total) or not integer(valid) or valid > total else ('not_applicable' if total == 0 else ('pass' if total == valid else 'fail'))
        add(rule,result)
    findings.sort(key=lambda f:f['id'])
    counts = {s:sum(f['result']==s for f in findings) for s in ('pass','fail','unknown','not_applicable')}
    blocked = [f['id'] for f in findings if RANK[f['severity']] >= RANK[fail_on] and (f['result']=='fail' or (strict and f['result']=='unknown'))]
    return {'schema':'sirr-diagnostics/1','version':VERSION,'target':report['requested_url'],'evidence_sha256':e.seal(report)['sha256'],'profile':profile,'ai_opt_in':ai,'fail_on':fail_on,'strict_unknown':strict,'counts':counts,'gate_passed':not blocked,'blocking_rules':blocked,'findings':findings,'note':'Policy observations, not vulnerabilities, compliance certification, schema validation or indexing guarantees. Evidence paths refer to the original report; raw values are not duplicated.'}


def sarif(result):
    rules = [{'id':f['id'],'shortDescription':{'text':f['guidance']}} for f in result['findings']]
    rows = [{'ruleId':f['id'],'level':{'high':'error','warning':'warning','info':'note'}[f['severity']], 'message':{'text':f['guidance']},'properties':{'evidencePath':f['evidence_path']}} for f in result['findings'] if f['result']=='fail']
    return {'version':'2.1.0','$schema':'https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json','runs':[{'tool':{'driver':{'name':'SIRR DIAGNOSTICS','version':VERSION,'rules':rules}},'results':rows,'properties':{'evidenceSha256':result['evidence_sha256'],'target':result['target'],'unknownCount':result['counts']['unknown'],'gatePassed':result['gate_passed']}}]}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version',action='version',version=VERSION)
    p.add_argument('input',type=Path)
    p.add_argument('--profile',choices=('public','security'),default='public')
    p.add_argument('--require-search-ai',action='store_true',help='Require estimated search-AI access; never assumes training crawler access')
    p.add_argument('--fail-on',choices=tuple(RANK),default='high')
    p.add_argument('--strict-unknown',action='store_true')
    p.add_argument('--format',choices=('json','sarif'),default='json')
    p.add_argument('--output',type=Path)
    args=p.parse_args(argv)
    try:
        result=diagnose(e.unpack(e.read_json(args.input)),args.profile,args.require_search_ai,args.fail_on,args.strict_unknown)
        output=json.dumps(sarif(result) if args.format=='sarif' else result,indent=2,ensure_ascii=True,allow_nan=False)+'\n'
        if args.output:
            with args.output.open('x',encoding='utf-8') as stream: stream.write(output)
        else: print(output,end='')
        return int(not result['gate_passed'])
    except (OSError,ValueError,TypeError,RecursionError) as exc:
        print('Diagnostics failed: '+str(exc),file=sys.stderr)
        return 2


if __name__=='__main__':
    raise SystemExit(main())
