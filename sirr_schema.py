"""Offline vocabulary-based checks for a restricted Schema.org JSON-LD profile."""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import sys

import sirr_discovery as d
import sirr_evidence as e
import sirr_semantics as s

VERSION = '0.15.0'
MAX_TERMS = 10000
MAX_CHECKS = 20000
PREFIXES = ('https://schema.org/', 'http://schema.org/', 'schema:')
CONTEXTS = ('https://schema.org', 'https://schema.org/', 'http://schema.org', 'http://schema.org/')


def term(value, bare=False):
    if not isinstance(value, str):
        return None
    for prefix in PREFIXES:
        if value.startswith(prefix):
            value = value[len(prefix):]
            break
    else:
        if not bare:
            return None
    return value if re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{0,127}', value) else None


def items(value):
    return value if isinstance(value, list) else [value]


def refs(value):
    return {t for x in items(value) if isinstance(x, dict) and (t := term(x.get('@id')))}


def vocabulary(data):
    if not isinstance(data, dict) or len(e.canonical(data)) > e.MAX_INPUT:
        raise ValueError('Invalid vocabulary size or shape')
    graph = data.get('@graph')
    if not isinstance(graph, list) or not 1 <= len(graph) <= MAX_TERMS:
        raise ValueError('Expected bounded vocabulary @graph')
    classes, props = {}, {}
    for node in graph:
        if not isinstance(node, dict):
            raise ValueError('Invalid vocabulary node')
        name = term(node.get('@id'))
        types = items(node.get('@type'))
        if not name:
            continue
        if any(t in ('rdfs:Class', 'http://www.w3.org/2000/01/rdf-schema#Class') for t in types):
            if name in classes:
                raise ValueError('Duplicate class definition')
            classes[name] = refs(node.get('rdfs:subClassOf', node.get('http://www.w3.org/2000/01/rdf-schema#subClassOf')))
        if any(t in ('rdf:Property', 'http://www.w3.org/1999/02/22-rdf-syntax-ns#Property') for t in types):
            if name in props:
                raise ValueError('Duplicate property definition')
            def expected(key):
                return set().union(*(refs(node.get(p + key)) for p in PREFIXES))
            props[name] = (expected('domainIncludes'), expected('rangeIncludes'))
    if not classes or not props:
        raise ValueError('Vocabulary must contain supported class and property definitions')
    if sum(len(v) for v in classes.values()) + sum(len(a)+len(b) for a,b in props.values()) > MAX_CHECKS:
        raise ValueError('Vocabulary relationship budget exceeded')
    return classes, props


def analyze(manifest, vocab):
    if len(e.canonical(manifest)) > e.MAX_INPUT:
        raise ValueError('Manifest exceeds size limit')
    graph = d.analyze(manifest)
    classes, props = vocabulary(vocab)
    budget = s.Budget()
    ancestors = {}
    def lineage(t):
        if t not in ancestors:
            seen, stack = set(), [t]
            while stack:
                x = stack.pop()
                budget.take()
                if x not in seen:
                    seen.add(x)
                    stack.extend(classes.get(x, ()))
            ancestors[t] = seen
        return ancestors[t]
    def matches(types, expected):
        return any(lineage(t) & expected for t in types)
    findings, pages = [], {}
    for entry in manifest['pages']:
        url = d.url(entry['url'])
        if not graph['pages'][url]['html_observed']:
            pages[url] = {'state':'unknown'}
            continue
        parser = s.Metadata(budget)
        parser.feed(entry['html']); parser.close()
        row = {'state':'observed','blocks':len(parser.blocks),'checked_nodes':0,'unsupported_context_subtrees':0,
               'html_sha256':graph['pages'][url]['sha256']}
        pages[url] = row
        def report(code, path, message, severity='advisory'):
            budget.take()
            findings.append({'url':url,'id':code,'path':path,'severity':severity,'message':message})
        for i, parts in enumerate(parser.blocks):
            path = '/blocks/' + str(i)
            try:
                obj = json.loads(''.join(parts), object_pairs_hook=e.unique_object, parse_constant=e.reject_constant)
                e.canonical(obj)
                if not isinstance(obj,(dict,list)):
                    raise ValueError('Unsupported top-level value')
            except (ValueError,RecursionError):
                report('SCHEMA-001',path,'Invalid JSON or unsupported top-level shape','error')
                continue
            # Only simple schema.org context strings, nested inheritance, and absolute
            # Schema.org IRIs. Never interpret a custom context or an unbound prefix.
            stack = [(obj,path,False,0)]
            while stack:
                node, loc, active, depth = stack.pop()
                budget.take()
                if depth > s.MAX_DEPTH:
                    raise ValueError('JSON-LD depth budget exceeded')
                if isinstance(node,list):
                    stack.extend((x,loc+'/'+str(j),active,depth+1) for j,x in reversed(list(enumerate(node))))
                    continue
                if not isinstance(node,dict):
                    continue
                if '@context' in node:
                    if node['@context'] not in CONTEXTS:
                        row['unsupported_context_subtrees'] += 1
                        report('SCHEMA-002',loc,'Custom context not evaluated; subtree unknown','unknown')
                        continue
                    active = True
                if any(k.startswith('@') and k not in ('@context','@id','@type','@graph') for k in node):
                    report('SCHEMA-002',loc,'Unsupported JSON-LD keyword; subtree unknown','unknown')
                    continue
                def local(value):
                    if isinstance(value,str) and value.startswith('schema:'):
                        return None  # prefix mapping is not assumed
                    return term(value,active)
                rawtypes = items(node['@type']) if '@type' in node else []
                types = {t for x in rawtypes if (t := local(x)) in classes}
                complete = bool(rawtypes) and all(local(x) in classes for x in rawtypes)
                for x in rawtypes:
                    t = local(x)
                    if t is None:
                        report('SCHEMA-003',loc,'Type not resolved in supported profile','unknown')
                    elif t not in classes:
                        report('SCHEMA-004',loc,'Type absent from supplied vocabulary: '+t)
                row['checked_nodes'] += 1
                for key,value in node.items():
                    childpath = loc+'/'+key.replace('~','~0').replace('/','~1')
                    if key in ('@context','@id','@type'):
                        continue
                    stack.append((value,childpath,active,depth+1))
                    if key == '@graph':
                        continue
                    prop = local(key)
                    if prop is None:
                        report('SCHEMA-005',childpath,'Property not resolved in supported profile','unknown')
                        continue
                    if prop not in props:
                        report('SCHEMA-006',childpath,'Property absent from supplied vocabulary: '+prop)
                        continue
                    domains,ranges = props[prop]
                    if complete and domains and not matches(types,domains):
                        report('SCHEMA-007',childpath,'Declared node types outside vocabulary domain expectations')
                    for j,child in enumerate(items(value)):
                        # Only typed objects are range-checked. Text, URL, Role,
                        # references and untyped nodes are intentionally not rejected.
                        if not isinstance(child,dict) or '@context' in child or '@type' not in child or any(k.startswith('@') and k not in ('@id','@type') for k in child):
                            continue
                        ts = [local(x) for x in items(child['@type'])]
                        if ts and all(t in classes for t in ts) and ranges and not matches(ts,ranges) and not matches(ts,{'Role','URL','Text'}):
                            report('SCHEMA-008',childpath+'/'+str(j) if isinstance(value,list) else childpath,'Declared value types outside vocabulary range expectations')
    return {'schema':'sirr-schema/1','version':VERSION,'root':graph['root'],
            'input_sha256':graph['input_sha256'],'vocabulary_sha256':hashlib.sha256(e.canonical(vocab)).hexdigest(),
            'vocabulary_counts':{'classes':len(classes),'properties':len(props)},'pages':dict(sorted(pages.items())),
            'findings':sorted(findings,key=lambda x:(x['url'],x['path'],x['id'],x['message'])),
            'limitations':['Caller-supplied vocabulary; completeness and authenticity not established.',
                           'Restricted JSON-LD profile, no remote context retrieval or full expansion.',
                           'Domain/range findings are advisory; unknowns are not failures.',
                           'No required-property, rich-result, identity resolution or compliance guarantees.']}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('manifest',type=Path); p.add_argument('--vocabulary',type=Path,required=True)
    p.add_argument('--output',type=Path); p.add_argument('--version',action='version',version=VERSION)
    a = p.parse_args(argv)
    try:
        result = analyze(e.read_json(a.manifest),e.read_json(a.vocabulary))
        data = json.dumps(result,indent=2,ensure_ascii=True,allow_nan=False)+'\n'
        if a.output:
            with a.output.open('x',encoding='utf-8') as out: out.write(data)
        else: print(data,end='')
        return 0
    except (OSError,ValueError,TypeError,RecursionError) as exc:
        print('Schema analysis failed: '+str(exc),file=sys.stderr); return 2


if __name__ == '__main__':
    raise SystemExit(main())
