"""Unified offline project workflow and portable integrity-checkable report bundles."""
from __future__ import annotations

import argparse
import hashlib
import html
import json
from pathlib import Path
import re
import sys

import sirr_correlation as correlation
import sirr_evidence as evidence

VERSION = '0.20.0'
INPUTS = {'snapshot', 'baseline', 'vocabulary', 'rendered', 'performance', 'policy', 'performance_baseline'}
FILES = ('report.json', 'report.html')
MAX_REPORT = 32_000_000
MAX_TOTAL_INPUT = 32_000_000
MAX_GROUPS_HTML = 200


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_file(path, limit):
    if path.is_symlink() or not path.is_file():
        raise ValueError('Expected a regular non-symlink file')
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError('File size limit exceeded')
    return data


def decode(data):
    return json.loads(data.decode('utf-8'), object_pairs_hook=evidence.unique_object,
                      parse_constant=evidence.reject_constant, parse_float=evidence.finite_float)


def project(path):
    path = Path(path)
    config = decode(read_file(path, evidence.MAX_INPUT))
    if (not isinstance(config, dict) or set(config) != {'schema', 'name', 'inputs'}
            or config['schema'] != 'sirr-project/1' or not isinstance(config['name'], str)
            or not 1 <= len(config['name'].strip()) <= 128 or len(config['name']) > 128):
        raise ValueError('Invalid project configuration')
    inputs = config['inputs']
    if not isinstance(inputs, dict) or 'snapshot' not in inputs or set(inputs) - INPUTS:
        raise ValueError('Invalid project inputs')
    base = path.parent.resolve(strict=True)
    loaded, hashes, total = {}, {}, 0
    for key, value in sorted(inputs.items()):
        # Portable simple filenames only; no paths, devices or alternate streams.
        if (not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\.json', value)
                or value.split('.')[0].upper() in {'CON', 'PRN', 'AUX', 'NUL', *(f'COM{i}' for i in range(1,10)), *(f'LPT{i}' for i in range(1,10))}):
            raise ValueError('Inputs must be simple local JSON filenames')
        raw = read_file(base / value, evidence.MAX_INPUT)
        total += len(raw)
        if total > MAX_TOTAL_INPUT:
            raise ValueError('Project aggregate input limit exceeded')
        obj = decode(raw)
        hashes[key] = {'sha256':sha(raw), 'canonical_sha256':sha(evidence.canonical(obj))}
        loaded[key] = obj
    return config, loaded, hashes


def dashboard(report, name):
    esc = lambda value: html.escape(str(value), quote=True)
    current = report['current']
    rows = ''.join('<tr><td>'+esc(g['priority'])+'</td><td>'+esc(g['topic'])+'</td><td>'+esc(g['url'])+'</td><td>'+str(len(g['observations']))+'</td></tr>' for g in current['groups'][:MAX_GROUPS_HTML])
    checks = ''.join('<li>'+esc(c['name'])+': '+esc(c['state'])+'</li>' for c in report['checks'])
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>SIRR COMMAND report</title><style>body{font:16px system-ui,sans-serif;margin:2rem auto;padding:0 1rem;max-width:960px;color:#172033;background:#fff}table{border-collapse:collapse;width:100%;overflow-wrap:anywhere}td,th{padding:.6rem;border-bottom:1px solid #ccc;text-align:left}code{overflow-wrap:anywhere}</style></head><body>'
            '<h1>SIRR COMMAND — '+esc(name)+'</h1><p>Root: '+esc(current['root'])+'</p><h2>Quality gate: '+esc(report['gate'])+'</h2><ul>'+checks+'</ul>'
            '<p>Groups: '+str(current['group_count'])+'; observations: '+str(current['observation_count'])+'; incomplete coverage: '+esc(current['coverage_incomplete'])+'</p>'
            '<h2>Finding groups (first '+str(MAX_GROUPS_HTML)+')</h2><table><thead><tr><th>Priority</th><th>Topic</th><th>URL</th><th>Observations</th></tr></thead><tbody>'+rows+'</tbody></table>'
            '<p>Full observations and limitations are in report.json. A passed gate is not a compliance or security certification. Review sensitive evidence before sharing.</p></body></html>')


def run(config_path, output):
    config, loaded, hashes = project(config_path)
    report = correlation.analyze(loaded.pop('snapshot'), **loaded)
    payloads = {'report.json':evidence.canonical(report)+b'\n',
                'report.html':dashboard(report,config['name']).encode('utf-8')}
    if any(len(value) > MAX_REPORT for value in payloads.values()):
        raise ValueError('Report exceeds output size limit')
    manifest = {'schema':'sirr-command-bundle/1','version':VERSION,'name':config['name'],
                'project_sha256':sha(evidence.canonical(config)), 'inputs':hashes,
                'files':{key:{'sha256':sha(value),'bytes':len(value)} for key,value in payloads.items()},
                'gate':report['gate'],'note':'Integrity checks only, not authenticated provenance. Input files are not bundled.'}
    output = Path(output)
    output.mkdir(exist_ok=False)
    for key,value in payloads.items():
        with (output/key).open('xb') as stream:
            stream.write(value)
    # The completion marker is written last. Partial bundles do not verify.
    with (output/'manifest.json').open('xb') as stream:
        stream.write(evidence.canonical(manifest)+b'\n')
    return manifest


def verify(output):
    output = Path(output)
    if output.is_symlink() or not output.is_dir() or {x.name for x in output.iterdir()} != {*FILES, 'manifest.json'}:
        raise ValueError('Expected complete bundle with exactly three files')
    manifest = decode(read_file(output/'manifest.json', evidence.MAX_INPUT))
    if not isinstance(manifest,dict) or manifest.get('schema') != 'sirr-command-bundle/1' or manifest.get('version') != VERSION:
        raise ValueError('Unsupported bundle manifest')
    entries = manifest.get('files')
    if not isinstance(entries,dict) or set(entries) != set(FILES):
        raise ValueError('Unexpected bundle file list')
    for name in FILES:
        raw = read_file(output/name, MAX_REPORT)
        record = entries[name]
        if not isinstance(record, dict) or type(record.get('bytes')) is not int or record != {'sha256':sha(raw),'bytes':len(raw)}:
            raise ValueError('Bundle integrity mismatch: '+name)
        if name == 'report.json':
            report = decode(raw)
            if not isinstance(report,dict) or report.get('schema') != 'sirr-correlation/1' or report.get('gate') not in ('pass','fail','unknown','not_requested') or report['gate'] != manifest.get('gate'):
                raise ValueError('Inconsistent report gate or schema')
    return {'schema':'sirr-command-verification/1','integrity':'pass','gate':manifest['gate'],
            'note':'Files match the supplied unsigned manifest; this does not validate the underlying observations.'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version',action='version',version=VERSION)
    sub = parser.add_subparsers(dest='command',required=True)
    go = sub.add_parser('run'); go.add_argument('project',type=Path); go.add_argument('--output-dir',type=Path,required=True)
    check = sub.add_parser('verify'); check.add_argument('bundle',type=Path)
    args = parser.parse_args(argv)
    try:
        result = run(args.project,args.output_dir) if args.command=='run' else verify(args.bundle)
        print(json.dumps(result,indent=2,ensure_ascii=True,allow_nan=False))
        return {'fail':1,'unknown':3}.get(result['gate'],0) if args.command=='run' else 0
    except (OSError,ValueError,TypeError,RecursionError,OverflowError) as exc:
        print('Command failed: '+str(exc),file=sys.stderr)
        return 2


if __name__=='__main__':
    raise SystemExit(main())
