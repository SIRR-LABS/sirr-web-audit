"""Trusted local browser fixtures to a verified paired NEXUS bundle."""
import argparse
import hashlib
from pathlib import Path
import json
import sys
import tempfile

import atlas_lab as a
import nexus_lab as n
import sirr_evidence as ev
import sirr_render_pro as browser
import sirr_render as render


def projection(fixture, capture):
    root, raw, _ = browser.prepare(fixture)
    n.require(capture['schema']=='sirr-render-pro/1' and
              capture['fixture_sha256']==hashlib.sha256(ev.canonical(fixture)).hexdigest(),
              'Capture fixture identity mismatch')
    manifest=capture['rendered_manifest']
    n.require(isinstance(manifest,dict) and isinstance(manifest.get('pages'),list) and
              len(manifest['pages'])==1, 'Expected one rendered page')
    page=manifest['pages'][0]
    n.require(isinstance(page,dict) and isinstance(page.get('html'),str) and
              manifest==browser.manifest(root,page['html']), 'Rendered scope mismatch')
    n.require(capture['comparison']==render.compare(browser.manifest(root,raw),manifest),
              'Capture comparison mismatch')
    lines=[ev.canonical(p)+b'\n' for p in (browser.manifest(root,raw)['pages'][0],page)]
    for line in lines:
        n.require(len(line)<=a.MAX_LINE,'Paired observation line budget exceeded')
        a.parse(line)
    return root,lines


def build(source, output, *, trusted=False, browser_path=None, settle_ms=200,
          allow_unsandboxed=False, mode='inline'):
    n.require(trusted is True,'Explicit trusted fixture required')
    source,output=Path(source),Path(output)
    n.fingerprint(source,ev.MAX_INPUT)
    fixture=ev.read_json(source)
    browser.prepare(fixture)
    # Refuse existing destinations before browser execution.
    output.mkdir()
    capture=browser.acquire(fixture,trusted=True,browser_path=browser_path,
                            settle_ms=settle_ms,allow_unsandboxed=allow_unsandboxed,mode=mode)
    root,lines=projection(fixture,capture)
    n.write_json(output/'fixture.json',fixture)
    n.write_json(output/'capture.json',capture)
    with tempfile.TemporaryDirectory(prefix='sirr-browser-') as tmp:
        raw,dom=Path(tmp)/'raw.jsonl',Path(tmp)/'rendered.jsonl'
        raw.write_bytes(lines[0]); dom.write_bytes(lines[1])
        n.build(raw,output/'nexus',rendered=dom,root=root)
    record={'schema':'sirr-browser-bridge/1','scope':'trusted_local_fixture',
            'files':{name:n.fingerprint(output/name,ev.MAX_INPUT) for name in
                     ('fixture.json','capture.json','nexus/manifest.json')}}
    n.write_json(output/'manifest.json',record)
    return verify(output)


def verify(output):
    output=Path(output)
    n.require(output.is_dir() and not output.is_symlink(),'Expected local browser bundle')
    names={'fixture.json','capture.json','nexus/manifest.json'}
    n.require({p.name for p in output.iterdir()}=={'fixture.json','capture.json','nexus','manifest.json'},
              'Unexpected browser bundle inventory')
    n.fingerprint(output/'manifest.json',262144)
    record=ev.read_json(output/'manifest.json')
    n.require(record['schema']=='sirr-browser-bridge/1' and record['scope']=='trusted_local_fixture' and
              set(record['files'])==names,'Unsupported browser bundle')
    for name in names:
        n.require(n.fingerprint(output/name,ev.MAX_INPUT)==record['files'][name],'Browser bundle digest mismatch')
    fixture,capture=(ev.read_json(output/name) for name in ('fixture.json','capture.json'))
    root,lines=projection(fixture,capture)
    report=n.verify(output/'nexus')
    n.require(report['mode']=='paired' and report['render_root']==root,'Nested paired scope mismatch')
    for name,line in zip(('observations.jsonl','rendered.jsonl'),lines):
        n.require(n.fingerprint(output/'nexus'/name,a.MAX_LINE)==
                  {'bytes':len(line),'sha256':hashlib.sha256(line).hexdigest()},'Nested observation mismatch')
    return {'schema':record['schema'],'scope':record['scope'],'root':root,
            'browser_version':capture['browser_version'],'mode':capture['mode'],
            'sandbox_requested':capture['sandbox_requested'],'page_errors':capture['page_errors'],
            'replay_counts':capture['replay_counts'],'report':report,
            'limitations':capture['limitations']+['Unsigned local integrity only; verify does not execute the browser or prove provenance.']}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='action',required=True)
    b=sub.add_parser('build'); b.add_argument('source',type=Path); b.add_argument('output',type=Path)
    b.add_argument('--trusted-fixture',action='store_true'); b.add_argument('--browser-path')
    b.add_argument('--settle-ms',type=int,default=200); b.add_argument('--mode',choices=('inline','replay'),default='inline')
    b.add_argument('--allow-unsandboxed',action='store_true')
    sub.add_parser('verify').add_argument('output',type=Path)
    x=p.parse_args(argv)
    try:
        result=build(x.source,x.output,trusted=x.trusted_fixture,browser_path=x.browser_path,
                     settle_ms=x.settle_ms,mode=x.mode,allow_unsandboxed=x.allow_unsandboxed) if x.action=='build' else verify(x.output)
        print(json.dumps(result,indent=2,allow_nan=False)); return 0
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,RecursionError) as exc:
        print('Browser bridge failed: '+str(exc),file=sys.stderr); return 2


if __name__=='__main__': raise SystemExit(main())
