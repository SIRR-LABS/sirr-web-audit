"""Offline bridge from bounded ENGINE exports to COMMAND and NEXUS evidence."""
import argparse
import json
import tempfile
from pathlib import Path

import sirr_command as c
import sirr_crawl as crawl
import sirr_discovery as d
import sirr_engine as e
import sirr_evidence as ev
import nexus_lab as n
import atlas_lab as a

FILES = ('snapshot.json','project.json','observations.jsonl','command/manifest.json','nexus/manifest.json')


def prepare(raw):
    snapshot = c.decode(raw)
    if not isinstance(snapshot,dict) or set(snapshot)!={'schema','root','pages','collection'} or snapshot['schema']!='sirr-discovery-input/1':
        raise ValueError('Expected bounded ENGINE export')
    root, pages, meta = snapshot['root'], snapshot['pages'], snapshot['collection']
    if not isinstance(root,str) or crawl.safe_url(root)!=root or a.url(root)!=root:
        raise ValueError('Unsupported root')
    if (not isinstance(meta,dict) or meta.get('version')!=e.VERSION or meta.get('state') not in ('ready','stopped','running')
            or type(meta.get('requests_reserved')) is not int or not 0<=meta['requests_reserved']<=25):
        raise ValueError('Invalid collection metadata')
    if not isinstance(pages,list) or not 1<=len(pages)<=24:
        raise ValueError('Invalid bounded page scope')
    seen=set(); lines=[]; known=observed=total=0
    for page in pages:
        if not isinstance(page,dict) or set(page)!={'url','status','html'}: raise ValueError('Invalid page shape')
        url,status,body=page['url'],page['status'],page['html']
        if (not isinstance(url,str) or crawl.safe_url(url)!=url or a.url(url)!=url or url in seen or d.origin(url)!=d.origin(root)):
            raise ValueError('Invalid page identity')
        if status is not None and (type(status) is not int or not 100<=status<=599): raise ValueError('Invalid status')
        if body is not None:
            if status!=200 or not isinstance(body,str): raise ValueError('Unexpected HTML')
            size=len(body.encode('utf-8')); total+=size
            if size>crawl.BODY_LIMIT or total>crawl.TOTAL_HTML: raise ValueError('HTML budget exceeded')
        seen.add(url); known+=status is not None; observed+=body is not None
        line=ev.canonical(page)+b'\n'
        if len(line)>a.MAX_LINE: raise ValueError('Export exceeds ATLAS line budget')
        lines.append(line)
    if root not in seen or known>meta['requests_reserved']: raise ValueError('Inconsistent export scope')
    summary={'root':root,'collection_state':meta['state'],'requests_reserved':meta['requests_reserved'],
             'exported_urls':len(pages),'known_status_urls':known,'unknown_status_urls':len(pages)-known,
             'html_observed_urls':observed,'full_site_coverage':'not_established','response_headers':'not_retained_by_engine_export'}
    return snapshot,b''.join(lines),summary


def build(source, output):
    raw=c.read_file(Path(source),ev.MAX_INPUT)
    snapshot,lines,summary=prepare(raw)
    output=Path(output); output.mkdir()
    for name,data in [('snapshot.json',raw),('observations.jsonl',lines)]:
        with (output/name).open('xb') as stream: stream.write(data)
    n.write_json(output/'project.json',{'schema':'sirr-project/1','name':'ENGINE export','inputs':{'snapshot':'snapshot.json'}})
    c.run(output/'project.json',output/'command')
    n.build(output/'observations.jsonl',output/'nexus')
    manifest={'schema':'sirr-integration/1','coverage':summary,'files':{name:n.fingerprint(output/name) for name in FILES},
              'note':'Unsigned integrity only. Supplied export is not proof of network delivery or complete website coverage.'}
    n.write_json(output/'manifest.json',manifest)
    return verify(output)


def import_job(database, output):
    """Read an audited quiescent ENGINE database without running the collector."""
    database=Path(database)
    if database.is_symlink() or not database.is_file():
        raise ValueError('Expected a trusted local ENGINE database')
    snapshot=e.export(database)
    if snapshot['collection']['state']=='running':
        raise ValueError('Running or interrupted job: use an explicit retained export for inspection')
    with tempfile.TemporaryDirectory(prefix='sirr-import-') as tmp:
        source=Path(tmp)/'snapshot.json'
        source.write_bytes(ev.canonical(snapshot))
        return build(source,output)


def verify(output):
    output=Path(output)
    if output.is_symlink() or not output.is_dir() or {p.name for p in output.iterdir()}!={'snapshot.json','project.json','observations.jsonl','command','nexus','manifest.json'}:
        raise ValueError('Incomplete integration bundle')
    manifest=c.decode(c.read_file(output/'manifest.json',ev.MAX_INPUT))
    if manifest.get('schema')!='sirr-integration/1' or set(manifest.get('files',{}))!=set(FILES): raise ValueError('Invalid manifest')
    for name in FILES:
        if manifest['files'][name]!=n.fingerprint(output/name): raise ValueError('Integration file mismatch: '+name)
    raw=c.read_file(output/'snapshot.json',ev.MAX_INPUT); snapshot,lines,summary=prepare(raw)
    if summary!=manifest['coverage'] or lines!=c.read_file(output/'observations.jsonl',ev.MAX_INPUT): raise ValueError('Projection mismatch')
    core=c.verify(output/'command'); lab=n.verify(output/'nexus')
    _,_,hashes=c.project(output/'project.json')
    cm=c.decode(c.read_file(output/'command/manifest.json',ev.MAX_INPUT))
    report=c.decode(c.read_file(output/'command/report.json',c.MAX_REPORT))
    if (hashes!={'snapshot':{'sha256':c.sha(raw),'canonical_sha256':c.sha(ev.canonical(snapshot))}}
            or cm['inputs']!=hashes or report['current']['input_sha256']!=hashes['snapshot']['canonical_sha256']
            or report['current']['root']!=summary['root'] or sorted(report['current']['scope'])!=sorted(p['url'] for p in snapshot['pages'])
            or lab['mode']!='supplied' or lab['input_sha256']!=c.sha(lines) or lab['pages']!=summary['exported_urls']
            or lab['html_observed']!=summary['html_observed_urls']): raise ValueError('Cross-engine scope mismatch')
    return {'schema':'sirr-integration-verification/1','integrity':'pass','coverage':summary,'command_gate':core['gate'],
            'nexus_rules':len(lab['rules']),'nexus_review_rows':lab['issue_rows'],
            'note':'Local supplied evidence only. No authentication, fresh capture, ranking or full-site assurance.'}


def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='action',required=True)
    b=sub.add_parser('build'); b.add_argument('source',type=Path); b.add_argument('output',type=Path)
    v=sub.add_parser('verify'); v.add_argument('output',type=Path); args=p.parse_args()
    print(json.dumps(build(args.source,args.output) if args.action=='build' else verify(args.output),indent=2,allow_nan=False))


if __name__=='__main__': main()
