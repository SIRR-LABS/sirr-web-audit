"""SIRR local workstation: inspect retained website evidence, without acquisition."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

import center_lab as c
import integration_lab as i
import nexus_lab as n
import visibility_lab as v
import search_console_import as gsc
import sirr_evidence as ev

VERSION = '0.2.3'


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version',action='version',version=VERSION)
    sub=p.add_subparsers(dest='action',required=True)
    b=sub.add_parser('build'); b.add_argument('source',type=Path); b.add_argument('bundle',type=Path)
    b.add_argument('--rendered',type=Path); b.add_argument('--root')
    b=sub.add_parser('import-engine'); b.add_argument('source',type=Path); b.add_argument('bundle',type=Path)
    b=sub.add_parser('import-job'); b.add_argument('database',type=Path); b.add_argument('bundle',type=Path)
    for name in ('verify','verify-engine','desktop'):
        sub.add_parser(name).add_argument('bundle',type=Path)
    e=sub.add_parser('evidence'); e.add_argument('bundle',type=Path); e.add_argument('url')
    q=sub.add_parser('compare'); q.add_argument('bundle',type=Path); q.add_argument('baseline',type=Path)
    sub.add_parser('visibility').add_argument('source',type=Path)
    q=sub.add_parser('visibility-compare'); q.add_argument('baseline',type=Path); q.add_argument('current',type=Path)
    q=sub.add_parser('gsc-import',help='Import an offline English Search Console Queries CSV')
    q.add_argument('source',type=Path); q.add_argument('--start',required=True); q.add_argument('--end',required=True)
    r=sub.add_parser('gsc-compare',help='Compare two caller-declared equal-duration Queries CSV exports')
    r.add_argument('baseline',type=Path); r.add_argument('current',type=Path)
    for name in ('before-start','before-end','after-start','after-end'):
        r.add_argument('--'+name,required=True)
    for parser in (q,r):
        parser.add_argument('--property-id',required=True)
        parser.add_argument('--search-type',choices=('web','image','video','news'),required=True)
        parser.add_argument('--filter-profile',required=True)
    for name in ('search','export'):
        q=sub.add_parser(name); q.add_argument('bundle',type=Path)
        q.add_argument('--rule',default=''); q.add_argument('--prefix',default=''); q.add_argument('--observed',choices=('all','yes','no'),default='all')
        q.add_argument('--status',type=int,default=0); q.add_argument('--after',default=''); q.add_argument('--limit',type=int,default=100)
        if name=='export':
            q.add_argument('--output',type=Path,required=True); q.add_argument('--format',choices=('csv','json'),required=True)
    x=p.parse_args(argv)
    try:
        if x.action=='desktop':
            n.verify(x.bundle)
            import tkinter as tk
            root=None
            try:
                root=tk.Tk(); c.Center(root,x.bundle); root.mainloop()
                return 0
            except tk.TclError as exc:
                raise RuntimeError('Desktop unavailable: '+str(exc)) from exc
            finally:
                if root is not None:
                    try: root.destroy()
                    except tk.TclError: pass
        if x.action=='build': result=n.build(x.source,x.bundle,rendered=x.rendered,root=x.root)
        elif x.action=='import-engine': result=i.build(x.source,x.bundle)
        elif x.action=='import-job': result=i.import_job(x.database,x.bundle)
        elif x.action=='verify': result=n.verify(x.bundle)
        elif x.action=='verify-engine': result=i.verify(x.bundle)
        elif x.action=='evidence': result=c.detail(x.bundle,x.url)
        elif x.action=='compare': result=n.compare(x.bundle,x.baseline)
        elif x.action=='visibility': result=v.assess(ev.read_json(x.source))
        elif x.action=='visibility-compare': result=v.compare(ev.read_json(x.baseline),ev.read_json(x.current))
        elif x.action=='gsc-import':
            result=gsc.parse(gsc.read_csv(x.source),property_id=x.property_id,start=x.start,end=x.end,
                             search_type=x.search_type,filter_profile=x.filter_profile)
        elif x.action=='gsc-compare':
            result=gsc.compare(gsc.read_csv(x.baseline),gsc.read_csv(x.current),property_id=x.property_id,
                               search_type=x.search_type,filter_profile=x.filter_profile,
                               before_start=x.before_start,before_end=x.before_end,
                               after_start=x.after_start,after_end=x.after_end)
        else:
            result=c.search(x.bundle,x.rule,x.prefix,x.observed,x.status,x.after,x.limit)
            if x.action=='export':
                c.export_page(x.output,result['rows'],x.format)
                result={'exported_rows':len(result['rows']),'next_after':result['next_after']}
        print(json.dumps(result,indent=2,allow_nan=False))
        return 3 if result.get('state')=='unknown' else 0
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,ImportError,RecursionError,sqlite3.Error) as exc:
        print('Workstation operation failed: '+str(exc),file=sys.stderr); return 2


if __name__=='__main__': raise SystemExit(main())
