"""Bounded, offline comparison of paired supplied HTML observations."""
import json
from pathlib import Path

import atlas_lab as a
import sirr_discovery as d
import sirr_evidence as ev
import sirr_render as r

RULES = ('capture_unknown','status_changed','html_changed','text_changed','title_changed',
         'description_changed','headings_changed','language_changed','canonical_changed',
         'base_changed','jsonld_changed','links_added','links_removed',
         'robots_meta_changed','meta_noindex_added','meta_noindex_removed','hreflang_changed')
FIELDS = {'status':'status_changed','html_sha256':'html_changed','text_sha256':'text_changed','titles':'title_changed',
          'descriptions':'description_changed','heading_levels':'headings_changed',
          'html_lang':'language_changed','canonical':'canonical_changed',
          'canonical_references':'canonical_changed','base_reference':'base_changed','jsonld':'jsonld_changed'}


def load(path, root):
    pages={}; total=0
    with Path(path).open('rb') as stream:
        while raw:=stream.readline(a.MAX_LINE+1):
            total+=len(raw)
            if len(raw)>a.MAX_LINE or total>ev.MAX_INPUT or len(pages)>=d.MAX_PAGES:
                raise ValueError('Paired snapshot budget exceeded')
            row,_=a.parse(raw); address=row[0]; obs=json.loads(raw)
            if d.url(address)!=address or d.origin(address)!=d.origin(root) or address in pages:
                raise ValueError('Unsupported or duplicate paired URL')
            pages[address]={'url':address,'status':row[1],'html':obs.get('html')}
    if root not in pages: raise ValueError('Missing paired root')
    return pages


def metadata(body):
    p=a.Metadata(); p.feed(body); p.close()
    return p.directives- {''}, sorted((label,href) for kind,label,href in p.links if kind=='alternate')


def compare(raw, rendered, root):
    if a.url(root)!=root or d.url(root)!=root: raise ValueError('Unsupported paired root')
    left,right=load(raw,root),load(rendered,root)
    if left.keys()!=right.keys(): raise ValueError('Paired URL scope differs; supply explicit unknown observations')
    def manifest(pages):
        return {'schema':'sirr-discovery-input/1','root':root,'pages':list(pages.values())}
    base=r.compare(manifest(left),manifest(right)); rows={}
    for url,item in base['pages'].items():
        if item['state']=='unknown':
            rows[url]={'rules':['capture_unknown'],'links_added':[],'links_removed':[]}
            continue
        flags={FIELDS[k] for k in item['changes'] if k in FIELDS}
        for key in ('links_added','links_removed'):
            if item[key]: flags.add(key)
        x,hx=metadata(left[url]['html']); y,hy=metadata(right[url]['html'])
        if x!=y: flags.add('robots_meta_changed')
        if bool(x&{'noindex','none'})!=bool(y&{'noindex','none'}):
            flags.add('meta_noindex_added' if y&{'noindex','none'} else 'meta_noindex_removed')
        if hx!=hy: flags.add('hreflang_changed')
        rows[url]={'rules':sorted(flags),'links_added':item['links_added'],'links_removed':item['links_removed']}
    return {'schema':'sirr-render-delta/1','root':root,'summary':base['summary'],'pages':rows,
            'limitations':['Supplied paired captures, not proof of JavaScript causation.','Meta robots cues only; HTTP header directives not compared.','Hreflang compares literal declarations; links follow the core restricted URL profile.','Missing captures remain unknown. No browser execution or network acquisition.']}
