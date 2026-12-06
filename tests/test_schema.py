import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sirr_schema as s

ROOT = 'https://example.com/'


def cls(name, parent=None):
    out = {'@id':'schema:'+name,'@type':'rdfs:Class'}
    if parent:
        out['rdfs:subClassOf']={'@id':'schema:'+parent}
    return out


def prop(name, domain, range_):
    return {'@id':'schema:'+name,'@type':'rdf:Property',
            'schema:domainIncludes':{'@id':'schema:'+domain},
            'schema:rangeIncludes':{'@id':'schema:'+range_}}


def vocab():
    return {'@graph':[cls('Thing'),cls('Person','Thing'),cls('Organization','Thing'),
                      cls('Employee','Person'),cls('Text'),cls('Role'),
                      prop('name','Thing','Text'),prop('employee','Organization','Person')]}


def manifest(obj=None, raw=None, status=200):
    text = raw if raw is not None else json.dumps(obj)
    return {'schema':'sirr-discovery-input/1','root':ROOT,
            'pages':[{'url':ROOT,'status':status,'html':'<script type="application/ld+json">'+text+'</script>'}]}


def check(**kw):
    return s.analyze(manifest({'@context':'https://schema.org',**kw}),vocab())


def codes(report):
    return {f['id'] for f in report['findings']}


class SchemaTests(unittest.TestCase):
    def test_inheritance(self):
        self.assertEqual(codes(check(**{'@type':'Organization','name':'A','employee':{'@type':'Employee'}})),set())

    def test_unknown_terms(self):
        self.assertEqual(codes(check(**{'@type':'NotInVocabulary','typo':'x'})),{'SCHEMA-004','SCHEMA-006'})

    def test_domain(self):
        r=check(**{'@type':'Person','employee':{'@type':'Employee'}})
        self.assertEqual(codes(r),{'SCHEMA-007'})
        self.assertEqual(r['findings'][0]['severity'],'advisory')

    def test_range(self):
        self.assertEqual(codes(check(**{'@type':'Organization','employee':{'@type':'Organization'}})),{'SCHEMA-008'})

    def test_text_and_ref_allowed(self):
        self.assertEqual(codes(check(**{'@type':'Organization','employee':['A',{'@id':'#a'},{'@type':'Role'}]})),set())

    def test_custom_context_unknown(self):
        r=s.analyze(manifest({'@context':{'@vocab':'https://example.com/'},'@type':'Person','bad':1}),vocab())
        self.assertEqual(codes(r),{'SCHEMA-002'})
        self.assertEqual(r['pages'][ROOT]['checked_nodes'],0)

    def test_nested_context(self):
        r=check(**{'@type':'Organization','employee':{'@context':'https://external.example/','@type':'Organization'}})
        self.assertEqual(codes(r),{'SCHEMA-002'})

    def test_unbound_prefix(self):
        self.assertEqual(codes(check(**{'@type':'schema:Person'})),{'SCHEMA-003'})

    def test_absolute_terms(self):
        r=s.analyze(manifest({'@type':'https://schema.org/Person','https://schema.org/name':'A'}),vocab())
        self.assertEqual(codes(r),set())

    def test_graph(self):
        r=check(**{'@graph':[{'@type':'Person','name':'A'},{'@type':'Organization','employee':{'@type':'Person'}}]})
        self.assertEqual(codes(r),set())

    def test_malformed(self):
        for value in ('{"x":1,"x":2}', '{bad', '{"x":1e999}'):
            with self.subTest(value=value):
                r=s.analyze(manifest(raw=value),vocab())
                self.assertEqual(codes(r),{'SCHEMA-001'})

    def test_unknown_capture(self):
        r=s.analyze(manifest({},status=404),vocab())
        self.assertEqual(r['pages'][ROOT],{'state':'unknown'})

    def test_cycle(self):
        v=vocab(); v['@graph'][0]['rdfs:subClassOf']={'@id':'schema:Person'}
        self.assertEqual(codes(s.analyze(manifest({'@context':'https://schema.org','@type':'Person','name':'A'}),v)),set())

    def test_duplicate_class(self):
        v=vocab(); v['@graph'].append(cls('Thing'))
        with self.assertRaises(ValueError): s.vocabulary(v)

    def test_budget(self):
        with patch.object(s.s,'MAX_OBSERVATIONS',2),self.assertRaises(ValueError):
            check(**{'@type':'Organization','employee':{'@type':'Employee'}})

    def test_fingerprint(self):
        m=manifest({'@context':'https://schema.org','@type':'Person'}); v=vocab()
        a=s.analyze(m,v)
        self.assertEqual(a,s.analyze(m,v))
        v['@graph'].append(cls('Extra'))
        self.assertNotEqual(a['vocabulary_sha256'],s.analyze(m,v)['vocabulary_sha256'])

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'out.json'; out.write_text('keep')
            with patch.object(s.e,'read_json',side_effect=[manifest({}),vocab()]):
                self.assertEqual(s.main(['manifest.json','--vocabulary','vocab.json','--output',str(out)]),2)
            self.assertEqual(out.read_text(),'keep')

    def test_mixed_unknown_type_no_domain_advisory(self):
        r=check(**{'@type':['Person','Missing'],'employee':{'@type':'Person'}})
        self.assertEqual(codes(r),{'SCHEMA-004'})
