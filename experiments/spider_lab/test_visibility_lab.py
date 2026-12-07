import copy
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import visibility_lab as v
import workstation_cli as w


def plan(ident, surface='organic', **kw):
    return dict(id=ident, query='query '+ident, surface=surface, provider='fixture',
                locale='en-US', profile='desktop-v1', depth=5 if surface=='organic' else None, **kw)


def observation(ident, *urls):
    return dict(id=ident, state='complete', urls=list(urls), evidence_ref='fixture:'+ident)


def snapshot(plans, rows, date='2026-12-05T12:00:00Z'):
    return dict(schema='sirr-visibility-input/1', target_host='example.com', captured_at=date, plan=plans, observations=rows)


class VisibilityTests(unittest.TestCase):
    def test_presence_and_position(self):
        report=v.assess(snapshot([plan('a')],[observation('a','https://other.example/','https://example.com/page','https://example.com/page')]))
        row=report['cases'][0]; self.assertEqual(row['first_position'],2)
        self.assertEqual(row['matching_urls'],['https://example.com/page'])
        self.assertEqual(report['groups'][0]['sample_presence_pct'],100)

    def test_unknown_and_absent_distinct(self):
        report=v.assess(snapshot([plan(x) for x in 'abcd'],[observation('a','https://example.com/'),observation('b'),dict(id='c',state='unknown',urls=None,evidence_ref=None)]))
        g=report['groups'][0]; self.assertEqual((g['present'],g['absent'],g['unknown']),(1,1,2))
        self.assertEqual((g['coverage_pct'],g['sample_presence_pct']),(50,50))

    def test_no_observations(self):
        g=v.assess(snapshot([plan('a')],[]))['groups'][0]
        self.assertIsNone(g['sample_presence_pct']); self.assertEqual(g['coverage_pct'],0)

    def test_exact_host(self):
        urls=['https://example.com.evil.test/','https://sub.example.com/','https://evil-example.com/']
        self.assertEqual(v.assess(snapshot([plan('a')],[observation('a',*urls)]))['cases'][0]['state'],'absent')

    def test_answer_unranked_and_grouped(self):
        report=v.assess(snapshot([plan('a'),plan('b','answer_citations')],[observation('a'),observation('b','https://example.com/')]))
        self.assertIsNone(report['cases'][1]['first_position']); self.assertEqual(len(report['groups']),2)

    def test_profile_separation(self):
        a,b=plan('a'),plan('b'); b['profile']='mobile-v1'
        self.assertEqual(len(v.assess(snapshot([a,b],[]))['groups']),2)

    def test_matched_comparison(self):
        plans=[plan(x) for x in 'abcde']; hit='https://example.com/'; other='https://other.example/'
        a=snapshot(plans,[observation('a'),observation('b',hit),observation('c',other,hit),observation('d')])
        b=snapshot(list(reversed(plans)),[observation('a',hit),observation('b'),observation('c',hit),observation('d'),observation('e',hit)],'2026-12-06T12:00:00Z')
        r=v.compare(a,b); self.assertEqual(r['state'],'partial')
        self.assertEqual(r['counts'],dict(gained=1,lost=1,retained=1,still_absent=1,unknown=1))
        self.assertEqual(r['cases'][2]['position_delta'],-1)
        self.assertIsNone(r['cases'][4]['position_delta'])

    def test_changed_scope_unknown(self):
        a=snapshot([plan('a')],[]); b=copy.deepcopy(a); b['plan'][0]['profile']='other'
        self.assertEqual(v.compare(a,b)['state'],'unknown')

    def test_bad_chronology(self):
        a=snapshot([plan('a')],[])
        with self.assertRaises(ValueError): v.compare(a,a)

    def test_invalid_observations(self):
        for rows in ([observation('a'),observation('a')],[observation('other')],
                     [dict(id='a',state='unknown',urls=[],evidence_ref=None)],
                     [observation('a',*['https://example.com/']*6)],
                     [observation('a','https://example.com@evil.test/')],
                     [observation('a','file:///etc/passwd')]):
            with self.subTest(rows=rows),self.assertRaises(ValueError): v.assess(snapshot([plan('a')],rows))

    def test_duplicate_plan_and_budget(self):
        with self.assertRaises(ValueError): v.assess(snapshot([plan('a'),plan('a')],[]))
        with patch.object(v,'MAX_CASES',1),self.assertRaises(ValueError): v.assess(snapshot([plan('a'),plan('b')],[]))

    def test_cli_and_source_preservation(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'input.json'; p.write_text(json.dumps(snapshot([plan('a')],[observation('a')]))); before=p.read_bytes()
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(w.main(['visibility',str(p)]),0)
            self.assertEqual(json.loads(out.getvalue())['groups'][0]['absent'],1)
            self.assertEqual(before,p.read_bytes())
            p.write_text('{"schema":1,"schema":2}')
            with contextlib.redirect_stderr(io.StringIO()): self.assertEqual(w.main(['visibility',str(p)]),2)
