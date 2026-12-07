"""Offline CLI boundary tests for Search Console imports."""
import contextlib
from decimal import localcontext
import io
import json
from pathlib import Path
import tempfile
import unittest

import search_console_import as gsc
import workstation_cli as w

HEADER = ','.join(gsc.HEADER)+'\n'
SCOPE = ['--property-id','sc-domain:example.com','--search-type','web','--filter-profile','unfiltered']
PERIOD = ['--start','2026-11-01','--end','2026-11-07']
COMPARE = ['--before-start','2026-11-01','--before-end','2026-11-07','--after-start','2026-11-08','--after-end','2026-11-14']

class GSCCLITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def file(self,name,body):
        path = self.root/name
        path.write_bytes(body)
        return str(path)

    def cli(self,args):
        out,err=io.StringIO(),io.StringIO()
        with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
            status=w.main(args)
        return status,out.getvalue(),err.getvalue()

    def test_import_bom_crlf_and_quoted_query(self):
        raw=('\ufeff'+HEADER+'"quoted, query",1,3,33.33%,2.4\n').replace('\n','\r\n').encode('utf-8')
        path=self.file('Queries.csv',raw)
        code,out,err=self.cli(['gsc-import',path,*SCOPE,*PERIOD])
        self.assertEqual((code,err),(0,''))
        report=json.loads(out)
        self.assertEqual(report['rows']['quoted, query']['impressions'],3)
        self.assertEqual(report['provenance'],'caller_supplied_unverified')
        self.assertEqual(Path(path).read_bytes(),raw)

    def test_compare_preserves_unknown_and_delta(self):
        before=self.file('before.csv',(HEADER+'both,1,3,33.33%,3\nmissing,1,1,100%,1\n').encode())
        after=self.file('after.csv',(HEADER+'both,2,3,66.67%,2\nnew,1,1,100%,1\n').encode())
        code,out,err=self.cli(['gsc-compare',before,after,*SCOPE,*COMPARE])
        self.assertEqual((code,err),(0,''))
        report=json.loads(out)
        self.assertEqual(report['counts'],{'before_rows':2,'after_rows':2,'matched':1,'unknown':2})
        self.assertEqual(report['rows'][0]['position_delta'],'-1')
        self.assertIsNone(report['rows'][1]['click_delta'])
        self.assertIsNone(report['rows'][2]['impression_delta'])

    def test_bounded_input_and_malformed_header(self):
        bad=self.file('bad.csv',b'"unterminated')
        big=self.root/'large.csv'
        with big.open('wb') as stream: stream.truncate(gsc.MAX_BYTES+1)
        for path in (bad,str(big),str(self.root),str(self.root/'missing.csv')):
            with self.subTest(path=path):
                code,out,err=self.cli(['gsc-import',path,*SCOPE,*PERIOD])
                self.assertEqual((code,out),(2,''))
                self.assertIn('Workstation operation failed:',err)

    def test_decimal_precision_independent_of_caller(self):
        path=self.file('precision.csv',(HEADER+'x,123456789123456,987654321987654,12.50%,123456789.123456\n').encode())
        with localcontext() as ctx:
            ctx.prec=3
            code,out,err=self.cli(['gsc-import',path,*SCOPE,*PERIOD])
        self.assertEqual((code,err),(0,''))
        self.assertEqual(json.loads(out)['rows']['x']['average_position'],'123456789.123456')

if __name__=='__main__': unittest.main()
