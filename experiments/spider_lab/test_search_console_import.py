import unittest
import hashlib
from search_console_import import parse, compare, HEADER

H = ','.join(HEADER)+'\n'
S = dict(property_id='sc-domain:example.com', search_type='web', filter_profile='unfiltered')

def p(body):
    return parse((H+body).encode(), start='2026-11-01', end='2026-11-07', **S)

class Tests(unittest.TestCase):
    def test_valid(self):
        r=p('"hello, world",1,3,33.33%,2.4\n')
        self.assertEqual(r['rows']['hello, world']['clicks'],1)
        self.assertEqual(r['coverage'],'unknown')
        self.assertEqual(r['source_sha256'],hashlib.sha256((H+'"hello, world",1,3,33.33%,2.4\n').encode()).hexdigest())
    def test_empty(self): self.assertEqual(p('')['row_count'],0)
    def test_invalid(self):
        for row in ('x,2,1,100%,1','x,0,0,0%,1','x,1,3,40%,1','x,1,3,33%,0','x,1,3,NaN%,1','x,1,3,33%,1e2','x,1,3,33%,1,extra','x,1,3,33%,1\nx,1,3,33%,1','"x\ny",1,3,33%,1','x,-1,3,0%,1'):
            with self.subTest(row=row), self.assertRaises(ValueError): p(row+'\n')
    def test_header(self):
        with self.assertRaises(ValueError): parse(b'Query,Clicks\nx,1',start='2026-11-01',end='2026-11-07',**S)
    def test_limit(self):
        with self.assertRaises(ValueError): p(''.join(f'q{i},1,1,100%,1\n' for i in range(1001)))
    def test_comparison(self):
        r=compare((H+'a,1,2,50%,3\nb,1,1,100%,1\n').encode(),(H+'a,2,4,50%,2\nc,1,1,100%,1\n').encode(),before_start='2026-11-01',before_end='2026-11-07',after_start='2026-11-08',after_end='2026-11-14',**S)
        self.assertEqual([(x['state'],x['click_delta']) for x in r['rows']],[('matched',1),('unknown',None),('unknown',None)])
        self.assertEqual(r['rows'][0]['position_delta'],'-1')
    def test_period(self):
        for start,end in [('2026-11-07','2026-11-13'),('2026-11-08','2026-11-15')]:
            with self.assertRaises(ValueError): compare(H.encode(),H.encode(),before_start='2026-11-01',before_end='2026-11-07',after_start=start,after_end=end,**S)

if __name__=='__main__': unittest.main()
