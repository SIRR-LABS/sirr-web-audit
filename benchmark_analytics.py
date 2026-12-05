"""Reproducible synthetic local analytics benchmark; no network requests."""
import argparse
import json
import platform
import statistics
import tempfile
import time
from pathlib import Path

import sirr_analytics as a
import sirr_evidence as e
import sirr_intelligence as i


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--records', type=int, default=5000, choices=(100, 1000, 5000))
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp)/'synthetic.db'
        i.init(db_path)
        # Preload a synthetic valid chain in one transaction. This is not an ingestion benchmark.
        with i.connect(db_path, write=True) as db:
            previous = i.GENESIS
            for n in range(1, args.records+1):
                url = f'https://site-{(n-1)%20:02d}.example/'
                report = {'tool':'SIRR WEB AUDIT','version':'0.1.0','requested_url':url,'final_url':url,
                          'status':503 if n%17==0 else 200,'https':True,
                          'metadata':{'title':'Synthetic fixture','noindex_detected':False,'canonical_matches_final_url':True},
                          'security_headers':{'content-security-policy':{'present':True,'value':"default-src 'none'"}}}
                sealed = e.seal(report)
                stamp = '2026-01-01T00:00:00+00:00'
                digest = i.chain_hash(n,stamp,url,sealed['sha256'],previous)
                db.execute('INSERT INTO observations VALUES(?,?,?,?,?,?)',(n,stamp,url,e.canonical(sealed).decode('ascii'),previous,digest))
                previous = digest
        runs = []
        for _ in range(3):
            start = time.perf_counter()
            with i.connect(db_path) as db:
                result = a.reliability(db,args.records)
            runs.append(time.perf_counter()-start)
            assert result['total']['samples']==args.records and result['integrity']['head_sha256']==previous
        print(json.dumps({'workload':'preloaded synthetic history; read-only full verification and analytics',
                          'python':platform.python_version(),'platform':platform.platform(),
                          'records':args.records,'targets':len(result['targets']),'runs_seconds':[round(x,4) for x in runs],
                          'median_seconds':round(statistics.median(runs),4),'database_bytes':db_path.stat().st_size,
                          'note':'Local measurements only; not a competitor comparison or production throughput benchmark.'},indent=2))


if __name__ == '__main__':
    main()
