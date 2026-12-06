# SIRR SPIDER PRO — controlled integration lab

Experimental source-only prototype, independent of the installed crawler. It generates its own linked HTML fixture, binds an ephemeral IPv4 loopback server, and downloads pages using actual HTTP sockets. There is no public-target option. Do not expose the server to the network or use this experiment as a replacement for the existing authorized HTTPS collector.

## Reproduce

From this directory, using Python 3.10 or newer:

```sh
python -m unittest -v
python spider_lab.py --pages 500 --workers 1 --database trial-1.db --output trial-1.json
python spider_lab.py --pages 500 --workers 4 --database trial-4.db --output trial-4.json
python spider_lab.py --pages 500 --workers 8 --database trial-8.db --output trial-8.json
```

Use fresh output and database paths for each trial. No extra runtime dependency. Tests require permission to bind and connect to loopback sockets. The maximum configured fixture size is 500 pages and eight client workers; one robots request is additional. The lab recognizes only the exact generated permissive robots document, rejects unexpected policy, restricts links to the generated path set, never follows redirects, and stops dispatching new batches after an observed failure. Committed reservations precede HTTP operations. Captures include title, body, SHA-256 and deduplicated internal edges; the fixture verifies exact body identity and server-side request counts. This is not a general-purpose robots parser, crash-recovery implementation, or a security boundary against hostile local code.

## Local validation

Linux, Python 3.13.5, SQLite 3.46.1. All nine integration tests passed. The initial eight-worker benchmark timed out; the fixture's listen backlog and handler timeout were adjusted before the final tests and measurements.

Nine final 500-page trials (three per worker configuration) completed, totaling 4,500 page GETs plus nine robots GETs. All 4,500 captured bodies matched expected fixture content and stored hashes, with zero duplicate page requests and no requests outside the generated fixture. Each database was reopened read-only, passed SQLite integrity_check, and had its 500 stored body hashes recalculated.

| Workers | Median crawl seconds |
|---:|---:|
| 1 | 2.548896181 |
| 4 | 0.831791274 |
| 8 | 0.553500692 |

These are measurements of a generated local site with a 2 ms handler delay and small HTML bodies. Crawl timing includes database reservations, HTTP, HTML extraction and storage, excluding server setup and final verification. No connection reuse, public HTTPS performance, strict total deadline, real-world site completeness, broad SEO analysis, distributed recovery or competitor superiority is demonstrated.

## Integration gate

The existing production-facing collector and its 25-request cap remain unchanged. This lab lives outside the packaged modules and default offline unit-test directory. The v0.26 OBSERVATORY draft still requires a complete 414-test regression run. Before production-facing crawler changes, complete that gate and separately review authenticated TLS, public DNS/IP pinning, shared per-origin scheduling, robots policy, backpressure, streaming resource limits, recovery and comparative test design.
