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


## Phase II — verified loopback HTTPS and 10,000-page trial

The independent network_lab.py experiment uses an ephemeral loopback HTTPS fixture with an IP-address SAN in a temporary self-signed certificate. The client explicitly trusts that certificate, retains hostname verification, and requires TLS 1.2 or newer. Requires the local OpenSSL executable for fixture certificate generation; no new packaged dependency. The generated private key remains in a temporary directory and is not published. The lab uses up to eight thread-local persistent HTTP/1.1 connections and a shared monotonic admission pacer (1–500 admissions per second). This admission spacing is not a guarantee of wire-arrival spacing. No arbitrary target is accepted. The 500/s ceiling is strictly for this generated loopback fixture, not a recommended public-site rate.

Run from this directory with fresh paths:

```sh
python -m unittest -v test_network_lab
python network_lab.py --pages 10000 --workers 8 --rate 500 --database tls.db --output tls.json
python network_lab.py --pages 500 --workers 8 --rate 500 --database reuse.db --output reuse.json
python network_lab.py --pages 500 --workers 8 --rate 500 --no-reuse --database no-reuse.db --output no-reuse.json
```

Local Linux/Python 3.13.5/SQLite 3.46.1 results: all nine new network integration tests passed (1.089 s). A single 10,000-page trial completed in 25.624359877 seconds, including 10,001 successful HTTP GETs over eight TLS connections, zero duplicate page requests, all 10,000 body and title checks passed, and minimum observed admission gap 0.002016003 seconds. Reopened database read-only; SQLite integrity_check returned ok, all 10,000 page hashes and bodies matched again, and all 10,001 request records were observed. Database file 4,096,000 bytes. One matched 500-page comparison at the same worker/rate settings: reuse 8 TLS connections in 1.263869162 s; no reuse 501 TLS connections in 1.459329410 s. These are single controlled trials, not general throughput benchmarks. Untrusted certificate rejection, shared pacing, 503 backpressure, redirect refusal, scope and input limits were tested.

No public HTTPS crawling, public DNS/IP pinning, general robots policy parser, adaptive concurrency, strict end-to-end deadline or restart/recovery is implemented in this lab. The packaged crawler and its 25-request cap are unchanged. The full v0.26 regression gate remains outstanding. This draft is not production-ready.
