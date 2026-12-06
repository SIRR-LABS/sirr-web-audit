# SIRR WEB AUDIT

**Version 0.26.0 — local multi-project observatory development build**

A lightweight, read-only public website inspection tool by [SIRR LABS](https://sirr.network/). It uses the Python standard library, requires no API credentials, and produces local JSON or self-contained HTML reports. This is independently written code, not a copy of any private SIRR LABS production system.

## Quick start

Python 3.10 or newer. No third-party runtime packages are needed.

```powershell
python sirr_web_audit.py https://example.com/ --format json --output report.json
python sirr_web_audit.py https://example.com/ --format html --output report.html
python sirr_web_audit.py --help
```

Replace the example URL with a public website you are authorized to inspect. Use `python3` on systems where that is the Python executable. An existing output file is never overwritten. The report may contain information supplied by the target; review it before sharing.

## Checks

| Area | Observation |
|---|---|
| HTTP | Response status, HTTPS, bounded same-host redirects |
| Security headers | Presence and observed values of eight common headers |
| HTML | Title, descriptions, H1 count, canonical links, viewport, Open Graph |
| Structured data | JSON-LD block count and JSON object/array parsing |
| Robots | Estimated rules for six named search/AI crawler agents; declared sitemap URLs |
| Sitemap | Conventional `/sitemap.xml`, XML format, entry count and duplicate/empty locations |
| Reporting | JSON and escaped, standalone HTML |

## Operating boundaries

- Three initial GET requests: the selected page, `/robots.txt` and `/sitemap.xml`; each request can follow at most five same-host redirects. HTTPS downgrade and cross-host redirects are refused. There is no recursive crawl.
- Only public unicast addresses and default HTTP(S) ports are accepted. DNS answers are checked before each connection, and the selected numeric address is used for the connection while preserving the requested hostname and TLS certificate verification. Only the first returned address is tried. No authentication, proxy configuration, query strings or fragments are supported.
- Responses are capped at 1,000,000 bytes; compressed responses are not parsed. The configurable socket timeout is not a total wall-clock deadline or DNS timeout. This tool is designed for local CLI use, not as an internet-facing service for arbitrary user input.
- Robots estimates use Python's local parser; crawler-specific matching and actual network access can differ. No bot impersonation is performed. Sitemap child URLs are not fetched. Only UTF-8 content is supported.
- Header presence, JSON syntax and metadata are observations, not a penetration test, a complete schema validator or evidence of search indexing, ranking, AI citations or security compliance. JavaScript is not rendered. The requested URL must be supplied explicitly, and access to systems must be authorized.

## SIRR EVIDENCE — regression analysis and quality gates

Version 0.2.0 adds a separate, offline evidence engine; the original capture CLI remains at version 0.1.0. No extra network requests or runtime packages are required.

Capture a baseline and a candidate at two different times, for a site you are authorized to inspect:

```powershell
python sirr_web_audit.py https://example.com/ --output baseline.json
python sirr_evidence.py seal baseline.json --output baseline.sealed.json
python sirr_evidence.py verify baseline.sealed.json
# After an authorized deployment, capture again:
python sirr_web_audit.py https://example.com/ --output candidate.json
python sirr_evidence.py compare baseline.sealed.json candidate.json --fail-on warning --format html --output changes.html
```

Evaluate a public landing page against explicit requirements:

```powershell
python sirr_evidence.py check candidate.json --indexable --require-header content-security-policy --require-header strict-transport-security --require-bot Googlebot --output policy.json
```

| Command | Function |
|---|---|
| seal | Deterministic SHA-256 digest over a versioned JSON envelope |
| verify | Check envelope schema and digest consistency |
| compare | Before/after field-level comparison of the same requested URL, grouped by high, warning and info |
| check | Evaluate HTTPS, HTTP success and optional canonical, noindex, title, header and crawler requirements |

The comparison engine covers 48 named observations, including eight header presence/value pairs, six crawler estimates, metadata and sitemap signals. It distinguishes missing observations from false values. A policy gate fails on either a failed or missing required observation. The default compare gate fails on high-severity changes; use `--fail-on warning` for a stricter gate. The HTML view is self-contained and escapes report text. Exit codes: 0 = completed and gate passed (where applicable), 1 = gate failed, 2 = input/output or verification error.

SHA-256 digests provide consistency checks, **not authentication or non-repudiation**. An actor who can modify the evidence can also recompute its digest; retain trusted baseline digests independently. Reports and HTML can contain target-supplied text. This is not a forensic chain-of-custody system, vulnerability certification or proof of indexing. Severity is a heuristic for reviewing changes, not a CVSS rating. Only explicit bot requirements are checked; blocking an AI training crawler may be intentional. Header checks assess presence, not directive strength. The tools reject duplicate JSON keys, non-finite constants and inputs exceeding 8 MB; they do not overwrite existing reports.

The original 15 tests plus 15 evidence-engine tests cover offline fixtures, mocked transports, digest consistency, malformed input, policy gates, regression detection, CLI exit codes and escaping. Live network integration and independent review remain outstanding.

## SIRR INTELLIGENCE — persistent evidence history

Version 0.3.0 adds a local SQLite repository for audit observations. The capture and evidence modules retain their original versions. No new network requests or runtime dependencies.

```powershell
python sirr_intelligence.py --db history.db init
python sirr_intelligence.py --db history.db ingest baseline.json
python sirr_intelligence.py --db history.db ingest candidate.json
python sirr_intelligence.py --db history.db summary
python sirr_intelligence.py --db history.db timeline https://example.com/ --limit 20
python sirr_intelligence.py --db history.db verify
python sirr_intelligence.py --db history.db export 1
```

Each ingestion accepts a plain or sealed audit report, stores its verified evidence envelope, and compares it against the most recent prior observation of the exact same requested URL. Separate URLs remain separate targets. Repeated reports are retained as distinct import events; timestamps are UTC import times, not independently verified capture times. The summary shows the latest observation for each target, and timelines are newest-first. Summary and timeline limits range from 1 to 500. All CLI commands emit JSON to stdout on success and return 0; errors return 2. Export emits a sealed evidence envelope, which may be redirected to a new local file.

The history links SHA-256 digests across records. Verification checks SQLite quick_check, record sequence, previous-hash links, target consistency and evidence digests. Ingestion uses an immediate transaction and verifies existing history before adding a record. Read commands open the database read-only. Initialization refuses to replace an existing file.

Retain the chain head returned by `verify` independently, and compare it later using `verify --expected-head DIGEST` when checking that exact checkpoint. A valid append changes the head. Without a trusted checkpoint, a writer who can modify the database can truncate or recompute the chain. This is an integrity consistency mechanism, not immutable storage, a digital signature or forensic authentication.

Use a trusted local directory and do not open databases from untrusted sources. The file is not encrypted; protect it and its backups using OS permissions, particularly on Windows where POSIX file modes do not enforce ACLs. Keep reports and databases out of public Git repositories. Full history verification runs before ingestion and reporting; this favors integrity checks over high-volume performance. A large database can be slow. No daemon, live monitoring, scheduling, remote access or interactive dashboard is installed by this module.

The full offline suite now contains 45 tests (15 capture, 15 evidence, 15 history). It includes real temporary SQLite databases, transactional rollback, independent target histories, repeat observations, tamper detection, read-only access, export and checkpoint verification.

## SIRR INTELLIGENCE TERMINAL — interactive offline dashboard

Version 0.4.0 adds a portable HTML terminal generated from the verified local SQLite history. It uses no hosted server, external JavaScript libraries or additional network requests.

```powershell
python sirr_terminal.py --db history.db --output terminal.html --limit 100
```

Open the resulting local HTML file in a browser with JavaScript enabled. The terminal includes a database overview, target and severity filters, text search over observation identifiers/URLs/statuses/times/change IDs, chronological observation controls, and an inspector with regression details, the captured report and evidence digests.

The database is opened read-only and fully verified before export. The snapshot contains the newest 1–500 records globally (default 100); comparisons use the previous observation of the same URL, even when it falls outside the exported window. The 8 MB serialized data limit prevents oversized exports; lower the limit when needed. Existing output files are not overwritten.

The HTML uses a hash-restricted Content Security Policy, escaped JSON and text-only DOM insertion for captured content. It is not a security sandbox or an authentication mechanism. The export contains report data in plaintext: keep it private, open only trusted exports, and do not publish it with real operational data. The snapshot is not live monitoring, and its integrity status describes the database at export time. No background scheduler, live server, or automatic alerts are installed.

Testing: the full suite now contains 54 local tests (45 existing plus 9 terminal tests). The generated synthetic dashboard was also exercised in headless Chromium using the generated HTML content, with working filters, search, timeline selection and inspector, no page errors and no external network requests. Direct local-file navigation was blocked by the test environment, so that launch mode was not independently tested.

## SIRR SENTINEL — opt-in monitoring and local incident journal

Version 0.5.0 introduces a single-run scheduler command for explicitly registered, authorized HTTPS targets. Nothing runs continuously or automatically upon installation. Back up your trusted local history database before initializing the additional monitoring tables.

```powershell
python sirr_intelligence.py --db history.db init
python sirr_sentinel.py --db history.db setup
python sirr_sentinel.py --db history.db register https://example.com/ --interval 3600 --indexable --require-header content-security-policy
python sirr_sentinel.py --db history.db status
# Only for a website you are authorized to monitor:
python sirr_sentinel.py --db history.db run --allow-network
python sirr_sentinel.py --db history.db alerts --limit 50
python sirr_sentinel.py --db history.db pause https://example.com/
python sirr_sentinel.py --db history.db resume https://example.com/
```

The initialization command for the history database is only needed for a new database. Run Sentinel setup once per database; it refuses to replace existing tables. Registration accepts up to 20 distinct normalized HTTPS URLs. Intervals are 900–604800 seconds, measured from the last reserved attempt, with a 120-second global gap between attempts in the same database. Each explicit run processes at most one due target, using the existing bounded capture CLI and a 90-second subprocess timeout. The timeout covers the worker, not the entire database operation. There are at most 18 GET attempts per capture (three initial resources, at most five redirects each). No retries, parallel crawler, credentials, proxy configuration or bot impersonation are added. The original network safety restrictions remain.

Attempt reservation is committed before capture. A later eligible claim marks unfinished attempts abandoned; stale results are rejected. A paused target is excluded from future claims, but pausing does not cancel an already started capture. Scheduling relies on the host wall clock; maintain accurate time. These controls apply per database, not across independent databases or other programs.

Successful captures are stored in the existing observation history and compared with the previous observation of the same URL. The optional indexability, header and crawler checks use the existing evidence policy evaluator. A failed or unknown required signal opens a local incident; subsequent failures do not emit duplicate opening events. An observed pass resolves that incident. Transport or worker failure has a separate incident; failures do not fabricate observation records. The alerts command reads the local transition journal. It does not send email, Telegram or webhooks. Changes not covered by explicit policy requirements remain available in the ordinary regression comparison. An incident is an observed condition, not a confirmed vulnerability.

Sentinel adds operational tables to the local history database; those tables are not covered by the observation hash chain. Keep the database and reports private, back up the database using appropriate SQLite backup procedures, and use a trusted directory. There is no background daemon, scheduler installation, remote endpoint or recurring automation in this release. Do not enable periodic external scheduling before testing network behavior on your authorized systems and reviewing its safeguards.

Sentinel exit codes: 0 = completed, not due or administrative command successful; 1 = capture failed; 2 = invalid invocation or operational error. A completed capture can include failing policy checks; inspect the returned policy and incident journal. The full suite contains 66 local tests, including 12 new scheduling, incident, timeout and failure-path tests. A live audit attempt in the development environment failed at DNS resolution; live network integration and independent security review remain outstanding.

## SIRR ANALYTICS — historical reliability and deployment gates

Version 0.6.0 adds read-only analytics over verified evidence history. No network expansion or new dependencies.

```powershell
python sirr_analytics.py --db history.db reliability --limit 5000
python sirr_analytics.py --db history.db incidents
python sirr_analytics.py --db history.db deployment --before 1 --before 2 --after 3 --after 4 --indexable --require-header content-security-policy --fail-on warning
python benchmark_analytics.py --records 5000
```

The reliability command analyzes the newest 1–5,000 imported observations (default 1,000) and reports per-target and aggregate HTTP outcomes, unknown status counts, high/warning regression-record counts and observation coverage across policy fields. Earlier observations of the same URL are used for comparison, including those outside the selected window. The HTTP success percentage excludes unknown HTTP statuses and is a **sample proportion, not uptime**; failed captures do not produce observations. Coverage measures field presence, not security, semantic validity or indexability.

The incidents command checks the Sentinel transition journal against current open incidents, reports attempted-capture counts, open incident ages and observed spans between opening and recovery attempts, including median and maximum span. These are **attempt-start intervals, not actual outage duration or MTTR**. It handles up to 100,000 events and distinguishes missing Sentinel initialization from inconsistent state. The operational tables are not cryptographically authenticated or covered by the observation hash chain. The optional `--as-of` argument supplies the reference timestamp for open ages; it does not reconstruct historical state.

The deployment command compares two explicit sets of 1–100 stored record IDs each, paired by exact requested URL. It rejects duplicate targets, missing records and reversed import order. A missing baseline/candidate, failed or unknown required candidate policy, or regression at the chosen severity threshold fails the gate. The default threshold is high; warning is stricter. HTTP success and HTTPS are always required. Optional indexability, header and bot requirements use the existing policy evaluator. The output includes record IDs, evidence digests, changed signal IDs and policy results without repeating all raw report content. It does not capture new data or deploy software. Import order is not independently verified capture order.

All three commands verify the existing observation chain before analysis and open the database read-only. They return 0 for successful analysis or a passed deployment gate, 1 for a failed gate, and 2 for errors. Full chain verification is still proportional to total database history; the analytics window is not a bound on verification time. Use trusted local databases and retain independent checkpoints.

### Reproducible local benchmark

The benchmark preloads a synthetic valid history in a temporary database, then measures three read-only verification-and-analytics runs. A local Python 3.13.5 Linux x86-64 run over 5,000 synthetic records and 20 targets measured 0.6418, 0.6318 and 0.6473 seconds (median 0.6418 seconds; database 4,038,656 bytes). This is not a capture, ingestion, production-scale or competitor performance benchmark.

The full offline suite now passes 84 tests (66 previous plus 18 analytics tests). Existing capture, evidence, database, terminal and Sentinel modules are unchanged. Live network integration, large-report stress tests, independently verified uptime measurements and independent security review remain outstanding.

## SIRR DIAGNOSTICS — evidence-linked diagnostic rules

Version 0.7.0 adds 32 named rules across HTTP, security headers, page metadata, structured data, robots, sitemaps and optional search-AI crawler policy. It analyzes an existing raw or sealed audit report offline; it does not add network requests.

```powershell
python sirr_diagnostics.py baseline.json --profile public --fail-on warning --strict-unknown --output diagnostics.json
python sirr_diagnostics.py baseline.json --profile security --output security.json
python sirr_diagnostics.py baseline.json --require-search-ai --format sarif --output diagnostics.sarif
```

The public profile includes 29 rules; the security-only profile includes 11. The optional search-AI requirement adds three rules (OAI-SearchBot, Claude-SearchBot, PerplexityBot) to either profile. The rules do not require permission for AI training crawlers. The public profile assumes an intended indexable page and self-canonical preference; choose the security profile for pages intentionally excluded from search.

| Rule family | Count | Scope |
|---|---:|---|
| HTTP | 3 | Status, HTTPS observation, redirect count |
| SEC | 8 | HSTS positive max-age, nosniff value, CSP presence, framing, privacy and isolation header preferences |
| SEO | 9 | Title, description, heading count, canonical links, noindex observation, viewport and social metadata |
| DATA | 2 | Structured-data presence and reported JSON-LD parsing counts |
| ROB | 3 | Robots parsing and estimated Googlebot/bingbot access |
| MAP | 4 | Conventional sitemap parsing, entries, duplicate and empty locations |
| AI | 3 | Explicit opt-in search-AI access estimates |

Each finding has a stable rule identifier, severity, outcome (pass, fail, unknown, not_applicable), evidence path, guidance and a reference where provided. Missing or type-invalid observations are unknown rather than silently passed. The default gate blocks high-severity failures; use --fail-on warning or info for stricter thresholds and --strict-unknown to also block unknown results at the selected threshold. A pass means the configured policy gate passed, not that all rules passed. HSTS is not applicable to an observed HTTP response; the HTTPS rule still fails. JSON-LD parsing consistency is not applicable when zero blocks were observed.

JSON output includes the full findings and the source evidence digest. The SARIF 2.1.0 export includes failed rules as results, with unknown count and gate state in run properties. It is locationless because the evidence consists of remote HTTP observations rather than source-code lines. Consumer-specific import compatibility and full SARIF schema validation have not been tested. No automatic uploads to GitHub code scanning or other services are performed. Use JSON for complete evidence-state details.

The diagnostic catalog is guided by [MDN HTTP header documentation](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/), [Google Search Central](https://developers.google.com/search/docs/) and the [OASIS SARIF 2.1.0 standard](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html). The thresholds and severity assignments are project policy, not official security ratings. The existing capture has limitations: no rendered JavaScript, limited robots parser, no complete CSP or structured-data validation, no external canonical verification, no recursive crawling. A header presence or positive HSTS observation does not establish policy strength. Reports omit raw observed values but include the target URL; keep sensitive reports private.

Exit codes: 0 = configured gate passed, 1 = gate failed, 2 = input or output error. Output files are created exclusively and are never overwritten. The full offline suite now passes 98 tests, including 14 new diagnostic tests. Live network integration, independent security review and real-world rule calibration remain outstanding.

## SIRR ASSURANCE — offline verification

Version 0.8.0 adds a standard-library test runner that reports actual local test results and fails the gate on empty suites, skipped tests, expected failures, discovery errors or unsuccessful tests.

```sh
python sirr_assurance.py --output assurance.json
```

All 106 tests passed on Linux/Python 3.13.5 in the verified development archive. Cross-platform execution, live integration and independent security review remain outstanding. GitHub Actions stays disabled; the runner does not sandbox test code. See [ASSURANCE.md](ASSURANCE.md) for verification evidence, exit codes and security boundaries.

## SIRR DISCOVERY — offline site architecture intelligence

Version 0.9.0 analyzes a bounded collection of explicitly supplied same-origin HTTP/HTML snapshots. It makes no network requests and does not crawl live websites. The existing capture engine is unchanged.

Create a UTF-8 JSON manifest using this format:

```json
{
  "schema": "sirr-discovery-input/1",
  "root": "https://example.com/",
  "pages": [
    {"url": "https://example.com/", "status": 200, "html": "<a href='/about'>About</a>"},
    {"url": "https://example.com/about", "status": 200, "html": "<p>About</p>"}
  ],
  "sitemap_urls": ["https://example.com/", "https://example.com/about"]
}
```

```sh
python sirr_discovery.py snapshot.json --output discovery.json
python sirr_assurance.py
```

- Internal link graph, unique source-target edges, inbound-link counts and shortest observed depth from the root.
- Separate successful, broken (supplied 404/410), other non-2xx and unknown link outcomes. Uncaptured targets are unknown, not confirmed failures.
- Canonical ambiguity, external targets, non-2xx and unverified targets, and nontrivial canonical cycles.
- Approximate normalized text duplicate groups, HTML and text SHA-256 digests, sitemap coverage and snapshot-relative reachability.
- Limits: 8 MB JSON input, 250 supplied pages, 1 MB UTF-8 HTML per page, 10,000 observed link/canonical references, 10,000 supplied sitemap entries, and 2,048 characters per supported URL. Query URLs, credentials, nonstandard ports and unsupported schemes are excluded. Fragments are discarded. No output overwrite.

Use trusted snapshots of authorized public sites. Statuses are supplied by the caller; hashes do not authenticate them. The manifest format is not yet emitted by the original capture CLI. HTML parsing is approximate and not browser rendering; duplicate text is not semantic similarity, and unreachable snapshot pages are not proof of real-world orphans. Sitemap lists are provided by the caller, not discovered or fetched. Canonical observations are not search-engine indexing decisions. Reports can contain target URLs; review before sharing.

Exit codes: 0 = analysis completed (even if findings exist); 2 = invalid input or output failure. The complete offline suite passed 124 tests on Linux/Python 3.13.5, including 18 new discovery tests. Live recursive crawling, cross-platform execution and independent security review remain outstanding.


## SIRR CRAWL — controlled HTTPS snapshot collection

Version 0.10.0 connects the standalone discovery engine to an explicitly authorized, sequential, bounded collector. Run only against a public origin you own or have permission to collect.

```sh
python sirr_crawl.py https://example.com/ --authorized --max-requests 10 --max-depth 2 --delay 2 --output snapshot.json
python sirr_discovery.py snapshot.json --output discovery.json
```

The collector produces a SIRR DISCOVERY input manifest containing supplied HTTP statuses and collected UTF-8 HTML. It records the attempted request count and stop reason. A partial snapshot is not a complete site inventory.

| Control | Boundary |
|---|---|
| Scope | Exact HTTPS origin, standard port, no credentials, query URLs, percent-encoded paths or unsupported path characters |
| Transport | Public DNS answers required for each request, pinned numeric address, verified TLS, no proxy, no redirect following, no automatic retries |
| Authorization | Explicit opt-in flag; this is a user assertion, not verification of permission |
| Request budget | 2–25 total attempts, including robots.txt; default 10 |
| Traversal depth | 0–4; default 2; breadth-first, unique eligible URLs |
| Request spacing | Sequential; at least 1 second after the preceding request; honors supported crawl-delay up to 30 seconds |
| Size | 256,000 bytes per readable response; 800,000 aggregate HTML bytes; 10,000 observed link/canonical references |
| Timeout | 1–15 second socket timeout; not a hard wall-clock or DNS deadline |
| Backpressure | Stops on HTTP 429 or 503, transport/decoding/parser error or resource budget |

The robots policy is intentionally conservative and **not** a complete RFC 9309 parser. A readable 200 text/plain UTF-8 robots.txt with a user-agent group is required before page collection. Simple disallow prefixes from all groups are combined; Allow exceptions never override a restriction. Unsupported disallow patterns or directives cause refusal rather than guessing. Sitemap declarations are ignored, not fetched. Missing robots.txt also causes refusal. This can exclude otherwise eligible pages. Robots compliance is not itself authorization.

Only 200 text/html UTF-8 responses are parsed; non-200 statuses may be recorded without HTML. Uncollected targets remain unknown in discovery. No browser rendering, form submission, login, automatic scheduling, sitemap fetching or cross-origin traversal. GET requests can still have server-side effects; use only an agreed scope. Do not expose this local CLI as an internet-facing scanning service. Captured HTML may contain sensitive data; keep snapshots private.

Exit codes: 0 = bounded collection finished normally (including request-budget exhaustion, not necessarily HTTP success); 1 = partial collection stopped on backpressure, error or resource limits; 2 = configuration, robots or output error. Output is reserved exclusively; an interrupted or failed run may leave an empty/incomplete file. No files are overwritten.

The complete offline suite passed 141 tests on Linux/Python 3.13.5, including 17 new tests using mocked transport and synthetic pages. No external site was contacted during the tests. Live integration, cross-platform execution and independent security review remain outstanding.


## SIRR SEMANTICS — offline semantic metadata observations

Version 0.11.0 analyzes the same discovery input manifest used by SIRR CRAWL and SIRR DISCOVERY, without additional network requests.

```sh
python sirr_semantics.py snapshot.json --output semantics.json
```

The report includes per-page title and description observations, HTML language declaration, heading levels and skipped-level observations, normalized duplicate title/description groups, and JSON-LD object/array syntax observations. Explicit literal JSON-LD types, typed IDs, context terms and direct ID relationships are recorded per page. Invalid JSON, duplicate object keys and non-finite numbers are rejected as invalid blocks.

Six evidence-linked guidance identifiers (SEM-001 through SEM-006) cover missing/blank/multiple title or description values, H1 count, heading gaps, language declaration and invalid JSON-LD blocks. An H1 count of one is a convention, not a search-engine requirement. Findings are observations for review, not ranking or compliance scores.

The engine reuses discovery snapshot validation and limits; canonicalized input is limited to 8 MB, semantic observation budget is 20,000, JSON nesting budget is 40, and individual extracted literal JSON-LD terms are capped at 2,048 characters. Unknown snapshots are excluded from duplicate analysis. Reports include SHA-256 input and per-page HTML fingerprints; these are not authenticated provenance.

No JSON-LD context is fetched or expanded; literal terms are not resolved or merged across pages. This is not a full JSON-LD/schema.org validator, semantic knowledge graph, browser-rendered DOM parser, accessibility certification, or predictor of search rankings, rich results or AI citations. The approximate HTML parser is not an HTML5 tree builder. Reports may contain supplied metadata and IDs; review before sharing.

Exit codes: 0 = analysis completed (findings may exist), 2 = invalid input or output error. Existing files are not overwritten.

The full offline suite passed 157 tests on Linux/Python 3.13.5, including 16 new semantic-analysis tests. No added dependencies or live network requests. Live integration, cross-platform execution and independent security review remain outstanding.


## SIRR RENDER — raw versus rendered snapshot comparison

Version 0.12.0 compares two caller-supplied discovery manifests for the same normalized root. The raw manifest may be produced by SIRR CRAWL; the rendered manifest must be supplied by a separately trusted collection process using the same manifest schema. Use comparable capture conditions and record how the rendered HTML was obtained.

```sh
python sirr_render.py raw.json rendered.json --output render-comparison.json
```

The report identifies changed, unchanged and unknown page pairs; compares titles, descriptions, heading levels, document language, canonical references and normalized canonical targets, base references, literal JSON-LD observations, approximate text fingerprints and HTML fingerprints; and lists added/removed supported same-origin links. Missing or unsuccessful captures remain unknown rather than being treated as removals. Input fingerprints support consistency checks, not authentication. Each input is bounded by the existing discovery and semantic observation limits and the 8 MB canonical JSON input cap.

This is an **offline comparison engine**, not an automated browser crawler. It does not launch a browser, execute target scripts, download resources, establish computed visibility or claim JavaScript causation. Differences may reflect serialization, capture timing or personalization. It does not compare every JSON-LD property, validate complete schemas, or predict indexing or AI visibility. Exit codes: 0 = comparison completed (including changed or unknown pages), 2 = input/output error. Existing output files are not overwritten.

All 173 offline tests passed on Linux/Python 3.13.5, including 16 new comparison tests. Separately, a trusted self-contained synthetic fixture was rendered with local Chromium 144.0.7559.96 in an offline browser context with request routing blocked. The comparison identified changes to title, description, canonical, heading structure, JSON-LD, text and internal links. No live website navigation was performed. The browser was used for this validation experiment only; the distributed module remains standard-library-only. Automated browser acquisition, browser isolation for untrusted websites, live integration, cross-platform execution and independent security assessment remain outstanding.


## SIRR FRONTIER — persistent URL planning and work allocation

Version 0.13.0 introduces a local SQLite work queue for up to 100,000 normalized URLs of a single supported HTTPS origin, including the root. It does not perform HTTP requests, verify authorization, launch workers that crawl sites or replace the existing 25-request collector limit.

```sh
python sirr_frontier.py project.db init https://example.com/
python sirr_frontier.py project.db enqueue https://example.com/about
python sirr_frontier.py project.db claim --limit 10 --lease-seconds 300
python sirr_frontier.py project.db status
```

Use the returned lease token and URL to settle each item as `done` or `failed`. A successful settlement is a local caller assertion, not evidence of a successful HTTP request. Batch insertion is atomic, same-origin and deduplicated. Claims are serialized through SQLite transactions, with up to 1,000 URLs per batch, a 1–3,600-second lease and at most three attempts after lease expiry; exhausted items are marked failed on a subsequent claim. Late or mismatched settlements are rejected. Expired leases are recovered when a claim is made, not by an automatic background process. The queue uses the local wall clock and is intended for a trusted local database and cooperating processes on one machine. It does not enforce crawl pacing, robots rules, DNS safety or global request budgets for an external worker. These must be enforced separately before any network integration. Do not use it as a distributed queue across hosts or on an untrusted/shared filesystem.

A single local benchmark on Linux/Python 3.13.5 inserted 100,000 synthetic URLs (including the root) in 1.7525 seconds and allocated all 100,000 uniquely across four concurrent threads in 1.1930 seconds, with zero duplicate allocations. The SQLite file occupied 21,073,920 bytes. This measures queue operations only, not HTTP throughput, analysis of 100,000 pages, or competitor performance.

Reproduce the workload locally from the source checkout:

```python
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import sirr_frontier as f

with TemporaryDirectory() as tmp:
    db = Path(tmp) / "frontier.db"
    root = "https://example.com/"
    start = time.perf_counter()
    f.initialize(db, root)
    for i in range(1, 100000, 1000):
        f.enqueue(db, (root + "page/" + str(j)
                       for j in range(i, min(i + 1000, 100000))))
    print("Insert seconds:", time.perf_counter() - start)
    start = time.perf_counter()
    seen = set()
    with ThreadPoolExecutor(max_workers=4) as pool:
        for batch in pool.map(lambda _: f.claim(db, 1000, 3600), range(100)):
            assert not seen.intersection(batch["urls"])
            seen.update(batch["urls"])
    print("Claim seconds:", time.perf_counter() - start)
    assert len(seen) == f.status(db)["counts"]["leased"] == 100000
    print("Database bytes:", db.stat().st_size)
```

### Python distribution

A PEP 517 package definition is included in `pyproject.toml`. Runtime dependencies remain zero; building requires setuptools >=77. A reviewed source checkout may be installed with `python -m pip install .` (build tooling may need to be obtained separately). To build an offline wheel with the required build backend already installed:

```sh
python -m pip wheel --no-build-isolation --no-deps --no-index .
```

The package provides twelve CLI commands: sirr-audit, sirr-evidence, sirr-intelligence, sirr-terminal, sirr-sentinel, sirr-analytics, sirr-diagnostics, sirr-discovery, sirr-crawl, sirr-semantics, sirr-render and sirr-frontier. The assurance runner and tests remain source-checkout tools. All twelve installed commands passed a --help smoke test in a clean local virtual environment. The wheel has not been published to PyPI or a GitHub release. Python 3.10+ is declared; this build has been tested on Python 3.13.5/Linux only.

The complete offline source suite passed 186 tests, including 13 new frontier tests. The large-scale live worker integration, complete structured-data validation, browser acquisition, cross-platform execution and independent security assessment remain outstanding.


## SIRR ENGINE — persistent controlled crawl execution

Version 0.14.0 connects bounded frontier seed selection to a durable, single-job execution database and exports discovery-compatible snapshots. It reuses the existing pinned public-address HTTPS transport and conservative robots parser. This is a local, sequential development engine, not an unrestricted or distributed crawler.

For a public HTTPS origin you own or have explicit permission to collect:

```sh
sirr-engine execution.db init https://example.com/ --budget 10 --depth 2 --delay 2
sirr-engine execution.db run --authorized --steps 2
sirr-engine execution.db status
sirr-engine execution.db export --output snapshot.json
sirr-discovery snapshot.json --output discovery.json
```

The installed command is available in the v0.14.0 wheel; from a source checkout, replace `sirr-engine` with `python sirr_engine.py`. A job can be resumed after a normal step-limited pause, with explicit authorization and a fresh robots.txt request on every run. Use `init ... --frontier frontier.db` to copy a bounded selection of pending same-origin seeds from a trusted frontier database. This does not claim or settle leases in the frontier; copied seeds start at depth zero, so traversal depth is relative to the seed set.

| Control | Execution boundary |
|---|---|
| Durable budget | 2–25 total reserved attempts per job, including all robots preflights and failed or interrupted attempts |
| Ownership | One active run per database; competing starts refused |
| Pacing | Sequential; full stored delay before each request, increased by supported robots crawl-delay; no coordination across separate databases or other tools |
| Robots | Fresh conservative policy each run; blocked root stops execution; blocked candidates are not requested |
| Scope | Exact HTTPS origin; no redirects, query URLs, credentialed URLs, encoded paths or unsupported path characters |
| Resource bounds | Existing 256,000-byte body, 800,000-byte aggregate HTML and 10,000 link-observation limits; depth 0–4 |
| Backpressure | Terminal stop on 429/503 page responses, unsupported robots preflight, transport or parsing errors, or resource exhaustion |
| Persistence | SQLite request journal, captured status/HTML and transactional queue updates |

Each attempt is reserved durably before waiting and sending. A reservation does not prove a request reached a server. An abrupt interruption leaves the running ownership marker and ambiguous reservation intact; status and export remain available, but automatic replay or force-unlock is deliberately unsupported. After verifying the interrupted process is no longer active, an operator must review the evidence and explicitly establish any new authorized scope and budget. Do not treat a new database as a way to bypass an existing budget. There is no automatic crash recovery or retry of uncertain network activity. The local database must be trusted and protected; captured HTML may contain sensitive content. The socket timeout is eight seconds, not an overall DNS or wall-clock deadline.

The 100,000-URL FRONTIER benchmark remains an offline queue benchmark. This engine does not crawl 100,000 URLs, execute parallel network requests, or guarantee a complete site inventory. Live network integration, a shared origin-level scheduler across jobs, independent security review and cross-platform execution remain outstanding. Use only on agreed scopes; no unattended scheduling is activated.

The complete offline suite passed 202 tests on Linux/Python 3.13.5, including 16 new execution-engine tests with mocked transport. The v0.14.0 wheel was built and installed locally in a clean virtual environment; all 13 installed CLI entry points passed help smoke tests. No new runtime dependencies or registry publication.


## SIRR SCHEMA — offline vocabulary-based structured-data diagnostics

Version 0.15.0 compares a restricted JSON-LD profile against a caller-supplied, trusted local Schema.org-style vocabulary graph. It consumes existing discovery-compatible HTML snapshots without fetching arbitrary remote contexts.

```sh
sirr-schema snapshot.json --vocabulary vocabulary.json --output schema-report.json
```

From a source checkout, use `python sirr_schema.py` instead. Obtain and review a vocabulary separately from [Schema.org developer resources](https://schema.org/docs/developers.html). The supported input is a JSON object containing an `@graph` array of class/property definitions with Schema.org IDs, explicit `rdfs:Class` or `rdf:Property` types, and optional `rdfs:subClassOf`, `schema:domainIncludes` and `schema:rangeIncludes` relationships expressed as ID objects or arrays of ID objects. The importer recognizes the documented compact vocabulary prefixes and corresponding absolute IRIs as literal conventions; it does not process the vocabulary's context. Only trusted, compatible graphs should be supplied. A complete official vocabulary release was not available locally during verification, so release-format compatibility and comprehensive coverage remain unverified.

The page analyzer supports simple Schema.org context strings and absolute Schema.org term IRIs. Custom contexts, unresolved prefixes and unsupported JSON-LD keywords are reported as unknown; no remote context is retrieved, and no general JSON-LD expansion or RDF inference is performed. Class inheritance is traversed with cycle protection. Missing vocabulary terms and typed-object domain/range mismatches are advisory findings rather than hard schema failures. Text, URL, reference and untyped values are not comprehensively range-validated. Schema.org domain/range expectations are intentionally flexible; see the [data model](https://schema.org/docs/datamodel.html) and [JSON-LD 1.1 specification](https://www.w3.org/TR/json-ld11/).

The report includes input, vocabulary and HTML fingerprints, page observation states, vocabulary counts, finding IDs, severities and JSON-pointer-style paths. The vocabulary graph is bounded to 10,000 records, with existing input and semantic observation limits. Output is exclusive-create; existing files are never overwritten. Exit code 0 means report generation completed, not that the page is valid or eligible for rich results. Exit code 2 indicates an execution/input error.

All 220 offline tests passed on Linux/Python 3.13.5, including 18 new tests with synthetic vocabulary and HTML fixtures. The v0.15.0 wheel built and installed locally in a clean virtual environment, and all 14 CLI entry points passed help smoke tests. No new runtime dependencies or network access. Full JSON-LD processing, complete vocabulary integration, cross-page entity resolution, search-engine-specific rich-result policies, live integration, cross-platform testing and independent security assessment remain outstanding.


## SIRR RENDER PRO — trusted local Chromium fixture acquisition

Version 0.16.0 adds actual JavaScript execution and DOM capture for explicitly trusted local HTML fixtures, with integration into the existing raw/rendered comparison engine. The base package remains dependency-free; browser execution uses the optional, locally tested Playwright 1.57.0 extra and a separately installed Chromium browser. Review the browser and dependencies before installation. No browser is automatically downloaded by the module.

Use a disposable, restricted OS environment without credentials or private files. The Chromium sandbox is requested by default. Browser offline emulation, request interception, WebSocket mocking and service-worker blocking are not OS-level network/process isolation. Never execute untrusted HTML, scripts or arbitrary website captures. See [Playwright network documentation](https://playwright.dev/python/docs/network) and [browser context documentation](https://playwright.dev/python/docs/api/class-browsercontext).

Example trusted fixture JSON:

```json
{
  "schema": "sirr-render-fixture/1",
  "root": "https://example.com/",
  "html": "<h1>Before</h1><script>document.querySelector('h1').textContent='After'; document.title='Rendered';</script>"
}
```

```sh
sirr-render-pro fixture.json --trusted-fixture --output rendered-report.json
```

From source use `python sirr_render_pro.py`. The default inline mode loads only the supplied HTML into an about:blank document; the root is an analysis label, not the actual browser origin. Experimental `--mode replay` accepts up to 32 caller-supplied same-origin textual assets with url, mime and body fields, served by intercepted GET requests only. This mode has routing unit tests but was not validated end-to-end because the local managed Chromium policy blocks URL navigation. Do not disable or bypass managed browser policy. No live website requests are intentionally issued in either mode.

The input HTML plus assets is bounded to 512,000 UTF-8 bytes, the rendered HTML to 1 MB, the observed routing-event budget to 128, and settling delay to 0–2,000 ms. Exceeding an observed event budget rejects the capture; this is not a hard bound on all browser activity. Launch/navigation timeouts are not an overall execution deadline or memory limit. Use an external process supervisor and restricted OS environment for testing. Reports contain synthetic HTTP status, captured DOM, browser version, fixture fingerprint, observed routing counts, page-error count and raw/render comparison. Existing output files are never overwritten; an error can leave an empty/incomplete output file.

Actual validation: Linux/Python 3.13.5, Playwright 1.57.0, Chromium 144.0.7559.96. A trusted self-contained synthetic fixture produced detected title, description, heading, JSON-LD, HTML/text fingerprint and internal-link changes; two intercepted HTTP requests were aborted and one WebSocket was locally mocked without a server connection. Zero page-error events were observed. The test environment required explicit unsandboxed execution of the trusted fixture only; sandbox-enabled execution was not validated. An initial WebSocket close callback hung and was replaced with local message handling, after which the fixture completed. No live navigation or OS-level isolation guarantee is claimed.

All 236 offline tests passed, including 16 new unit tests. A base v0.16.0 wheel was built and installed in a clean virtual environment, with all 15 CLI help checks passing; the optional browser extra was tested in the existing local environment, not installed in the clean environment. Live browser acquisition, enforced OS-level isolation, complete replay integration, cross-platform validation, and independent security review remain outstanding.


## SIRR PERFORMANCE — repeat-run laboratory observations and regression gates

Version 0.17.0 analyzes caller-supplied performance observations without making network requests or launching a browser. It computes medians, minima, maxima and observation coverage, and evaluates configurable absolute median budgets and maximum absolute increases in medians relative to a baseline.

Example input (use genuine observed values and accurate capture labels):

```json
{
  "schema": "sirr-performance-input/1",
  "root": "https://example.com/",
  "profile": {
    "browser": "Chromium version",
    "environment": "test machine and configuration",
    "scenario": "repeatable test scenario",
    "mode": "laboratory",
    "viewport": "1280x720",
    "cache": "fresh context",
    "method": "capture methodology"
  },
  "runs": [
    {"id":"1","metrics":{"fixture_script_ms":5,"dom_nodes":4},"resources":[]},
    {"id":"2","metrics":{"fixture_script_ms":6,"dom_nodes":4},"resources":[]},
    {"id":"3","metrics":{"fixture_script_ms":5,"dom_nodes":4},"resources":[]}
  ]
}
```

Example policy:

```json
{
  "schema": "sirr-performance-policy/1",
  "min_runs": 3,
  "maximum": {"fixture_script_ms": 40, "dom_nodes": 10},
  "max_increase": {"fixture_script_ms": 10}
}
```

```sh
sirr-performance current.json --policy policy.json --baseline baseline.json --output performance-report.json
```

Supported direct metrics: ttfb_ms, fcp_ms, lcp_ms, inp_ms, cls, load_ms, fixture_script_ms and dom_nodes. Optional resources are lists of objects with duration_ms and transfer_bytes fields, each numeric or null; the analyzer derives resource_entries, observed_transfer_bytes and slowest_resource_ms from supplied entries only. A missing or null list remains unknown, whereas an explicitly empty list has zero observed entries and zero observed transfer bytes, with no slowest duration. Browser transfer sizes can be zero for reasons other than zero network activity. These are not total page weight guarantees.

A budget requires all runs to supply the relevant metric and meet the minimum run count. Baseline comparison additionally requires matching normalized root and exact capture profile labels. Matching labels are not proof of identical test conditions. Unknown measurements never pass a required check. A failed check takes precedence over unknown; exit codes are 0 for pass, 1 for fail, 3 for unknown, 2 for execution/input error. Bounds: 30 runs per input, 2,000 supplied resource records per input, 8 MB canonical JSON limit. Output is exclusive-create. Input and policy fingerprints establish consistency, not authenticity. The engine does not independently calculate or verify Core Web Vitals, field performance, statistical significance, or search ranking. The browser timing experiment was separate from the distributed analyzer.

Local verification on Linux/Python 3.13.5: 255 offline tests passed (19 new). In a separate trusted self-contained offline Chromium 144.0.7559.96 experiment, using five runs per condition and fresh browser contexts, deliberately introducing a longer busy loop increased the measured median script duration from 5 ms to 25 ms. The 40 ms absolute budget passed and the 10 ms increase budget failed (observed 20 ms increase). This demonstrates regression gate behavior, not real-world website speed or Core Web Vitals. The fixture used explicit unsandboxed local Chromium execution with request interception and offline emulation, not an OS security sandbox. No untrusted content or live navigation. The base wheel installed in a clean local virtual environment and all 16 CLI help checks passed. Live measurements, automated field metrics, cross-platform execution and independent security review remain outstanding.


## SIRR ACCESSIBILITY — static observations and count regression gates

Version 0.18.0 analyzes supplied discovery-compatible HTML snapshots without network access or browser execution. Eleven WCAG-oriented review cues cover missing image naming attributes, document language/title, heading gaps, control/link naming cues, ambiguous or unresolved selected ARIA ID references, duplicate IDs, positive tabindex, main landmarks and iframe titles. Findings include rule IDs, related WCAG criteria, guidance and source line/column where available. See [WCAG 2.2](https://www.w3.org/TR/WCAG22/).

```sh
sirr-accessibility snapshot.json --output accessibility.json
sirr-accessibility current.json --baseline baseline.json --output regression.json
```

The parser uses approximate HTML nesting, explicit hidden/aria-hidden attributes, and simple naming cues, not the HTML5 parsing or browser accessible-name algorithms. A present naming cue is not proof of a meaningful accessible name. Duplicate IDs, absent main landmarks, heading gaps and positive tabindex are review observations, not automatic WCAG violations. CSS visibility, contrast, keyboard behavior, screen-reader output, dynamic interactions and manual evaluation are not assessed. No conformance or certification claim is made.

Regression comparison requires matching normalized roots and URL sets, and compares finding counts per rule and page. Increases fail the gate; missing observations produce unknown unless another comparable page already fails. Equal counts can conceal replaced issues. A pass means only that no measured rule count increased on the compared snapshots. Exit codes: 0 = report completed or comparison passed, 1 = regression, 3 = unknown comparison, 2 = input/output error. Existing output files are never overwritten. Bounds include 8 MB canonical input, existing discovery limits, 20,000 element observations per manifest and a parser stack limit of 128. Input and HTML SHA-256 fingerprints establish consistency rather than authenticated provenance.

All 276 offline tests passed on Linux/Python 3.13.5, including 21 new tests. A separate synthetic comparison introduced five review findings from a baseline with zero findings and correctly failed the regression gate. The base wheel installed in a clean local environment and all 17 CLI help checks passed. No additional dependencies or network access. Browser-level accessibility tree acquisition, full WCAG evaluation, cross-platform testing and independent security assessment remain outstanding.


## SIRR CORRELATION — unified offline analysis and quality gates

Version 0.19.0 runs Discovery, Semantics and Accessibility over the same supplied HTML/HTTP snapshot and optionally incorporates Schema vocabulary diagnostics, Render comparison and Performance policy analysis.

```sh
sirr-correlation snapshot.json --output combined.json
sirr-correlation current.json --baseline baseline.json --vocabulary vocabulary.json --rendered rendered.json --performance timings.json --policy performance-policy.json --performance-baseline previous-timings.json --output regression.json
```

The engine checks root, page scope and input fingerprint consistency of its internally generated core reports and records each report's version and SHA-256 digest. It retains individual selected observations and groups related title, heading, language and JSON-LD syntax cues by page. Broken links (supplied 404/410), canonical cycles and schema syntax errors receive high heuristic priority; other review cues are not proven defects. It also includes canonical observations, duplicate metadata/text groups, semantic guidance and static accessibility cues. It does not include every observation from every engine or establish causal relationships. The existing independent tools remain available for complete source reports. Fingerprints do not authenticate captures or report authorship.

A baseline enables comparison of counts by page, module, rule, selected target and priority. Matching root and page sets are required; increased non-unknown counts fail the regression gate. Unobserved pages, unknown link outcomes and unknown schema findings prevent a pass when there is no detected regression. Equal counts may conceal replaced issues. The same optional vocabulary is used for both snapshots. A supplied rendered manifest must match the raw scope and is informational, not a gate. Performance measurements are independently supplied and checked for matching root; their own policy and profile checks apply. They are not proven to have been captured with the HTML snapshot. Failure takes precedence over unknown in requested gates; no requested gate is explicitly recorded as not_requested. A pass is limited to the configured observations, not a general quality or compliance guarantee. Exit codes: 0 = pass or report-only, 1 = regression/policy failure, 3 = unknown, 2 = input/output error. Existing output files are never overwritten. Input and underlying module budgets apply, with a maximum of 50,000 grouped observation records per snapshot.

All 296 offline tests passed on Linux/Python 3.13.5, including 20 new correlation tests. A synthetic demonstration grouped seven observations into four related topics and detected both snapshot and supplied performance regressions. The v0.19.0 base wheel installed locally in a clean virtual environment; all 18 CLI help checks passed. No added runtime dependencies, network access or live-site verification. Independent security review, cross-platform execution and production integration remain outstanding.


## SIRR COMMAND — unified project workflow and report bundles

Version 0.20.0 adds the central installed `sirr` command for offline correlation workflows. Place trusted input JSON files beside a project configuration, for example:

```json
{
  "schema": "sirr-project/1",
  "name": "Website regression review",
  "inputs": {
    "snapshot": "current.json",
    "baseline": "baseline.json"
  }
}
```

Optional input keys: vocabulary, rendered, performance, policy and performance_baseline. Each value must be a simple local JSON filename, not a path or symlink. Correlation input requirements and limitations apply.

```sh
sirr run project.json --output-dir review-bundle
sirr verify review-bundle
```

The new directory contains report.json (complete correlation report), report.html (escaped, static summary of up to 200 finding groups, with no script or external dependencies), and manifest.json (input fingerprints and report file hashes and lengths). The manifest is written last; incomplete bundles fail verification. Existing output directories/files are not overwritten. Use a trusted local project/output directory without concurrent modification; the file checks are not a hostile-filesystem sandbox. Inputs are not copied into the bundle, so retain them separately for reproduction. Report content may include sensitive URLs and observations; review before sharing.

Verification checks the two report files against the supplied unsigned manifest and checks the JSON report gate/schema. This detects inconsistent files but does not authenticate the manifest or verify underlying observations, source inputs or the truth of the HTML summary. Input files are bounded to 8 MB each and 32 MB aggregate; report files are capped at 32 MB each after serialization, not a hard process memory limit. Run exit codes: 0 pass or report-only, 1 policy/regression failure, 3 unknown, 2 error. Verify exit codes: 0 integrity pass (even if the report quality gate failed), 2 invalid bundle/error.

All 312 offline tests passed on Linux/Python 3.13.5, including 16 new command tests. A base wheel built and installed locally in a clean environment, with all 19 CLI help checks passing. The installed central command detected a synthetic accessibility regression (exit 1) and verified the resulting bundle (exit 0, report gate fail). No new dependencies, external requests or production changes. Cross-platform verification, independent security assessment, live integration, larger-scale live crawling and formal release distribution remain outstanding.


## SIRR TRUST — detached report authentication

The optional trust module signs and verifies the exact bytes of a v0.20 COMMAND bundle manifest using Ed25519 (RFC 8032) with a fixed SIRR domain-separation prefix. It checks the report files against the signed manifest and preserves the quality gate independently of signature authentication. No custom cryptographic primitives are implemented.

Install the optional trust dependency in a reviewed environment, for example from a trusted checkout with `python -m pip install ".[trust]"`. The base installation still has no mandatory third-party runtime dependencies. The trust tests require the optional dependency; locally tested with cryptography 46.0.4.

Use a separately provisioned encrypted Ed25519 private PEM key and independently trusted public PEM key. Keep the private key and its passphrase outside the repository and report bundle, with appropriate file permissions and backup. Do not accept a public key merely because it accompanies an untrusted report. The module does not generate or manage production keys.

```sh
sirr-trust sign bundle --private-key encrypted-signing-key.pem --signature bundle.sig
sirr-trust verify bundle --public-key trusted-public-key.pem --signature bundle.sig
```

Signing through the CLI requires an interactive, non-echoed passphrase prompt. The signature is a detached 64-byte binary file outside the bundle, exclusively created without overwriting. Verification returns the SHA-256 fingerprint of the raw Ed25519 public key and exact manifest, the independent report gate and authentication status. Exit code 0 means the requested signature operation succeeded, not that the engineering quality gate passed. Exit code 2 indicates rejected evidence or an operational error.

Use stable, trusted local directories with no concurrent mutation while signing, verifying or consuming reports; this is not hardened against malicious local filesystem races. The module checks the signature and listed report contents, not whether the underlying observations are true, complete, fresh or authorized. It does not sign raw inputs that are absent from the bundle, establish organizational identity, provide trusted timestamps, prevent replay, implement revocation/key rotation, or integrate with a hardware key. No production signing key is provisioned.

Complete local verification on Linux/Python 3.13.5 with cryptography 46.0.4: all 332 tests passed (312 existing plus 20 new trust tests), with zero failures, errors or skips. The twelve initially missing test files were recovered and checked byte-for-byte using SHA-256 Git blob hashes. All 43 Python source and test files, pyproject.toml and LICENSE matched the pull-request revision. The complete suite executed in 1.500 seconds in this local environment. Two offline wheel builds with fixed SOURCE_DATE_EPOCH matched byte for byte on the same toolchain. The base wheel installed in a clean environment and all 20 command help checks passed; cryptographic tests used the existing local dependency. No independent security review, cross-platform reproducibility, formal registry publication or live-site validation is claimed.


## SIRR RELEASE — offline wheel inspection and reproducibility

Version 0.22.0 adds a restricted SIRR pure-Python wheel inspector. It reads bounded ZIP data without extracting, installing or executing the inspected package. It verifies archive member allowlists, member types, unique names, RECORD membership, SHA-256 digests, lengths, package metadata, top-level modules and console-script mapping. An independently obtained expected archive digest can be supplied. The inspector rejects traversal paths, duplicate entries, symbolic-link entries and unsupported archive types. This is not a general-purpose wheel validator or a guarantee that code is safe. See the [Python wheel specification](https://packaging.python.org/en/latest/specifications/binary-distribution-format/).

```sh
sirr-release inspect sirr_web_audit-0.22.0-py3-none-any.whl --output inventory.json
sirr-release inspect sirr_web_audit-0.22.0-py3-none-any.whl --sbom --output sbom.cdx.json
sirr-release compare build-a/sirr_web_audit-0.22.0-py3-none-any.whl build-b/sirr_web_audit-0.22.0-py3-none-any.whl --output comparison.json
```

Use `--expected-sha256` with a digest independently trusted by the operator. A maliciously rebuilt wheel can have a consistent RECORD; a successful RECORD check alone is not authenticity. The restricted format accepts flat sirr_ Python modules and the expected six metadata/license files, with 16 MB archive, 32 MB declared expanded total, 8 MB per member and 256 member limits. These are input bounds, not a hardened process sandbox. Use a stable trusted local filesystem. Output is exclusive-create. Comparison exit codes: 0 identical archive, 1 different archives, 2 rejected input or operational error. Inspection exit 0 means the supported checks passed, not that the wheel is safe to install.

The CycloneDX 1.6 export records the wheel component, its hash and declared requirement strings and explicitly marks the composition incomplete. It does not resolve optional or transitive dependencies, inventory installed packages or scan vulnerabilities. External schema validation of the export remains outstanding. See [CycloneDX](https://cyclonedx.org/specification/overview/).

Reproduce the controlled build from a reviewed source checkout with the same Python and build tooling, a fixed SOURCE_DATE_EPOCH, and separate clean build directories:

```sh
export SOURCE_DATE_EPOCH=1796520000
python -m pip wheel --no-build-isolation --no-deps --no-index --wheel-dir /path/to/output .
```

Local verification: all 353 tests passed (21 new) on Linux/Python 3.13.5 with the existing cryptography dependency. Two clean local wheel builds with setuptools 82.0.1 produced identical 74,114-byte archives (SHA-256 721f26b42483b9eac476634d0f761ff536f4864c4331b5a1bef9e1184782b67e). The inspector checked 27 entries, 21 modules and 21 console scripts. The base wheel installed in a clean environment; all 21 CLI help checks and an installed inspector invocation passed. Local artifact inventory, comparison and build-input manifest were generated. No cross-platform or independently authenticated build provenance, vulnerability audit, complete SBOM, formal release/tag or registry publication is claimed. No additional runtime dependency, network expansion or production change.


## SIRR BENCHMARK — bounded synthetic scalability experiments

Version 0.23.0 adds an offline benchmark command with deterministic synthetic fixtures, repeat-run wall-clock and process CPU timings, optional separate tracemalloc trials, and a caller-supplied median regression policy. It never fetches URLs. The frontier workload creates a fresh temporary SQLite database, enqueues up to 100,000 distinct synthetic URLs with deliberate duplicate inputs, and allocates them through up to eight local worker threads. Exact membership, uniqueness and final leased-state counts are checked. It does not fetch, settle or replay claims. The correlation workload generates up to 250 linked synthetic HTML pages, runs the core integrated offline analysis, verifies expected scope/coverage/findings and fingerprints the report.

```sh
sirr-benchmark run frontier --size 100000 --workers 4 --repeats 3 --output frontier.json
sirr-benchmark run correlation --size 250 --repeats 3 --trace-memory --output correlation.json
sirr-benchmark compare current.json baseline.json --max-increase-pct 20 --output comparison.json
```

Each run uses one to five repeats. The optional memory trial is separate from timing trials and measures traced Python allocations, not total RSS or SQLite native allocations. The wall/CPU duration includes fixture preparation and correctness checks. Comparison recomputes medians from supplied timings and requires identical configuration, environment labels and result fingerprints, with at least three repeats. A mismatch is unknown, not a passing gate. Changes in report format or fingerprint may prevent comparison. Matching labels do not establish identical hardware, storage or load. Exit codes: 0 pass/report completed, 1 regression, 3 unknown, 2 input/operation error. Existing outputs are never overwritten; failed operations can leave incomplete output files.

Measured locally on Linux/Python 3.13.5, SQLite 3.46.1: three 100,000-URL trials with four worker threads each had zero duplicate claims and identical membership, with median end-to-end wall time 2.896888 s (median enqueue 1.706673 s, claim 1.132707 s). Three 10,000-URL trials had median 0.313921 s; separate traced peak 2,735,193 bytes. Three 250-page correlation trials had median 0.088248 s; separate traced peak 1,469,695 bytes. No network requests, live crawling throughput, competitor benchmark, hard process resource bound, settlement stress or independent hardware replication is claimed.

All 369 local tests passed, including 16 new benchmark tests. Two controlled offline wheel builds with fixed SOURCE_DATE_EPOCH produced byte-identical 77,461-byte archives (SHA-256 1f781e9eba65cdd7f5eab8f6d862ab69ba0cf5b4585bd1b8a663cb8e1d81e191). Clean base installation passed all 22 CLI help checks plus an installed benchmark and wheel inspection. No added runtime dependencies or production changes.


## SIRR RESILIENCE — defensive fixes and failure-injection assurance

Version 0.24.0 hardens the existing evidence and command JSON readers against floating-point overflow to infinity, including exponent notation, and requires integer byte counts in unsigned COMMAND bundle verification. The benchmark comparison rejects non-finite percentage increases. Existing module schema versions and CLI entry points are retained; no extra mandatory runtime dependencies are introduced.

The ten new source-only resilience tests exercise actual child-process termination during an uncommitted frontier transaction, after a committed lease, and after a durable engine reservation with a simulated fetcher. They verify rollback, committed ownership retention and refusal to replay uncertain crawl requests. A synthetic SQLite trigger injects a failure partway through an enqueue batch; the complete batch rolls back. Four local threads claim and settle 257 distinct synthetic URLs exactly once in the observed trial. Additional tests cover numeric overflow, valid finite numbers, and malformed bundle length types.

Run the full trusted source suite with the optional trust dependency installed:

```sh
python sirr_assurance.py --output assurance.json
```

All 379 local tests passed (10 new; zero failures, errors or skips) on Linux/Python 3.13.5 in 3.496 seconds. The locally built 77,581-byte v0.24.0 wheel installed in a clean environment, all 22 CLI help checks passed, and installed wheel inspection succeeded. Package SHA-256: d81a884fb2c9d3abfc167b9e5501fc9068e9eaa443296db6ff3825c0dc9fd626. This particular wheel was built once; binary reproducibility for this version was not retested.

These are controlled local tests on disposable databases, not evidence of power-loss durability, hostile database safety, distributed exactly-once delivery, exhaustive fuzzing or production recovery. Interrupted crawl jobs remain fail-closed for operator review; no automatic recovery or replay is added. No live network requests, production changes, increased crawl budgets, independent security certification or cross-platform testing are claimed.


## SIRR INTELLIGENCE PRO — evidence-linked remediation portfolio

Use an existing COMMAND project configuration to produce a deterministic offline intelligence report with grouped remediation topics, affected URLs, observation counts by inherited priority, page profiles, explicit evidence coverage, historical count changes and supplied performance-policy checks. Each task refers to zero-based group indices in the retained correlation evidence. Tasks sort by inherited high/review/unknown priority, added known observation counts, affected page count, and topic. This is a transparent review heuristic, not a business-impact model or an automatic remediation engine. The JSON retains the correlation evidence and project/input fingerprints; the HTML is a bounded, escaped executive summary.

```sh
sirr-intelligence-pro project.json --output intelligence.json
sirr-intelligence-pro project.json --format html --output executive.html
```

The command uses the existing project input limits, outputs at most 32 MB and never overwrites an existing file. Exit codes retain the correlation gate semantics: 0 pass or not requested, 1 fail, 3 unknown, 2 operational/input error. A failure gate may still produce a valid report. A lack of findings is not evidence of site health. HTML-unobserved URLs, unresolved link edges and unknown observations are recorded separately; optional input availability is reported. Historical count changes are scoped to matching root and page sets, and incomplete coverage is explicitly flagged. Counts cannot prove individual defects were fixed or introduced. The intelligence JSON is separate from the existing signed COMMAND bundle format and is not automatically authenticated.

All 399 local tests passed (20 new) on Linux/Python 3.13.5 in 3.543 seconds. The installed command processed a three-URL synthetic project, grouping nine observations into six remediation topics, detecting both a snapshot regression and an exceeded performance budget, and recording one unobserved HTML URL and one unresolved link edge. JSON and self-contained HTML were generated. Two clean local wheel builds with fixed SOURCE_DATE_EPOCH produced identical 81,861-byte archives, SHA-256 8e48ec22bafd10eea28ffaaf3de2b6e47d248aed9634123da71ab2d5a3e69387. All 23 installed CLI help checks and wheel digest/RECORD inspection passed. No new dependencies, live collection, ranking predictions, complete compliance claims, production changes or independent validation are introduced.


## SIRR OBSERVATORY — multi-project history (v0.26.0)

Keep an append-only assessment history through the CLI in a trusted local SQLite database. Each record is generated from an offline COMMAND project configuration using INTELLIGENCE PRO, with a stable project slug bound to its original normalized root. Records retain the full intelligence report and SHA-256 payload digest. Portfolio export lists the latest assessment for each project, its historical assessment IDs and gate states, coverage gaps, scoped count trends, and a combined remediation queue. Retrieve a specific assessment by ID for its full retained evidence.

```sh
sirr-observatory portfolio.db init
sirr-observatory portfolio.db record project-a project.json
sirr-observatory portfolio.db portfolio --output portfolio.json
sirr-observatory portfolio.db portfolio --format html --output portfolio.html
sirr-observatory portfolio.db get 1 --output assessment.json
```

The database permits up to 32 projects, 200 assessments, 8 MB per payload and 64 MB total stored payload bytes. Concurrent writes serialize capacity checks using a SQLite immediate transaction. Reports never overwrite existing outputs. Count comparisons use the latest two assessments, require matching scope, analyzer versions and vocabulary fingerprint, and refuse to classify incomplete coverage. Recorded timestamps represent insertion time, not capture time. Report hashes do not authenticate evidence or database metadata. Trusted local workspace only; no tenant isolation, backup or restore service, scheduled acquisition, live crawling, ranking prediction or measured business-impact claim. Gate states are reported, not aggregated into a health score; CLI success denotes operation success, not a passed quality gate.

Full validation: the 17 missing historical test files were recovered from the pinned GitHub revision and matched their SHA-256 Git blob hashes. All 414 core tests passed on Linux/Python 3.13.5 in 3.464 seconds, without failures, errors or skips. Two controlled local v0.26.0 wheel builds using setuptools 82.0.1 and SOURCE_DATE_EPOCH=1796520000 matched byte-for-byte (85,847 bytes; SHA-256 44d617b762ead0467eb60fb5416575e9d43bc042f5e29c383919f24d57fce82d). The full 74-test experimental SPIDER suite also passed separately in 5.443 seconds; it remains a separate laboratory project, not packaged live crawling capability. Clean base wheel installation, all 24 installed CLI help checks, archive digest/RECORD inspection and an installed six-assessment, three-project synthetic demonstration passed. The demo showed one decreased count, two increased counts and an explicitly unknown trend across separate projects. No new mandatory dependencies or production changes.


## Testing

```powershell
python -m unittest discover -s tests -v
python sirr_web_audit.py --version
```

Tests use synthetic HTML/XML, mocked DNS/HTTP transports, and injected response fixtures; they do not contact external websites. No live network integration test or independent security audit is claimed for this build.

Exit codes: `0` = primary response 2xx, `1` = primary response non-2xx, `2` = input, network or output failure. Auxiliary robots/sitemap errors are recorded in the report without changing the primary response exit code.

## License

MIT, copyright 2026 SIRR LABS. This applies to this standalone utility only.

[Official website](https://sirr.network/) · [Engineering services](https://sirr.network/services) · [Research and insights](https://sirr.network/insights)


## ENGINE integrity assurance (development candidate)

The bounded ENGINE now checks local queue, journal and resource accounting before taking ownership of a ready job and before exporting its observations. The new read-only audit command also runs SQLite quick_check:

```sh
sirr-engine job.db audit
```

The audit checks supported origin and URL scope, depth and request budgets, root identity, observed status and retained HTML, recomputed byte/link totals, journal/page correspondence, prior successful robots preflight records, terminal backpressure and uncertain reservations. It neither repairs nor replays jobs. It verifies local logical consistency, not original HTTP delivery, authorization, authenticity or the content of historical robots policies; those policy bodies are not retained by ENGINE. A running job may be active or interrupted. Use trusted local databases, preferably while quiescent; transitional running states can be rejected. A passing audit is not approval to run an unauthorized crawl. No schema migration, public request budget increase, transport changes or production deployment.

All 424 core tests (ten new) and 107 separate laboratory tests passed locally on Linux/Python 3.13.5 in 3.632 s and 5.581 s, respectively. The new tests use disposable SQLite databases and mocked transport: valid pause/resume, unknown and interrupted outcomes, missing preflight records, mismatched statuses, resource accounting, cross-origin queue entries, missing database and terminal server backpressure. Invalid-state fixtures were rejected before fetch invocation, and the database bytes remained unchanged. No live-site integration or independent security review is claimed.


## Paired release candidate — v0.27.0

This draft core package was built and installed with the companion workstation v0.2.0 from PR #27. The core audit and export changes are unchanged from the tested assurance implementation. All 424 core and 113 laboratory source tests passed together in the combined checkout. Both wheels were built twice identically under the same Linux/Python 3.13.5 toolchain; all 48 wheel RECORD entries and 25 installed command help checks passed. The installed workstation directly imported a mocked-transport ENGINE database, verified its nested bundles, preserved an unknown status and left the source database SHA-256 unchanged. The core candidate wheel is 87,261 bytes (SHA-256 16097c1a8c2a2416cd91ad7e14fb2fce6e09223a7279fbdc67abe7385dbc73e3). Both PRs remain drafts and must be reviewed together before release. Main is still v0.26.0; no public-network expansion, independent review, or full installed regression suite is claimed.


## Bounded HTTPS response-framing assurance

The collector now checks explicit framing for retained HTTP 200 HTML and plain-text bodies. Fixed-length responses must match their declared length; duplicate or malformed lengths, conflicting Content-Length and Transfer-Encoding, unsupported encoding and declared oversized bodies are refused. Chunked responses continue to use Python's HTTP parser and the existing body bound; truncated chunk data is rejected. Close-delimited bodies are intentionally refused because a disconnect cannot distinguish completion from truncation. This restricts compatibility with some valid servers. Full chunk trailer syntax/size validation and end-to-end request deadlines are not provided. Explicit response cleanup supplements connection cleanup.

Fifteen additional tests use actual Python HTTPResponse parsing of local byte streams with mocked connections. They verify truncation and framing errors, body bounds, rejection of truncated robots policy before any page request, preservation of unknown ENGINE observations and cleanup. All 439 core and 116 laboratory source tests passed locally (3.606 s and 5.461 s). Separately, a generated loopback TLS fixture delivered 24 pages and one robots response, each exactly once, with all 5,011 response-body bytes matched to the expected fixture content and certificate/hostname verification enabled. The fixture exercised the new body reader, not production DNS or scheduling. No public website requests were made. Public limits, authorization, DNS policy, robots policy and transport pacing remain unchanged. Existing candidate wheels predate this patch and are not updated by this source-only draft.


## Cooperative request lifecycle and run admission limits

ENGINE run now accepts a local cancellation callback (Python API) and an optional integer max_run_seconds (1–3600). The CLI exposes --max-run-seconds. Checks occur before and after the existing pacing sleep, before reserving the next robots or page request. A reservation is still persisted before transport starts. A clean pause retains observations and can leave a ready job with reason cancelled or run_deadline; exhaustion of queue or request budget takes precedence. Resume requires explicit authorization and a fresh robots preflight. In-flight interrupts retain the existing fail-closed behavior. No automatic replay or recovery is introduced.

This is cooperative admission control, not a hard request or wall-clock deadline. Pacing sleep, database lock acquisition, DNS, transport, parsing and final settlement may extend elapsed time beyond the admission target. The callback must be fast and reliable; it is not a signal handler or an in-flight socket cancellation mechanism. CLI cancellation via Ctrl+C retains the existing interruption behavior. The local database schema is unchanged, but older audited versions may reject the new ready-state reason values. Use matching candidate code for pause/resume.

Eight new local tests passed, including a fake monotonic clock, cancellation before requests and after robots, budget precedence, and preservation of an interrupted reservation. The full recovered source checkout ran 447 core tests in 3.684 s and 116 workstation laboratory tests in 6.260 s on Linux/Python 3.13.5, with no failures or errors. Existing public request cap, authorization, scope, pacing and transport policy remain unchanged. No new public requests or production deployment. Previously packaged candidate wheels do not include this source patch; rebuild and qualify before distribution.


## Shared origin coordination — opt-in source-only candidate

The new sirr_origin_guard module coordinates cooperating ENGINE runs through a separate local SQLite database bound to one normalized HTTPS origin. It requires explicit authorization, validates the job with ENGINE audit, durably acquires exclusive ownership and charges the maximum planned run allowance before invoking the existing bounded engine. Only clean, audited completion refunds unused allowance; clean runs that reserved attempts retain the hold during a conservative 30-second cross-job cooldown. Backpressure, denied robots policy, resource/capture errors block the guard; unexpected interruptions and uncertain settlements retain the hold. There is no lease expiry, automatic replay or reset operation. A read-only status reports the guard's lifetime charged attempts, capped at 25, including robots preflights. Individual job limits remain unchanged.

This is an optional Python API, not yet included in the wheel or exposed through a CLI or desktop. The guard is a cooperative coordination mechanism, not a global or tamper-resistant rate limiter: only runs using the same trusted guard database are counted, earlier unguarded requests are not included, and aliases/shared IP addresses are not correlated. Use a quiescent trusted workspace with no concurrent unguarded access or external database changes. Unexpected errors may require manual incident review; no recovery procedure is provided. The cooldown is not a hard execution deadline. No larger live crawling capacity is claimed.

Ten new tests passed locally using disposable databases and mocked HTTP transport and sleep. The concurrent test rejected a second same-origin job while the first held the guard; twelve independent jobs consumed 24 reservations and a thirteenth was refused before fetch invocation. Backpressure and interrupted reservations prevented subsequent guarded runs. All 457 core source tests passed in 4.561 s and all 116 laboratory source tests passed in 5.646 s on Linux/Python 3.13.5. The 30-second cooldown invocation was tested with a mock, not a real elapsed-time trial. No public requests, new dependencies, packaging changes or production deployment.
