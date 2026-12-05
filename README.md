# SIRR WEB AUDIT

**Version 0.5.0 — controlled monitoring development build**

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
