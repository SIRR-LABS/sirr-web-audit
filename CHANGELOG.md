# Changelog

## 0.26.0

- Add bounded local SQLite assessment history, root-bound project IDs, payload integrity checks, scoped count trends, and combined portfolio JSON/HTML reports.
- All 414 local core tests passed (399 historical plus 15 Observatory tests), with zero failures, errors or skips. Recovered all 17 missing test files with exact Git blob hash matches. Two controlled 85,847-byte wheel builds were identical. Separately, all 74 experimental SPIDER laboratory tests passed. Installed six-assessment, three-project synthetic demo, 24 CLI help checks and wheel inspection passed. No additional mandatory dependencies, workflows or production changes.

## 0.25.0

- Add evidence-linked remediation portfolios, transparent topic prioritization, page profiles, explicit coverage gaps, historical count changes and executive JSON/HTML reports.
- All 399 local tests passed (20 new). Installed three-URL synthetic demo grouped nine observations into six remediation topics, detected two failing gates and recorded coverage gaps.
- Two controlled 81,861-byte wheel builds matched byte for byte; 23 installed CLI help checks and digest/RECORD inspection passed. No added dependencies, workflows or production changes. Intelligence output is not automatically signed.

## 0.24.0

- Reject JSON floating-point overflow in shared evidence and COMMAND readers, enforce integer bundle byte counts, and reject non-finite benchmark percentage changes.
- Add ten source-only failure-injection and defensive regression tests: actual process exits, transactional rollback, committed lease retention, uncertain crawl reservation retention, and four-thread claim/settlement of 257 synthetic URLs.
- All 379 local tests passed on Linux/Python 3.13.5. Base wheel installed; 22 CLI help checks and package inspection passed. No new mandatory dependencies, production changes, live network tests or formal release publication.

## 0.23.0

- Add repeatable bounded synthetic frontier and correlation workloads, exact queue membership and result fingerprints, wall/CPU timing, separate traced Python memory trials and median regression gates.
- All 369 local tests passed (16 new). Three 100,000-URL frontier runs had zero duplicate claims and median end-to-end duration 2.896888 s; three 250-page correlation runs had median 0.088248 s. Synthetic offline measurements only.
- Two controlled 77,461-byte wheel builds matched exactly; all 22 CLI help checks, installed benchmark and wheel inspection passed. No added dependencies, workflow or production changes.

## 0.22.0

- Add restricted offline wheel inspection with SHA-256 pinning, RECORD verification, archive safety checks, metadata and console-script inventory, and reproducibility comparison.
- Add incomplete-composition CycloneDX 1.6 export for the wheel component and declared requirements; no dependency resolution or vulnerability audit.
- All 353 local tests passed (21 new). Two controlled 74,114-byte wheel builds matched byte for byte; 27 entries inspected, 21 installed CLI help checks and installed inspector invocation passed. No new dependencies, workflows, production changes or formal release publication.

## 0.21.0

- Add optional Ed25519 detached manifest authentication, encrypted private PEM loading, independent public-key verification, exclusive signature output and separate quality-gate reporting.
- Add 20 adversarial and integration tests. Complete local regression: all 332 tests passed, zero failures/errors/skips, on Linux/Python 3.13.5 with cryptography 46.0.4. All 43 Python files and both packaging inputs matched the tested revision.
- Two controlled offline wheel builds matched byte for byte; 20 installed CLI help checks passed. No production key, mandatory runtime dependency, workflow or infrastructure change.

## 0.20.0

- Add central sirr CLI for reusable offline project configuration, integrated correlation, static HTML summaries and JSON report bundles with unsigned SHA-256 manifests.
- Add bundle integrity verification, input/output size limits, exclusive output creation and explicit quality gate exit codes.
- Add 16 tests; complete 312-test offline suite passed on Linux/Python 3.13.5. Build and install base wheel; verify 19 CLI help checks and installed end-to-end regression and bundle verification.
- No new dependencies, network expansion, workflows or production changes.

## 0.19.0

- Add unified offline correlation of discovery, semantics and accessibility observations with optional schema, render and performance integrations.
- Verify core evidence scope and input fingerprints, group related cues while retaining observations, and combine count-regression and performance-policy gates with explicit unknown states.
- Add 20 tests; all 296 offline tests passed on Linux/Python 3.13.5. Synthetic demonstration grouped seven observations into four topics and detected two failing gates.
- Build/install v0.19.0 wheel locally; verify 18 CLI help commands. No new dependencies, network expansion, workflows or production changes.

## 0.18.0

- Add eleven bounded static HTML accessibility review cues with WCAG-related references, source positions, evidence fingerprints and per-page count regression gates.
- Add 21 tests; complete 276-test offline suite passed on Linux/Python 3.13.5. Synthetic comparison detected five new findings and failed the gate. No browser accessibility-tree or compliance claims.
- Build and install v0.18.0 wheel locally; verify 17 CLI help commands. No additional dependencies, network expansion, workflows or production changes.

## 0.17.0

- Add repeat-run performance summaries, supplied resource observations, median budgets and baseline regression gates with explicit unknown states and capture-profile matching.
- Add 19 tests; complete 255-test offline suite passed on Linux/Python 3.13.5. Separate trusted local Chromium timing fixture detected a deliberately introduced 20 ms median increase; no live navigation or Core Web Vitals collection.
- Build/install v0.17.0 base wheel locally; verify 16 CLI help commands. No additional dependencies, network expansion, workflows or production changes.

## 0.16.0

- Add opt-in trusted local Chromium fixture execution and DOM capture, integrated raw/render comparison, observed request interception, WebSocket mocking and explicit limits.
- Validate inline mode with local Chromium 144.0.7559.96 and Playwright 1.57.0; detect dynamic metadata, headings, JSON-LD and links, two aborted requests and one mocked WebSocket. Experimental URL replay remains unverified because of managed navigation policy. Sandbox-enabled execution and OS isolation remain unverified.
- Add 16 tests; complete 236-test offline suite passed on Linux/Python 3.13.5. Add optional browser dependency and fifteenth CLI entry point. Build/install base wheel locally and verify all CLI help commands.
- No live crawling expansion, GitHub Actions workflow or production changes.

## 0.15.0

- Add offline restricted-profile JSON-LD diagnostics against a trusted caller-supplied vocabulary graph, with class inheritance, term checks and advisory domain/range findings.
- Add evidence paths, vocabulary/input fingerprints, explicit unsupported-context observations and bounded processing. No remote context resolution or general JSON-LD expansion.
- Add 18 tests; complete 220-test offline suite passed on Linux/Python 3.13.5 using synthetic fixtures. Official complete vocabulary release compatibility remains unverified.
- Build and install v0.15.0 wheel locally; verify 14 CLI help entry points. No new runtime dependencies, workflow or production changes.

## 0.14.0

- Add persistent bounded crawl execution database, durable request reservations, single-job ownership, explicit pause/resume and discovery snapshot export.
- Copy bounded pending seeds from the trusted same-origin frontier; do not mutate frontier lease state. Refresh conservative robots policy on every run; enforce cumulative 25-attempt cap, sequential pacing and terminal backpressure handling.
- Preserve interrupted request reservations without automatic replay; export partial observations for operator review.
- Add 16 tests; complete 202-test offline suite passed on Linux/Python 3.13.5. Build and install v0.14.0 wheel locally; verify 13 CLI help entry points. No live network testing, new dependencies, workflow or production changes.

## 0.13.0

- Add local same-origin SQLite frontier with atomic deduplicated enqueue, bounded claims, expiry recovery, stale lease rejection and 100,000 URL capacity.
- Local synthetic benchmark: 100,000 unique allocations, zero duplicates, four concurrent threads; 1.7525 s insertion and 1.1930 s allocation. No live HTTP requests.
- Add PEP 517 packaging and twelve CLI entry points; build and install a wheel locally and smoke-test all commands. No new runtime dependencies or registry publication.
- Add 13 tests; complete 186-test offline suite passed on Linux/Python 3.13.5. Existing live crawl limit unchanged; no security policy, workflow or production changes.

## 0.12.0

- Add offline raw versus rendered HTML snapshot comparison for metadata, headings, canonical references, literal JSON-LD, text/HTML fingerprints and supported internal link changes.
- Distinguish changed, unchanged and unknown observations; retain input fingerprints and existing resource budgets.
- Add 16 tests; complete 173-test offline suite passed on Linux/Python 3.13.5. Separately validate comparison using a trusted local Chromium synthetic fixture in an offline browser context.
- No automated browser acquisition, live navigation, new runtime dependencies, workflow or production changes.

## 0.11.0

- Add offline per-page metadata, heading structure, language declaration and normalized duplicate metadata observations over discovery snapshots.
- Extract literal JSON-LD types, typed IDs, context terms and explicit ID relationships without context expansion or identity resolution.
- Add six evidence-linked guidance identifiers, input fingerprints and resource budgets.
- Add 16 offline tests; complete 157-test suite passed on Linux/Python 3.13.5. No dependencies, network expansion, workflows or production changes.

## 0.10.0

- Add explicitly authorized, bounded same-origin HTTPS snapshot collection compatible with the discovery manifest.
- Require conservative robots preflight, pinned public-address TLS transport, sequential rate limiting and strict request/depth/body budgets. Never follow redirects; stop on 429/503 or collection errors.
- Add 17 offline tests; complete 141-test suite passed on Linux/Python 3.13.5. No live network validation, new dependencies, scheduled jobs, workflows or production changes.

## 0.9.0

- Add bounded offline same-origin site graph analysis from supplied HTML/HTTP snapshots.
- Distinguish observed 404/410 links, other non-2xx responses and unknown targets; calculate inbound counts and shortest observed depth.
- Add canonical findings and cycles, approximate text duplicate groups and supplied sitemap coverage.
- Add 18 tests; complete 124-test offline suite passed on Linux/Python 3.13.5. No new dependencies, network requests, workflows or production changes.

## 0.8.0

- Add offline assurance runner with explicit failed, skipped, empty and discovery-error gate handling and machine-readable results.
- Add eight tests; all 106 tests passed locally on Linux/Python 3.13.5. Verify all 22 archive files against the tested Git commit.
- Preserve GitHub Actions restrictions, branch protection, existing engine modules and standard-library runtime. No network expansion or production changes.
- Document verification limitations and security boundaries in ASSURANCE.md.

## 0.7.0

- Add 32 evidence-linked diagnostic rules, public and security profiles, optional search-AI policy, explicit unknown/not-applicable states and configurable gates.
- Check observed header values where supported; add structured-data, metadata, robots and sitemap diagnostics with remediation guidance.
- Add JSON and locationless SARIF 2.1.0 export; consumer import and complete schema validation remain untested.
- Add 14 offline tests (98 total passing locally on Python 3.13.5). Preserve capture, history, monitoring and analytics modules without network expansion or added runtime dependencies.

## 0.6.0

- Add read-only historical reliability analytics, explicit observation coverage and incident-span analysis with consistency checks.
- Add multi-target deployment gates using explicit before/after evidence record IDs and configurable severity and policy requirements.
- Add 18 offline tests (84 total passing locally), and a reproducible synthetic analytics benchmark: 5,000 records, 20 targets, median 0.6418 seconds over three local runs.
- Preserve earlier modules and dependency boundaries; no new network operations, recurring scans or infrastructure changes.

## 0.5.0

- Add opt-in single-run monitoring with authorized HTTPS target registration, persistent attempt reservations, per-target intervals and global spacing.
- Add bounded capture subprocess, policy incidents, duplicate-opening suppression, observed recovery and local alert journal.
- Store successful captures in the existing verified history; reject stale completions and preserve failure records separately.
- Add 12 offline tests (66 total passing locally on Python 3.13.5). Live audit attempt failed at DNS resolution; no live integration success claimed.
- Preserve existing modules and runtime dependency boundaries. No automatic scheduling, external notifications, hosted service or infrastructure changes.

## 0.4.0

- Add offline interactive HTML intelligence terminal with target/severity filters, searchable history, chronological controls and detailed evidence inspection.
- Verify SQLite history before read-only export; bound snapshot size and refuse overwrite.
- Use hash-restricted inline script/style policy and escaped inert JSON with text-only DOM rendering.
- Add nine terminal tests (54 total passing locally) and exercise synthetic dashboard interactions in Chromium.
- Keep existing capture, evidence and history modules unchanged. No additional runtime dependencies or network operations.

## 0.3.0

- Add local SQLite history with atomic ingestion, per-target comparisons, timelines and summaries.
- Add chained SHA-256 consistency verification, independent checkpoint comparison and sealed export.
- Add 15 database tests, with all 45 offline tests passing on Python 3.13.5.
- Preserve capture and evidence modules, license and runtime dependency boundaries. No scheduled network monitoring or dashboard server.

## 0.2.0

- Add standalone offline evidence engine with deterministic SHA-256 envelopes and verification.
- Add before/after regression analysis with severity categories and explicit missing observations.
- Add configurable quality gates for HTTP success, HTTPS, metadata, headers and crawler estimates.
- Add escaped HTML comparison and policy dashboards and automation-friendly exit codes.
- Add 15 evidence tests (30 tests total), all passed locally on Python 3.13.5.
- Keep the original network capture module at v0.1.0 unchanged. No new network permissions or runtime dependencies.

## 0.1.0

Initial public development build.

- Read-only HTTP(S) audit with bounded same-host redirects, verified TLS, public-address checks and response size limits.
- Metadata, canonical URL, JSON-LD, security header, robots.txt and conventional sitemap.xml inspection.
- Local JSON and escaped HTML reports.
- Fifteen offline unit and mocked-transport tests.
- Standard-library-only runtime; no credentials or third-party runtime dependencies.

This is an early development version. Live network integration testing and an independent security review remain outstanding.
