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


## Phase III — checkpointable 100,000-page loopback HTTPS experiment

The ultra_lab.py experiment shares the generated loopback HTTPS fixture and verified TLS clients. It adds a persistent job state, a session journal, an indexed frontier, clean pause/resume and streaming stored-response verification. Limits: 100,000 generated pages, 16 workers, 2,000 admissions per second, 64 MB stored response payload budget, bounded batches. The admission limit applies only to this controlled local fixture, not public websites. Each session generates a fresh ephemeral server and temporary TLS certificate, with a fresh exact fixture robots check. A running or uncertain reserved state is refused rather than automatically replayed. This is clean checkpoint recovery, not recovery of an interrupted in-flight network operation.

```sh
python -m unittest -v test_ultra_lab
python ultra_lab.py ultra.db init --pages 100000
python ultra_lab.py ultra.db run --workers 16 --rate 2000 --step 25000
# Repeat the run command three more times against the same database.
python ultra_lab.py ultra.db verify
```

Four successive sessions downloaded 25,000 pages each. Reported session durations were 19.122467, 18.752051, 18.670532 and 19.501769 seconds (76.046819 seconds combined, excluding pauses between invocations). Server request counts matched session reservations exactly in all four sessions: 100,000 page GETs plus four robots GETs, zero duplicate page requests, 64 successful TLS connections total. The final read-only database verification confirmed 100,000 observed pages, zero invalid bodies, 21,866,647 stored response bytes matching the job counter, and SQLite integrity_check ok. Five new tests passed, covering clean resume, simulated uncertain state refusal, 503 handling, digest tampering and bounds.

A response delivery timeout interrupted the preceding assistant turn after the third completed session. The saved database was reopened and the fourth session completed, without repeating the earlier 75,000 page downloads. These are single-job controlled results, not public-web speed or a competitor comparison. Generated fixture metadata and counters still occupy memory; only stored-response verification streams rows. No adaptive concurrency, actual process-kill recovery experiment, arbitrary-target HTTPS support, public DNS/IP pinning, general robots parser, strict total deadline or production integration is claimed. The packaged 25-request public crawler and protected main branch remain unchanged. Full v0.26 regression verification remains pending.


## Phase IV — FORTRESS incident inspection and verified checkpoint copies

The fortress_lab.py extension provides read-only structural and content validation of trusted local ULTRA databases. It checks the job, session sequence, preflight states, request state invariants, fixture paths, stored byte counts, observed bodies/titles and digests, plus SQLite integrity. It separates pending, uncertain reserved, failed and undiscovered counts and computes a deterministic fingerprint of observed paths and body digests. A running database may be actively executing or interrupted; the audit does not determine process liveness. It never changes request states or replays traffic.

```sh
python -m unittest -v
python fortress_lab.py ultra.db audit
python fortress_lab.py ultra.db copy snapshot.db
```

The copy command uses SQLite backup into a new exclusive path, requires a valid clean paused or complete checkpoint, then compares the logical audit of the copy and source. It does not assert byte-identical databases, authenticated provenance or equality of every metadata field. Use only in a trusted, quiescent local workspace; never resume from a stale copy after the original job has advanced. No automatic restoration, repair or forced recovery is provided.

All 31 combined local integration tests passed, including eight new FORTRESS tests. A real child process downloaded a fixture page over verified HTTPS, signaled a deterministic post-fetch barrier, and was forcibly killed before settlement. The ten previously committed page bodies and their observed fingerprint survived; four reserved requests remained uncertain. A subsequent run refused to start before creating a server or issuing requests. The audit rejected digest, session-state and byte-count tampering; it refused to copy an interrupted or stopped job and preserved existing destination files.

The actual prior 100,000-page ULTRA database was audited again without network requests: 100,000 verified observations, four sessions, zero pending/uncertain/failed/undiscovered pages, 21,866,647 stored response bytes, SQLite integrity ok. A separately created 41,541,632-byte SQLite snapshot passed the same logical audit. Single local measurements: audit 0.807961 seconds; copy plus re-verification 1.743642 seconds. This does not demonstrate power-loss durability or distributed exactly-once execution. The production-facing crawler, main branch and pending Observatory regression gate remain unchanged.


## Phase V — TITAN indexed technical intelligence

The titan_lab.py experiment reads a clean trusted ULTRA fixture database, validates it through FORTRESS, and builds a separate exclusive SQLite index of observed pages, normalized first titles and descriptions, declaration counts, heading/language cues, distinct directed fixture links and shortest observed root-link depth (bounded to 64). It fingerprints indexed source observations and re-audits the source after building. Twelve static review queries supply counts and up to five sample paths per rule; the index retains full page and edge records. Missing declarations are review cues, not automatic SEO errors. Unobserved targets are not broken links. Exact duplicates are not semantic similarity. Outside-fixture references are counted but never contacted.

```sh
python -m unittest -v
python titan_lab.py ultra.db titan.db --output titan.json
python titan_lab.py ultra.db titan-html.db --format html --output titan.html
```

Use fresh destination paths in a quiescent trusted local workspace. Analysis accepts at most the ULTRA fixture bounds and one million distinct edges, with per-body parsing bounded by the existing fixture body limit. The index is not a security boundary for hostile databases. Failed output generation may leave an incomplete report file; do not treat its existence as a successful analysis.

All 40 combined local integration tests passed (nine new, 4.881 s). The actual previously collected 100,000-page local HTTPS dataset was indexed in 7.141000883 s including source audits and index integrity checking. The separate SQLite index occupied 28,405,760 bytes; it contains 100,000 pages and 199,999 distinct directed internal edges. All observed pages were reachable within depth nine, with zero unobserved internal target edges. The fixture had no title duplicates and deliberately lacks descriptions and canonical declarations. The original database SHA-256 remained unchanged (18f837c9bcf4d423ad096b8fd7648b89ed91fe6f513e478a37758b69600bd6fe). No new network requests were needed for this measured analysis. The synthetic site has simple generated bodies and a regular graph; these figures do not demonstrate real-world SEO accuracy, arbitrary site support, browser rendering, adaptive concurrency, general URL resolution or public-web crawling speed. The protected main branch, packaged crawler, and pending Observatory regression gate remain unchanged.


## Phase VI — ATLAS offline canonical, robots and hreflang intelligence

The atlas_lab.py experiment accepts JSON Lines containing supplied, trusted observations of a single HTTPS origin. It is independent of the generated fixture's path structure and makes no network requests. Each line is an object with url and integer status, optional html (string, for 2xx observations only), and optional x_robots_tag (one supplied header string). It rejects duplicate JSON keys and duplicate normalized URLs, restricts URLs to an ASCII HTTPS hostname without explicit port, credentials, fragment or dot segments, and resolves a limited subset of relative relationship references. No acquisition or browser interpretation is implemented. Use UTF-8 JSONL, fresh index paths, and trusted local files. Retain original evidence separately.

Example input line:

```json
{"url":"https://example.com/","status":200,"html":"<html><head><link rel=\"canonical\" href=\"/\"></head><body>Example</body></html>"}
```

```sh
python -m unittest -v
python atlas_lab.py analyze observations.jsonl atlas.db
python atlas_lab.py query atlas.db canonical_missing --limit 100
python atlas_lab.py query atlas.db hreflang_return_missing --limit 100 --after https://example.com/p/10
```

The analyzer streams up to 100,000 observations, 64 MB total input, 256 KiB per JSON line and one million declared relationships into a new SQLite index, fingerprints the exact supplied input bytes, and checks index integrity. Eighteen fixed SQL review queries return affected page counts and sample URLs; read-only keyset pagination exports matching URLs as JSON. The queries count pages, not individual defects, and counts can overlap. They include response status, unobserved HTML, supported generic robots directives, unknown header scope, canonical declaration counts and destination conditions, canonical hops, hreflang label conflicts and missing reciprocal declarations, and exact HTML hash duplicates. A missing observation is not a failed response, and a missing canonical is not an automatic SEO error. Only explicit head metadata is interpreted. Base href prevents relationship resolution. The generic comma-separated X-Robots-Tag profile treats unfamiliar/scoped values as unknown. Hreflang uses a restricted syntax heuristic, not registry validation or complete cluster analysis. Canonical hops are not complete cycle detection. Header presence and absent optional fields do not establish complete HTTP evidence. Trusted local index only; no hostile database isolation.

All 53 combined laboratory tests passed (13 new, 4.641 seconds, Linux/Python 3.13.5). The prior ULTRA database's 100,000 verified fixture bodies were exported as supplied JSONL observations using synthetic example.com URL identities, with supplied status 200. The 28,955,532-byte input indexed in 6.796383 seconds; index 22,659,072 bytes. This dataset has no canonical/hreflang declarations, so it establishes ingestion scale rather than relationship-heavy accuracy. The original crawl database SHA-256 remained unchanged.

A separate generated 20,000-page fixture with 39,900 declarations indexed in 1.945338 seconds (10,432,512-byte index). It consisted of 10,000 pairs with self canonicals and reciprocal language alternates, with 100 deliberately omitted return links and 100 noindex directives. The five expected affected-page count assertions matched: 100 missing return links, 100 noindex observations, 100 canonical-to-noindex observations (including self canonicals), zero missing canonicals and zero unobserved hreflang destinations. These are controlled offline measurements, not independent precision/recall benchmarks or proof of search-engine indexability. No new packaged dependencies, public-network traffic, live crawling expansion or production changes. Main remains protected at v0.25.0; the v0.26 full regression gate is still outstanding.


## Phase VII — NEXUS unified evidence bundles and issue investigation

NEXUS builds a fresh local evidence bundle with retained JSONL observations, an ATLAS index, a unified URL/rule issue index, JSON and static HTML summaries, and an unsigned SHA-256 file manifest written last. Fixture mode additionally audits a clean nonempty ULTRA checkpoint through FORTRESS, builds a TITAN index, checks matching page digests and scope between engines, and represents overlapping canonical-missing and canonical-multiple queries once through ATLAS. Supplied single-origin HTTPS observations use ATLAS only. No network acquisition is performed; generated fixture identities and status are synthetic labels, not public HTTP captures.

```sh
python -m unittest -v
python nexus_lab.py build ultra.db nexus-bundle --fixture
python nexus_lab.py build observations.jsonl supplied-bundle
python nexus_lab.py verify nexus-bundle
python nexus_lab.py issues nexus-bundle titan:description_missing --limit 100
python nexus_lab.py evidence nexus-bundle https://example.com/
python nexus_lab.py compare current-bundle baseline-bundle
```

Use new bundle paths in a trusted, quiescent local workspace. Failed builds may leave partial directories without a manifest. The original evidence remains separate from derived indexes, and each retained observation can be retrieved with its supplied status, body hash, input hash and exact JSONL line hash. The explorer uses read-only keyset pagination (maximum 1,000 rows per call). Each operation checks the fixed inventory and file fingerprints; this is integrity checking, not authenticated provenance, semantic validation of a deliberately rehashed database, race-free isolation or hostile input sandboxing. Retained HTML can contain sensitive material; do not publish private evidence. Comparison uses SQL set differences of page-rule membership, including equal-total replacements, and requires matching mode, origin, observed URL scope, engine fingerprints, rule inventory and supported coverage. Unknown returns exit 3. The result counts membership changes, not proven defect fixes or complete site coverage; rules can overlap, and static review cues are not search-ranking predictions.

All 65 combined laboratory tests passed (12 new, 5.050 seconds, Linux/Python 3.13.5). A single integrated run against the previously downloaded 100,000-page local HTTPS fixture built 28 distinct rule queries, 200,000 page-rule matches and 100,000 distinct affected URLs in 16.363813 seconds, including source audit, index construction and manifest creation. The matches comprise 100,000 missing-description and 100,000 missing-canonical review cues from the deliberately simple generated HTML. A separate bundle verification passed; the original crawl database SHA-256 was unchanged. Two paginated queries retrieved 2,000 unique URLs in 0.206998 seconds including repeated bundle hash verification. A two-page synthetic before/after comparison correctly detected one added and one removed noindex match and one added and one removed canonical-to-noindex match despite unchanged totals. No public-web throughput or independent diagnostic accuracy is claimed. No packaged dependencies, production changes or live crawler limit changes. The protected main branch and pending Observatory regression gate remain unchanged.


## Phase VIII — COMMAND CENTER local desktop workstation

The center_lab.py experiment opens a previously generated NEXUS bundle in a local Tkinter window. It exposes URL-prefix, diagnostic-rule, HTTP-status and observed-HTML filters; bounded keyset pagination; retained evidence and associated rule inspection; CSV/JSON export of the currently displayed page; and historical comparisons against a selected baseline bundle. It uses the existing NEXUS bundle verification and read-only SQLite access. Captured HTML is displayed as plain text rather than executed. The application opens no listening server, makes no network requests, and never overwrites an export file. Exported review rows may contain sensitive URLs; review before sharing.

```sh
python -m unittest -v
python center_lab.py /path/to/nexus-bundle
```

Python with Tkinter and a working desktop display is required. Run in a trusted, quiescent local workspace; unsigned hashes detect ordinary modifications but do not authenticate the source. The interface is synchronous, so hashing or scanning large bundles can temporarily block the window. The current view uses 100-row forward pages, with first-page reset; exports contain only displayed rows, not the entire dataset. Export uses the currently loaded rows and does not freshly verify the bundle. There is no project registry, live acquisition, automatic monitoring, full graph viewer, multi-user authentication, or Windows/macOS validation.

All 74 combined laboratory tests passed (nine new, 5.052 seconds). A separate real Tk 8.6 window smoke test under Linux virtual X11/Python 3.13.5 opened the 100,000-page, 200,000-review-row NEXUS bundle in 0.282393 seconds, confirmed 200 distinct URLs across two pages, applied combined rule/prefix filters, opened retained evidence, exported CSV and JSON, and exercised the existing historical comparison backend on a separate paired fixture. The issue database hash remained unchanged. This is one local measurement, not a cross-platform UX benchmark. The packaged public crawler and protected main branch remain unchanged; complete OBSERVATORY regression verification is still required.


## Current integration status — full core regression gate cleared

The historical partial-suite statements above describe the original laboratory milestones. The missing 17 core test files have since been recovered byte-for-byte from the pinned OBSERVATORY revision. All 414 core tests and all 74 laboratory tests passed in separate local runs on Linux/Python 3.13.5 (3.464 s and 5.443 s respectively). OBSERVATORY v0.26.0 was merged to protected main at f97cb638d15774643fa759e7f5ff1797ee2c5d9068df03d33aa71bbb574722e1. All 16 laboratory Python files were matched against the pinned SPIDER draft tree. The SPIDER draft remains a source-only experiment, not an integrated or production-ready public crawler; its public-network security review, integration, and cross-platform validation are outstanding. The packaged 25-request cap remains unchanged.


## Phase IX — offline ENGINE to COMMAND and NEXUS integration

The integration_lab.py bridge accepts an existing bounded sirr-engine export (sirr-discovery-input/1 with ENGINE collection metadata), validates the supported single-origin URL and body profile, preserves the exact input bytes, and projects all exported pages to canonical JSON Lines. Unknown HTTP status remains null, not a fabricated HTTP failure or success. ATLAS now accepts null status without HTML and treats declared internal canonical/hreflang targets with unknown status as unobserved. Existing response header evidence is not reconstructed: ENGINE exports do not retain headers. Noindex absence is not proof of indexability. NEXUS retains its supplied-observation mode (18 rules); the fixture-only TITAN path is not used for ordinary ENGINE exports.

From a trusted checkout containing the v0.26 core and this experimental directory, set PYTHONPATH to the repository root (or install the v0.26 core locally first). With an already collected ENGINE job database and new output paths:

```sh
sirr-engine job.db export --output snapshot.json
python experiments/spider_lab/integration_lab.py build snapshot.json integrated
python experiments/spider_lab/integration_lab.py verify integrated
python experiments/spider_lab/center_lab.py integrated/nexus
```

The integrated directory retains the source snapshot, project configuration, JSONL projection, COMMAND bundle, NEXUS bundle and an outer unsigned manifest. Verification checks the outer inventory and hashes, invokes both nested verifiers, and checks source hashes, scope and observation counts. It does not authenticate capture provenance, attest freshness, or prove the derived data against hostile rehashing. Run only in a trusted local workspace. Exported URLs exclude some unvisited frontier entries; full-site coverage is never established. The bridge retains the existing 25-request budget, maximum 24 exported pages and existing body limits, and rejects any projected line exceeding the ATLAS line budget. Failed builds can leave partial directories; use a fresh destination, and require successful verification rather than mere directory existence.

All 414 unchanged core tests and all 84 laboratory tests passed locally on Linux/Python 3.13.5 (ten new integration tests). Mocked ENGINE transport generated actual durable database exports with 200/404 and 200/unknown observations; the bridge preserved both URL identities, correctly classified unknown targets, detected source and nested report modifications, and refused overwrite and invalid scope. The original database and exported snapshot bytes were unchanged. This bridge does not acquire pages or alter request scheduling. No public-network test, public crawl capacity expansion, browser acquisition, packaging integration or new production release is claimed.


## Phase X — ATLAS PRO relationship diagnostics

ATLAS now supplies 25 fixed review rules; NEXUS exposes 25 supplied-observation rules or 35 in the generated fixture mode with TITAN. Seven added rules cover canonical cycle membership, successful canonical targets with missing HTML evidence, hreflang non-success and noindex destinations, successful hreflang targets with missing HTML evidence, external alternates, and missing hreflang self-reference. Nested template contents are excluded from static relationship/directive extraction. Canonical cycle detection uses an iterative functional graph of uniquely declared, resolved, same-origin, non-self canonical links between observed HTML pages. Incoming tails are not cycle members; ambiguous and unobserved relationships do not establish cycles. Graph memory is bounded by the existing page cap, not constant-space. Hreflang labels retain the existing syntax heuristic; external targets remain unverified and self-reference is a review cue. These are not search-engine indexability verdicts.

ATLAS indexes now use SQLite user_version 2 and report schema sirr-atlas/2. Create a fresh index or bundle from retained observations; direct ATLAS queries reject older indexes. No in-place migration or overwrite. NEXUS comparisons across different engine fingerprints/rule inventories remain unknown. The two new missing-HTML target rules count toward unknown coverage. Existing NEXUS bundles are retained, not rewritten.

All 414 core tests and 96 laboratory tests passed locally (12 additional tests; 4.036 s and 6.519 s respectively). A 10,000-page generated fixture included 100 disjoint two-node cycles, 100 incoming tails and 9,700 self-canonicals. Both expected count assertions passed: 200 cycle members and 300 canonical-hop pages; analysis took 0.711 s. An iterative 100,000-node chain test passed. Re-indexing the prior 100,000-page local fixture observations took 7.217 s (22,667,264-byte index). Re-indexing the prior 20,000-page, 39,900-declaration generated relationship fixture took 2.220 s (10,440,704-byte index); it reported 100 missing reciprocal declarations, 100 hreflang-to-noindex observations and 19,900 pages with supported alternates but no self-reference. The latter is an observed property of the simple two-page pair fixtures, not an independent accuracy benchmark. No public network acquisition, production changes, packaging changes or crawler-cap expansion.


## Phase XI — RENDER PRO paired snapshot integration

NEXUS accepts raw and rendered JSONL observations from the same restricted HTTPS origin and exactly matching URL scope, with an explicit root. This reuses the bounded core sirr_render comparison and adds literal generic meta robots and hreflang comparisons via ATLAS. It indexes 17 rendering change/coverage filters alongside 25 raw ATLAS review rules. Existing COMMAND CENTER search and evidence inspection expose both retained captures, line fingerprints and added/removed supported links. Table status and body hash continue to represent the raw capture. Render filters denote changes, not automatically defects; literal changes are not proof of JavaScript causation.

From the v0.26 core checkout with the experimental directory available (or with the v0.26 package installed):

```sh
python experiments/spider_lab/nexus_lab.py build raw.jsonl paired-bundle --rendered rendered.jsonl --root https://example.com/
python experiments/spider_lab/nexus_lab.py verify paired-bundle
python experiments/spider_lab/nexus_lab.py issues paired-bundle render:meta_noindex_added
python experiments/spider_lab/center_lab.py paired-bundle
```

Set PYTHONPATH to the core repository root if using an unpackaged checkout. The paired mode retains both inputs and its delta report in the unsigned manifest inventory. The existing core bounds apply: up to 250 pages per input, restricted canonical URL identities (no query strings), core input and link limits, and ATLAS line limits. Missing captures must be represented explicitly (null HTML/status as appropriate); mismatched URL scopes are rejected. Non-observed pairs produce capture_unknown, not invented changes. HTTP header directives are not compared as DOM metadata. Historical paired-bundle comparisons are disabled until a matching capture profile can be established. The existing comparison and bundle integrity limitations apply. No acquisition, browser execution, or network traffic is introduced.

All 414 unchanged core tests and 107 laboratory tests passed locally on Linux/Python 3.13.5 (11 additional tests; 3.658 s and 6.128 s respectively). A 250-page synthetic paired demonstration built a verified bundle in 0.259 s, with 100 changed, 140 unchanged and 10 unknown captures. All five expected count assertions matched: 100 title changes, 100 pages with added links, 25 added meta noindex cues, 10 unknown captures and zero link removals. The original input hashes remained unchanged, and the existing desktop search/detail backend retrieved the expected rows and both observations. This is an offline supplied-snapshot experiment, not a browser benchmark, live website accuracy assessment or independently validated SEO result. No changes to the published core, public crawl capacity, VPS or browser security configuration.


## Phase XII — installable SIRR WORKSTATION companion

The offline workstation now has one command and a separately installable companion wheel (sirr-workstation 0.1.0), with an exact dependency on the published development core sirr-web-audit 0.26.0. It is not a core release or public crawler expansion. The staging script copies eleven explicitly listed runtime modules into a private package namespace, rewrites their known inter-module imports to relative imports, compiles the resulting source and emits source/package SHA-256 mappings. It includes the MIT license. Run from a trusted repository checkout with the v0.26 core available, with a new staging directory:

```sh
python experiments/spider_lab/stage_workstation.py workstation-stage
python -m pip wheel --no-index --no-deps --no-build-isolation -w dist workstation-stage
```

Setuptools >=77 must already be available in the build environment. Install the locally built companion wheel and the independently obtained matching core wheel together with pip --no-index in an isolated virtual environment. No package registry publication is claimed. Example offline commands:

```sh
sirr-workstation build raw.jsonl assessment --rendered rendered.jsonl --root https://example.com/
sirr-workstation verify assessment
sirr-workstation search assessment --rule render:meta_noindex_added
sirr-workstation evidence assessment https://example.com/
sirr-workstation export assessment --format csv --output results.csv
sirr-workstation desktop assessment
sirr-workstation import-engine snapshot.json integrated
sirr-workstation verify-engine integrated
```

The command interface exposes nine subcommands and no live acquisition command; generated loopback research modules remain included as internal dependencies. The existing local trust assumptions, resource limits, partial-directory behavior, unsigned integrity limitations and comparison restrictions still apply. Export is a single bounded page, not all results. The namespaced imports change the packaged engine fingerprints relative to source-tree builds; rebuild from retained observations when historical engine fingerprints differ. Tkinter and a graphical display are required for desktop mode.

All 414 unchanged core tests and 107 laboratory tests passed (3.694 s and 5.437 s respectively, Linux/Python 3.13.5). Two controlled companion wheel builds using setuptools 82.0.1 and SOURCE_DATE_EPOCH=1796520000 matched byte-for-byte (39,135 bytes; SHA-256 3ebe4e2f73de1d1e399c8ca4861c18895a95e25e0193a7d219c334f0605baa79). ZIP integrity and all 18 RECORD entries were checked independently. A clean virtual environment installed the two local wheels without network access, passed pip check, 24 core CLI help checks and nine workstation subcommand help checks. Separate installed end-to-end smoke tests verified paired capture build, search, evidence, CSV export, overwrite rejection, unknown comparison exit code, ENGINE import and nested bundle verification. Tests of the untransformed source and installed smoke tests are distinct; no full installed regression suite, Windows/macOS GUI validation, new browser acquisition or public network expansion is claimed. Main remains at v0.26.0, protected and unchanged.


## Phase XIII — paired release candidate and direct job import

Workstation v0.2.0 now pins core v0.27.0 from draft PR #28. Build from a combined checkout of the two draft source trees; this branch alone still has the older core. The new import-job operation uses the audited read-only ENGINE export, rejects running/interrupted jobs and missing or symlinked database paths, then builds the existing retained snapshot and nested COMMAND/NEXUS bundle from a temporary local export. It never initiates or resumes collection. Use trusted, quiescent local workspaces and new output paths.

```sh
sirr-workstation import-job job.db integrated
sirr-workstation verify-engine integrated
sirr-workstation desktop integrated/nexus
```

Six new source tests passed: database preservation, unknown status, corrupted state, interrupted state, missing source and no overwrite. All 424 core and 113 laboratory source tests passed in the combined local checkout (3.779 s and 5.827 s respectively). The two candidate wheels built twice identically; the companion wheel is 39,383 bytes (SHA-256 c747178ef686a7b64a95b0dfc178f414dd8ba47459d9867bb68fe5efe726db1c). Clean offline installation, pip check, 25 installed entry point help checks and ten workstation subcommand help checks passed. All 48 RECORD entries matched. The installed direct import and nested verification passed on a disposable ENGINE job produced with mocked transport; one known and one unknown status were retained and the original database hash was unchanged. No full installed regression suite, new graphical-platform verification, public-network expansion or production deployment is claimed. Both candidates remain drafts; published core main is v0.26.0.


## Phase XIV — installed release qualification, workstation v0.2.1

The combined core v0.27.0 and companion v0.2.1 candidates passed 424 core and 116 laboratory source tests. Tests were also run from a test-only checkout outside the installed modules: 416 installed core runtime tests and 116 installed workstation tests passed. Eight tests of the source-only assurance runner were run separately (the runner is intentionally not packaged). The laboratory test imports, including the crash-test subprocess, were adapted only to address the installed sirr_workstation namespace. Qualification ran locally on Linux/Python 3.13.5 using a virtual environment with system site packages and record-checked local copies of cryptography 46.0.4, cffi 2.0.0 and pycparser 3.0. Tests use mocked transport, disposable databases and controlled loopback fixtures. Some SQLite ResourceWarnings were observed; several fixture tests use connection context managers without closing the connection. Resource-warning-free execution is not claimed.

Workstation v0.2.1 handles Tk initialization/display errors with a controlled exit code 2 rather than a traceback, and closes the root window on exit or initialization failure. Three new lifecycle tests cover unavailable display, initialization cleanup and normal close. The actual headless command returned 2 without traceback. The installed Linux/Tk 8.6 desktop on a virtual X11 display opened a 250-page paired assessment, paginated 200 distinct URLs, filtered 125 changed-title rows, opened the retained paired evidence window, exported CSV and preserved the bundle hashes.

Two controlled v0.2.1 wheel builds were identical (39,477 bytes; SHA-256 d0057b85597079f95c71742c0a924f4676e25cac79c9a9960e7441f6f51da8c9), and all 18 wheel RECORD entries were verified. The core wheel remains the previous v0.27.0 candidate with its exact dependency pin. Both candidates remain drafts. Windows/macOS validation, independent security review, live website qualification, larger public request limits and browser acquisition are not established.


## Phase XV — trusted local browser-to-NEXUS bridge

The source-only browser_bridge.py command connects the existing core trusted-fixture renderer to a paired NEXUS bundle. It retains the parsed fixture as JSON, the renderer report, raw and rendered observations, and nested issue index. Verification is offline: it checks the outer inventory and fingerprints, recomputes the core snapshot comparison, checks fixture identity and root, and verifies the nested bundle and projected observation identities. It does not execute scripts or establish authenticated capture provenance. Existing output directories are refused; failed builds may leave partial directories. One explicitly trusted fixture per build, with the existing renderer and ATLAS line limits. Use a trusted local workspace. Never execute untrusted site content. This does not add a live browser collector or a new workstation wheel.

Nine new mocked-capture integration tests passed; the complete combined source suites passed 457 core tests (4.212 s) and 125 laboratory tests (6.178 s), Linux/Python 3.13.5. An actual Chromium 144.0.7559.96 inline fixture ran with explicit sandbox opt-out, changed title, description, canonical, meta noindex and internal link, and all five NEXUS assertions passed in 1.169 s for one fixture. Source bytes remained unchanged and both retained observations were inspected. The external-asset replay attempt failed with ERR_BLOCKED_BY_ADMINISTRATOR; no policy workaround was attempted. Inline execution takes place at about:blank; root and status are synthetic analysis labels. Browser offline settings and interception are not OS isolation. Secure untrusted browser acquisition, multi-page automation, live-site benchmarking and packaging integration remain outstanding. No public crawler changes or VPS deployment.


## Phase XVI — ORACLE supplied visibility measurements

Workstation source v0.2.2 adds visibility and visibility-compare commands for supplied organic search results and answer citation observations. The input schema sirr-visibility-input/1 contains target_host, captured_at (UTC), plan and observations. Each plan case has id, query, surface (organic or answer_citations), provider, locale, profile and depth (1–50 for organic; null for citations). Each observation has id, state (complete or unknown), urls and evidence_ref. Complete means the caller asserts the supplied result window is complete, including valid empty results; unknown requires null URLs and evidence reference. Omitted cases are unknown. Up to 250 planned cases, at most 50 URLs per observation and the existing 8 MB JSON input bound. Exact ASCII DNS host matching only; no URL retrieval, redirects or subdomain matching. Organic positions are one-based within the supplied ordered list, citations have no rank. No provider APIs or credentials are required.

Reports separate provider, surface, locale, profile and depth; coverage is observed/planned and presence is present/observed, null when no observations. Matching plan digests and target are required for comparison, with increasing claimed capture timestamps. Unknown observations cannot establish gains or losses. Per-case hashes and input hashes identify canonical supplied JSON, not authenticated original provider captures. Evidence references are supplied labels, not independently validated. No global visibility score, brand-mention detection, market share, traffic estimate or live ranking assertion.

From the combined source checkout, set PYTHONPATH to the repository root and use:

```sh
python experiments/spider_lab/workstation_cli.py visibility current.json
python experiments/spider_lab/workstation_cli.py visibility-compare baseline.json current.json
```

Twelve new tests passed. Combined source suites: 457 core (5.094 s) and 137 laboratory (7.223 s) tests, both exit code zero. A synthetic 250-case demonstration included 150 organic and 100 citation queries. Current coverage was 140/150 and 90/100; presence 75/140 and 40/90 respectively. All expected comparison counts matched: 25 gained, zero lost, 90 retained, 115 still absent and 20 unknown. Assessment plus comparison took 0.022 s. Namespaced staging succeeded and both staged CLI reports matched source reports exactly. No new wheel was built or installed; prior v0.2.1 wheels do not include this feature. Real provider acquisition, provenance qualification, desktop visualization and independent search accuracy benchmarks remain pending. No public site requests, core changes or VPS deployment.


## Phase XVII — ORACLE PRO qualified offline import

The v0.2.3 candidate adds gsc-import and gsc-compare. See [ORACLE_PRO.md](ORACLE_PRO.md) for the supported English Queries CSV profile, strict input bounds, caller-declared scope, unknown-coverage semantics and qualification results. Both complete source suites passed (457 core, 148 laboratory), and both rebuilt candidate wheels installed offline with 11 focused installed-package tests passing. The source recovery used the two user-supplied GitHub draft archives at core 38b9011dae43747f2d8773c4d201ef80858d0337824e759ab05d0d1af39714ba and workstation 752ba5d4ffc4f77d99e7bf10afdcb7f9a6ec3791771032eb26bcbeb9ab6a23e9 plus the recovered review patch. Future runs must verify exact current remote file identities and apply only verified changes; do not assume these archived revisions remain current. No public crawl or provider requests, production changes or main merges. Next priority: review and consolidate source-only origin guard and browser bridge into the candidate distribution without widening network or browser trust permissions; then qualify the Windows workflow and real authorized measurements.
