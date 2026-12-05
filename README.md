# SIRR WEB AUDIT

**Version 0.1.0 — initial standalone development build**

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
