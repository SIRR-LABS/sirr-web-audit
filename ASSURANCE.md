# SIRR Assurance — offline development verification

Run from a trusted checkout with Python 3.10 or newer:

```sh
python sirr_assurance.py --output assurance.json
```

Without --output, the JSON summary is printed to stdout. Test progress is written to stderr. Existing output files are never overwritten. Exit codes: 0 = gate passed, 1 = test gate failed, 2 = input/output or setup error. Interrupted execution can leave an incomplete output file; do not accept an incomplete report.

The runner discovers the repository's unittest suite and rejects zero tests, skipped tests, expected failures, discovery errors and unsuccessful results. It reports actual test counts and the local Python/OS environment. Only execute tests from a trusted, reviewed checkout: the runner does not sandbox test code or enforce a network firewall.

## Security boundaries

- Keep GitHub Actions disabled under the existing organization policy; no Actions workflow is included.
- Do not weaken branch protection, enable deploy keys, create personal access tokens, change production infrastructure or disclose private systems and credentials.
- Make changes on a separate branch, verify test results and published file integrity, then use a protected pull request with squash merging.
- Keep the runtime standard-library-only unless a new dependency is explicitly reviewed.

## Verification and release policy

The eight new assurance tests passed in an isolated local Linux/Python 3.13.5 environment. The 98 previously reported tests were not rerun during this change because a complete local checkout was unavailable. The combined suite must be executed before merging. Cross-platform compatibility, live integration and independent security review remain unverified.

Local JSON results are not signed or authenticated and do not establish real-world accuracy or a security certification. The existing v0.7.0 engine is unchanged.
