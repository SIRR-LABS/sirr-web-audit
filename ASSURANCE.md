# SIRR Assurance

The development assurance workflow verifies the existing offline test suite and CLI entry points on Linux, Windows and macOS, across Python 3.11–3.14. It runs on pull requests targeting main, pushes to main, and manual dispatch.

## Security and scope

- Workflow permissions are limited to repository contents read.
- Checkout credentials are not persisted. GitHub-owned actions are pinned to full commit SHAs.
- Jobs use explicit runner images, bounded timeouts and a non-fail-fast matrix.
- The aggregate Assurance gate succeeds only when every matrix job succeeds.
- No deployment, secret access, production scanning or publication is part of this workflow.
- No new Python package dependencies are installed.

## Evidence and release policy

A configured matrix is not proof of compatibility. Record the actual completed workflow run and its commit before claiming support. Offline synthetic tests do not establish real-world detection accuracy, live integration reliability, or independent security assurance.

After a successful initial run, an administrator should consider requiring the stable **Assurance gate** check in the existing SIRR-MAIN-PROTECTION ruleset. This workflow does not modify branch protection; until the rule is configured, a failed check may not prevent merging.

The existing v0.7.0 engine is unchanged by this assurance stage.
