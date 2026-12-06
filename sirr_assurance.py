"""Run the SIRR offline test suite and report the exact local test outcome."""
from __future__ import annotations

import argparse
import json
import platform
import sys
import unittest
from pathlib import Path


def verify(test_dir: Path, stream=None) -> dict:
    """Discover and execute trusted local tests; never treat zero tests as success."""
    directory = test_dir.resolve(strict=True)
    if not directory.is_dir():
        raise ValueError('Test path must be a directory')
    loader = unittest.TestLoader()
    suite = loader.discover(str(directory))
    result = unittest.TextTestRunner(stream=stream or sys.stderr, verbosity=2).run(suite)
    skipped = len(result.skipped)
    expected_failures = len(result.expectedFailures)
    passed = (result.wasSuccessful() and result.testsRun > 0
              and skipped == 0 and expected_failures == 0 and not loader.errors)
    return {
        'schema': 'sirr-assurance/1',
        'python': platform.python_version(),
        'platform': platform.system(),
        'tests_run': result.testsRun,
        'failures': len(result.failures),
        'errors': len(result.errors),
        'skipped': skipped,
        'expected_failures': expected_failures,
        'unexpected_successes': len(result.unexpectedSuccesses),
        'discovery_errors': len(loader.errors),
        'gate_passed': passed,
        'note': 'Local execution only; not authenticated evidence or a security certification.',
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='Create a new JSON result file')
    args = parser.parse_args(argv)
    try:
        # Reserve the output before running tests; never overwrite existing data.
        if args.output:
            with args.output.open('x', encoding='utf-8') as out:
                report = verify(Path(__file__).resolve().parent / 'tests')
                out.write(json.dumps(report, indent=2, allow_nan=False) + '\n')
        else:
            report = verify(Path(__file__).resolve().parent / 'tests')
            print(json.dumps(report, indent=2, allow_nan=False))
        return 0 if report['gate_passed'] else 1
    except (OSError, ValueError, ImportError) as exc:
        print(f'Assurance failed: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
