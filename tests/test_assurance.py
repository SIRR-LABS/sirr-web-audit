import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sirr_assurance as a


class AssuranceTests(unittest.TestCase):
    def run_case(self, method=None, decorator=None):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            if method is not None:
                source = 'import unittest\nclass Case(unittest.TestCase):\n'
                if decorator:
                    source += '    ' + decorator + '\n'
                source += '    def test_example(self):\n        ' + method + '\n'
                (path / 'test_assurance_fixture.py').write_text(source, encoding='utf-8')
            # Discovery adds the temporary directory to sys.path and imports the fixture.
            import sys
            original = sys.path[:]
            try:
                return a.verify(path, io.StringIO())
            finally:
                sys.modules.pop('test_assurance_fixture', None)
                sys.path[:] = original

    def test_pass(self):
        self.assertTrue(self.run_case('self.assertTrue(True)')['gate_passed'])

    def test_fail(self):
        r = self.run_case('self.fail("fixture")')
        self.assertEqual(r['failures'], 1)
        self.assertFalse(r['gate_passed'])

    def test_error(self):
        r = self.run_case('raise RuntimeError("fixture")')
        self.assertEqual(r['errors'], 1)
        self.assertFalse(r['gate_passed'])

    def test_empty(self):
        r = self.run_case()
        self.assertEqual(r['tests_run'], 0)
        self.assertFalse(r['gate_passed'])

    def test_skip(self):
        r = self.run_case('pass', '@unittest.skip("fixture")')
        self.assertEqual(r['skipped'], 1)
        self.assertFalse(r['gate_passed'])

    def test_expected_failure(self):
        r = self.run_case('self.fail("fixture")', '@unittest.expectedFailure')
        self.assertEqual(r['expected_failures'], 1)
        self.assertFalse(r['gate_passed'])

    def test_missing_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                a.verify(Path(tmp) / 'missing', io.StringIO())

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'result.json'
            output.write_text('keep', encoding='utf-8')
            with patch.object(a, 'verify') as verify:
                self.assertEqual(a.main(['--output', str(output)]), 2)
                verify.assert_not_called()
            self.assertEqual(output.read_text(encoding='utf-8'), 'keep')
