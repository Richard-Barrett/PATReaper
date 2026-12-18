"""Offline regression tests for the container vulnerability gate."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

GATE = Path(__file__).resolve().parents[1] / 'scripts' / 'trivy_gate.py'


class TrivyGateTests(unittest.TestCase):
    def check_gate(self, severity='HIGH', fixed='', exceptions=None, results=True):
        finding = {'Severity': severity, 'VulnerabilityID': 'CVE-test',
                   'PkgName': 'example', 'InstalledVersion': '1', 'FixedVersion': fixed}
        report = {'Results': [{'Type': 'alpine', 'Vulnerabilities': [finding]}] if results else []}
        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / 'report.json'
            exceptions_path = Path(directory) / 'exceptions.json'
            report_path.write_text(json.dumps(report), encoding='utf-8')
            exceptions_path.write_text(json.dumps(exceptions or []), encoding='utf-8')
            return subprocess.run([sys.executable, str(GATE), str(report_path), str(exceptions_path)],
                                  capture_output=True, check=False).returncode

    def test_policy(self):
        approved = {'type': 'alpine', 'cve': 'CVE-test', 'package': 'example', 'version': '1',
                    'approval': 'review-123', 'reason': 'test only', 'expires': '2099-01-01'}
        self.assertEqual(self.check_gate(), 1)
        self.assertEqual(self.check_gate(exceptions=[approved]), 0)
        self.assertEqual(self.check_gate(fixed='2', exceptions=[approved]), 1)
        self.assertEqual(self.check_gate(severity='CRITICAL', exceptions=[approved]), 1)
        self.assertEqual(self.check_gate(exceptions=[dict(approved, expires='2000-01-01')]), 1)
        self.assertEqual(self.check_gate(exceptions=[dict(approved, version='2')]), 1)
        self.assertEqual(self.check_gate(severity='LOW'), 0)
        self.assertNotEqual(self.check_gate(results=False), 0)
