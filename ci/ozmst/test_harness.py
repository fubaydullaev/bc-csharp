# SPDX-License-Identifier: MIT
import tempfile
from pathlib import Path
import sys
import unittest
import run as harness


class HarnessFailureTest(unittest.TestCase):
    def test_zero_skipped_or_failed_test_counts_never_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.trx"
            for attributes in ('total="0" passed="0" failed="0"', 'total="62" passed="61" failed="0"',
                               'total="62" passed="61" failed="1"', ''):
                path.write_text('<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">'
                                '<ResultSummary><Counters ' + attributes + '/></ResultSummary></TestRun>')
                with self.assertRaises(ValueError):
                    harness.test_counters(path)
            names = ["Test286Algorithm2DomainMatrix", "Test286Algorithm2FailedInitRecovery",
                     "Test286Algorithm2SubgroupAndOptionalCofactor", "Test286Algorithm2MessageFactoryState",
                     "Test286Algorithm2NonceRange", "Test286Algorithm2NonceFailureRecovery"]
            names += ["Other"+str(i) for i in range(62)]
            body = ''.join('<UnitTestResult testId="id'+str(i)+'" testName="'+name+'" outcome="Passed"/>'
                           for i, name in enumerate(names))
            prefix = '<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">'
            suffix = '<ResultSummary><Counters total="68" passed="68" failed="0"/></ResultSummary></TestRun>'
            path.write_text(prefix + body + suffix)
            self.assertEqual(68, harness.test_counters(path)["passed"])
            for altered in (body.replace('Test286Algorithm2DomainMatrix', 'MissingDomain'),
                            body.replace('Test286Algorithm2NonceRange', 'MissingNonce'),
                            body.replace('outcome="Passed"', 'outcome="NotExecuted"', 1),
                            body.replace('testId="id1"', 'testId="id0"', 1)):
                path.write_text(prefix + altered + suffix)
                with self.assertRaises(ValueError):
                    harness.test_counters(path)

    def test_wrong_target_dll_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            source, copied = Path(directory) / "source.dll", Path(directory) / "copied.dll"
            source.write_bytes(b"intended target")
            copied.write_bytes(b"different target")
            with self.assertRaises(ValueError):
                harness.same_assembly(source, copied)

    def test_real_failed_child_cannot_hide_behind_success_text(self):
        with tempfile.TemporaryDirectory() as directory:
            output, records = Path(directory), []
            with self.assertRaises(RuntimeError):
                harness.run([sys.executable, "-c", 'print("Build succeeded"); raise SystemExit(4)'],
                            output, output, "bad-child", records)
            self.assertEqual(4, records[0]["exit_code"])

    def test_expected_rejection_requires_exact_exit_status(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            with self.assertRaises(RuntimeError):
                harness.run([sys.executable, "-c", 'print("rejected"); raise SystemExit(2)'],
                            output, output, "wrong-rejection", [], expected=1)


if __name__ == "__main__":
    unittest.main()
