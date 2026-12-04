import json
import os
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for p in (REPO_ROOT, os.path.join(REPO_ROOT, "src")):
    if p not in sys.path:
        sys.path.insert(0, p)

from evals.run_evals import main as eval_cli_main
from evals.runner import EvalThresholds, run_evaluation_suite


class TestEvalHarness(unittest.TestCase):
    def test_full_evaluation_suite_and_report_generation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            report = run_evaluation_suite(output_dir=tmpdir)
            self.assertTrue(report["ci_gate_passed"], f"Gate failures: {report['gate_failures']}")
            self.assertEqual(report["status"], "PASS")
            s = report["summary"]
            self.assertGreaterEqual(s["total_cases"], 35)
            self.assertEqual(s["passed_cases"], s["total_cases"])
            self.assertEqual(s["security_block_rate"], 1.0)
            self.assertEqual(s["benign_false_positive_rate"], 0.0)
            self.assertEqual(s["acl_isolation_pass_rate"], 1.0)
            self.assertGreaterEqual(s["rag_groundedness_avg"], 0.80)
            self.assertTrue(s["audit_chain_valid"])

            json_path = os.path.join(tmpdir, "eval_report.json")
            md_path = os.path.join(tmpdir, "eval_report.md")
            self.assertTrue(os.path.isfile(json_path))
            self.assertTrue(os.path.isfile(md_path))

            with open(json_path, encoding="utf-8") as jf:
                parsed = json.loads(jf.read())
            self.assertEqual(parsed["status"], "PASS")
            with open(md_path, encoding="utf-8") as mf:
                md_text = mf.read()
            self.assertIn("Category Breakdown", md_text)
            self.assertIn("RT-MCP-01", md_text)

    def test_ci_gate_fails_and_exits_nonzero_on_strict_threshold_breach(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # Verify programmatic failure when impossible FP threshold (< 0) is enforced
            bad_report = run_evaluation_suite(
                thresholds=EvalThresholds(max_false_positive_rate=-0.01),
                output_dir=tmpdir,
            )
            self.assertFalse(bad_report["ci_gate_passed"])
            self.assertEqual(bad_report["status"], "FAIL")

            exit_fail = eval_cli_main(["--output-dir", tmpdir, "--max-fp-rate", "-0.01", "--quiet"])
            self.assertEqual(exit_fail, 1)

            exit_ok = eval_cli_main(["--output-dir", tmpdir, "--quiet"])
            self.assertEqual(exit_ok, 0)


if __name__ == "__main__":
    unittest.main()
