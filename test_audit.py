import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


class AuditTest(unittest.TestCase):
    def invoke(self, candidate, baseline="baseline.json", pin="demo-pin.sha256"):
        return subprocess.run([sys.executable, "audit.py", "compare", baseline, candidate,
                               "--pin", pin], cwd=ROOT, text=True, capture_output=True)

    def modified(self, edit, callback):
        record = json.loads((ROOT / "baseline.json").read_text())
        edit(record)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "changed.json"
            path.write_text(json.dumps(record))
            return callback(str(path))

    def check(self, result, code, status):
        self.assertEqual(result.returncode, code, result.stderr)
        out = json.loads(result.stdout)
        self.assertEqual(out["status"], status)
        return out

    def test_consistent_passes(self):
        out = self.check(self.invoke("baseline.json"), 0, "consistent")
        self.assertTrue(out["approved"])
        self.assertEqual(out["changes"], [])

    def test_unexplained_artifact_drift_blocks(self):
        out = self.check(self.invoke("unexplained.json"), 1, "unexplained-drift")
        self.assertEqual(out["changes"], [])
        self.assertFalse(out["approved"])

    def test_generated_version_drift_requires_review(self):
        out = self.check(self.invoke("review-required.json"), 1, "review-required")
        self.assertIn("include/banner.h:generator_version", {e["field"].removeprefix("generated/") for e in out["changes"]})

    def test_same_artifact_with_changed_flag_order_still_requires_review(self):
        outcome = self.modified(lambda data: data["config"]["flags"].reverse(), self.invoke)
        out = self.check(outcome, 1, "review-required")
        self.assertTrue(out["artifact_hashes_match"])
        self.assertEqual(out["changes"][0]["field"], "config.flags")

    def test_unpinned_inputs_block_regardless_of_artifact_hash(self):
        outcome = self.modified(lambda data: data["compiler"].update(version="latest"), self.invoke)
        out = self.check(outcome, 1, "insufficient-provenance")
        self.assertEqual(out["candidate_unpinned"], ["compiler.version"])

    def test_baseline_change_fails_external_pin(self):
        outcome = self.modified(lambda data: data.update(artifact_sha256="f"*64),
                                lambda path: self.invoke("baseline.json", baseline=path))
        self.assertEqual(outcome.returncode, 2)
        self.assertIn("baseline does not match trusted digest", outcome.stderr)


if __name__ == "__main__":
    unittest.main()
