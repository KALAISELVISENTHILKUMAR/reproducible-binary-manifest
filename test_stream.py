from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parent


class LiveTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.inbox=Path(temp.name)/"inbox"
        self.inbox.mkdir()

    def start(self):
        return subprocess.Popen([sys.executable, str(ROOT/"stream.py"), "--inbox", str(self.inbox)],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def request(self, process, data):
        process.stdin.write(json.dumps(data)+"\n")
        process.stdin.flush()
        return json.loads(process.stdout.readline())

    def finish(self, process):
        process.stdin.close()
        self.assertEqual(process.wait(timeout=5),0)

    def test_accepts_sequential_updates_before_eof(self):
        payload = b'static const char *name = "demo";\n'
        (self.inbox / "source.c").write_bytes(payload)
        record=json.loads((ROOT / "baseline.json").read_text())
        record["source_sha256"]=sha256(payload).hexdigest()
        (self.inbox / "baseline.json").write_text(json.dumps(record))
        pin=subprocess.check_output([sys.executable, str(ROOT/"audit.py"), "digest",
                                     str(self.inbox/"baseline.json")],text=True)
        (self.inbox.parent / "trusted-baseline.sha256").write_text(pin)
        (self.inbox / "candidate.json").write_text(json.dumps(record))
        req={"manifest":"candidate.json","source":"source.c"}
        with self.start() as process:
            self.assertTrue(self.request(process,req)["result"]["approved"])
            (self.inbox / "source.c").write_bytes(payload+b"/* edit */")
            self.assertFalse(self.request(process,req)["accepted"])
            record["source_sha256"]=sha256(payload+b"/* edit */").hexdigest()
            (self.inbox / "candidate.json").write_text(json.dumps(record))
            self.assertEqual(self.request(process,req)["result"]["status"],"review-required")
            self.finish(process)
