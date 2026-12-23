"""CLI lifecycle integration and independent manifest/receipt checks."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import sqlite3
import subprocess
import tempfile
import unittest

from tl_plugins.manager import BASE, Catalog, Refused

COMMAND = shlex.split(os.environ.get("TL_PLUGIN_COMMAND", "tl-plugin"))
RUNTIME = os.environ.get("TL_RUNTIME", "thirsty")
CORE = "core@1.0.0"
V1 = "greeter@1.0.0"
V11 = "greeter@1.1.0"
V2 = "greeter@2.0.0"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class Verify(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.workspace = Path(self.scratch.name)
        self.db = self.workspace / "plugins.sqlite3"
        self.assertEqual(self.cli("init"), {"ok": True, "revision": 0})

    def cli(self, command, target=None, approvals=(), grant=None, data=None, *, rc=0):
        args = [*COMMAND, "--runtime", RUNTIME, command]
        if command not in {"contract", "catalog"}:
            args += ["--workspace", str(self.workspace)]
        if target:
            args.append(target)
        for spec in approvals:
            args += ["--approve", spec]
        if grant:
            args += ["--grant", grant]
        if data is not None:
            args += ["--data", data]
        result = subprocess.run(args, capture_output=True, timeout=180)
        self.assertEqual((result.returncode, result.stderr), (rc, b""), result.stdout)
        return json.loads(result.stdout)

    def deny(self, error, *args, **kwargs):
        self.assertEqual(self.cli(*args, rc=2, **kwargs), {"ok": False, "error": error})

    def load(self):
        return self.cli("load", V1, [CORE, V1], "lifecycle")

    def invoke(self, version=V1, value="Riley"):
        return self.cli("invoke", version, [version], "invoke", value)

    def active(self):
        return [x["spec"] for x in self.cli("status")["active"]]

    def receipts(self):
        with sqlite3.connect(self.db) as db:
            return db.execute("SELECT revision, sequence, spec, event FROM hooks ORDER BY revision, sequence").fetchall()

    def test_catalog_and_contract(self):
        listing = self.cli("catalog")
        self.assertEqual(listing["runtime"], "0.9.25")
        self.assertEqual([x["spec"] for x in listing["plugins"]], [CORE, V1, V11, V2])
        self.assertEqual(listing["plugins"][1]["requires"], [CORE])
        self.assertEqual(listing["plugins"][0]["capabilities"], ["lifecycle"])
        record = self.cli("contract")
        self.assertEqual({row["capability_id"] for row in record["declared_capabilities"]}, {"lifecycle", "invoke"})
        self.assertRegex(record["adapter_sha256"], r"^[a-f0-9]{64}$")

    def test_dependency_load_and_invoke(self):
        result = self.load()
        self.assertEqual(result["revision"], 1)
        self.assertEqual([r["spec"] for r in result["hooks"]], [CORE, V1])
        self.assertEqual(self.active(), [CORE, V1])
        self.assertEqual(self.invoke()["value"], "Hello, Riley!")
        self.assertEqual(self.receipts(), [(1, 1, CORE, "load"), (1, 2, V1, "load")])

    def test_explicit_approval_and_denied_capability(self):
        self.deny("approval_required", "load", V1, [V1], "lifecycle")
        self.deny("capability_required", "load", V1, [CORE, V1], "invoke")
        self.assertEqual(self.active(), [])
        self.cli("load", CORE, [CORE], "lifecycle")
        self.deny("capability_required", "invoke", CORE, [CORE], "invoke")
        self.assertEqual(self.receipts(), [(1, 1, CORE, "load")])

    def test_unregistered_version_and_active_pin(self):
        self.deny("unregistered_plugin", "load", "greeter@9.9.9", ["greeter@9.9.9"], "lifecycle")
        self.cli("load", CORE, [CORE], "lifecycle")
        self.deny("not_active", "invoke", V11, [V11], "invoke", "Riley")
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE active SET sha256=?", ("0" * 64,))
        self.deny("registry_pin_mismatch", "status")

    def test_atomic_reload_and_hook_order(self):
        self.load()
        result = self.cli("reload", V11, [CORE, V1, V11], "lifecycle")
        self.assertEqual(result["revision"], 2)
        self.assertEqual([(x["spec"], x["event"]) for x in result["hooks"]], [(V11, "load"), (V1, "unload")])
        self.assertEqual(self.active(), [CORE, V11])
        self.assertEqual(self.invoke(V11)["value"], "Welcome, Riley!")
        self.assertEqual(self.receipts()[-2:], [(2, 1, V11, "load"), (2, 2, V1, "unload")])

    def test_failed_reload_keeps_active_version(self):
        self.load()
        before = self.receipts()
        self.deny("plugin_rejected", "reload", V2, [CORE, V1, V2], "lifecycle")
        self.deny("approval_required", "reload", V11, [CORE, V11], "lifecycle")
        self.assertEqual(self.active(), [CORE, V1])
        self.assertEqual(self.invoke()["value"], "Hello, Riley!")
        self.assertEqual(self.receipts(), before)

    def test_unload_respects_dependents_and_grants(self):
        self.load()
        self.deny("dependency_in_use", "unload", CORE, [CORE], "lifecycle")
        self.deny("approval_required", "unload", V1, [], "lifecycle")
        self.assertEqual(self.cli("unload", V1, [V1], "lifecycle")["revision"], 2)
        self.deny("not_active", "invoke", V1, [V1], "invoke", "Riley")
        self.assertEqual(self.cli("unload", CORE, [CORE], "lifecycle")["revision"], 3)
        self.assertEqual(self.active(), [])

    def test_idempotence_and_receipt_failure(self):
        self.cli("load", CORE, [CORE], "lifecycle")
        self.assertEqual(self.cli("load", CORE, [CORE], "lifecycle"), {"ok": True, "revision": 1, "hooks": []})
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TRIGGER bad_receipt BEFORE INSERT ON hooks BEGIN SELECT RAISE(ABORT,'internal'); END")
        self.deny("storage_failed", "load", V1, [CORE, V1], "lifecycle")
        self.assertEqual(self.active(), [CORE])
        self.assertEqual(self.receipts(), [(1, 1, CORE, "load")])

    def test_tamper_checks_are_real(self):
        staged = self.workspace / "copy"
        shutil.copytree(BASE, staged)
        artifact = staged / "artifacts" / "core-1.0.0.thirsty"
        original = artifact.read_bytes()
        artifact.write_bytes(original + b"\n")
        with self.assertRaisesRegex(Refused, "artifact_mismatch"):
            Catalog(staged)
        artifact.write_bytes(original)
        catalog = staged / "catalog.json"
        catalog.write_bytes(catalog.read_bytes() + b"\n")
        with self.assertRaisesRegex(Refused, "lock_mismatch"):
            Catalog(staged)

    def test_dependency_cycle_refused_during_discovery(self):
        staged = self.workspace / "graph"
        shutil.copytree(BASE, staged)
        catalog_path = staged / "catalog.json"
        lock_path = staged / "trust-lock.json"
        catalog = json.loads(catalog_path.read_bytes())
        catalog["plugins"][0]["requires"] = [V1]
        catalog_path.write_text(json.dumps(catalog), encoding="utf-8")
        lock = json.loads(lock_path.read_bytes())
        lock["catalog_sha256"] = digest(catalog_path.read_bytes())
        lock_path.write_text(json.dumps(lock), encoding="utf-8")
        with self.assertRaisesRegex(Refused, "dependency_cycle"):
            Catalog(staged)


if __name__ == "__main__":
    unittest.main(verbosity=2)
