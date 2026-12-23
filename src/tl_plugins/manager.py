"""Trusted fixture execution and transactional, version-pinned registry."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile

BASE = Path(__file__).resolve().parent
MAX_WIRE = 4096
MAX_FILE = 32768
KEY = re.compile(r"[a-z][a-z0-9-]{0,23}@[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\Z")
HASH = re.compile(r"[a-f0-9]{64}\Z")
STAGE_TTL = 20
CAPS = {"lifecycle", "invoke"}
INIT = """
CREATE TABLE active(
 name TEXT PRIMARY KEY, spec TEXT NOT NULL UNIQUE,
 sha256 TEXT NOT NULL, activated_at INTEGER NOT NULL
);
CREATE TABLE generation(value INTEGER NOT NULL CHECK(value >= 0));
INSERT INTO generation VALUES (0);
CREATE TABLE hooks(
 revision INT NOT NULL, sequence INT NOT NULL, spec TEXT NOT NULL,
 event TEXT NOT NULL, artifact_sha256 TEXT NOT NULL, value TEXT NOT NULL,
 PRIMARY KEY(revision, sequence)
);
PRAGMA user_version = 1;
"""


class Refused(Exception):
    """A stable local error code without host diagnostics or arguments."""


def wire(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":")).encode("utf-8")


def decode(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            if key in result:
                raise ValueError
            result[key] = value
        return result

    def nonfinite(_):
        raise ValueError

    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=nonfinite)


def blob_sha(data):
    return hashlib.sha256(data).hexdigest()


def valid_sha(value):
    return type(value) is str and HASH.fullmatch(value) is not None


def valid_key(value):
    return type(value) is str and KEY.fullmatch(value) is not None


def bounded_file(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_FILE + 1)
    if not 0 < len(data) <= MAX_FILE:
        raise Refused("invalid_catalog")
    return data


@dataclass(frozen=True)
class Plugin:
    spec: str
    digest: str
    program: bytes
    capabilities: frozenset[str]
    requires: tuple[str, ...]

    @property
    def name(self):
        return self.spec.partition("@")[0]


class Catalog:
    def __init__(self, directory=BASE):
        try:
            lock = decode(bounded_file(directory / "trust-lock.json"))
            expected = {"schema", "runtime", "catalog_sha256", "admission_sha256", "tarl_sha256", "artifacts"}
            if (type(lock) is not dict or set(lock) != expected or lock["schema"] != "TL-PLUGIN-TRUST-1"
                    or lock["runtime"] != "0.9.25" or type(lock["artifacts"]) is not dict
                    or not all(valid_key(k) and valid_sha(v) for k, v in lock["artifacts"].items())):
                raise Refused("invalid_catalog")
            self.policy = bounded_file(directory / "stdio.tarl")
            self.admission = bounded_file(directory / "admit.thirsty")
            content = bounded_file(directory / "catalog.json")
            for data, key in ((content, "catalog_sha256"), (self.policy, "tarl_sha256"),
                              (self.admission, "admission_sha256")):
                if blob_sha(data) != lock[key]:
                    raise Refused("lock_mismatch")
            document = decode(content)
            if (type(document) is not dict or set(document) != {"schema", "runtime", "plugins"}
                    or document["schema"] != "TL-PLUGIN-CATALOG-1" or document["runtime"] != lock["runtime"]
                    or type(document["plugins"]) is not list or not 1 <= len(document["plugins"]) <= 16):
                raise Refused("invalid_catalog")
            self.entries = {}
            for row in document["plugins"]:
                self.register(row, lock, directory)
            if self.entries.keys() != lock["artifacts"].keys():
                raise Refused("lock_mismatch")
            for spec in self.entries:
                self.resolve(spec)
        except (OSError, ValueError, TypeError, RecursionError) as error:
            raise Refused("invalid_catalog") from error

    def register(self, row, lock, directory):
        fields = {"id", "version", "artifact", "artifact_sha256", "capabilities", "requires"}
        if type(row) is not dict or set(row) != fields:
            raise Refused("invalid_catalog")
        name, version = row["id"], row["version"]
        spec = f"{name}@{version}"
        if (type(name) is not str or type(version) is not str or not valid_key(spec)
                or spec in self.entries or row["artifact"] != f"{name}-{version}.thirsty"
                or type(row["capabilities"]) is not list or not row["capabilities"]
                or not all(type(x) is str and x in CAPS for x in row["capabilities"])
                or len(row["capabilities"]) != len(set(row["capabilities"]))
                or type(row["requires"]) is not list or not all(valid_key(x) for x in row["requires"])
                or len(row["requires"]) != len(set(row["requires"]))):
            raise Refused("invalid_catalog")
        source = bounded_file(directory / "artifacts" / row["artifact"])
        digest = blob_sha(source)
        if digest != row["artifact_sha256"] or digest != lock["artifacts"].get(spec):
            raise Refused("artifact_mismatch")
        self.entries[spec] = Plugin(spec, digest, source, frozenset(row["capabilities"]),
                                    tuple(sorted(row["requires"])))

    def get(self, spec):
        if not valid_key(spec) or spec not in self.entries:
            raise Refused("unregistered_plugin")
        return self.entries[spec]

    def resolve(self, spec):
        ordered = []
        visiting = set()
        visited = set()
        by_name = {}

        def visit(key):
            item = self.get(key)
            if key in visiting:
                raise Refused("dependency_cycle")
            if key in visited:
                return
            if item.name in by_name and by_name[item.name] != key:
                raise Refused("version_conflict")
            by_name[item.name] = key
            visiting.add(key)
            for dep in item.requires:
                visit(dep)
            visiting.remove(key)
            visited.add(key)
            ordered.append(item)

        visit(spec)
        return ordered

    def listing(self):
        return [{"spec": p.spec, "sha256": p.digest, "requires": list(p.requires),
                 "capabilities": sorted(p.capabilities)} for p in sorted(self.entries.values(), key=lambda x: x.spec)]


def private_workspace(value):
    path = Path(value).absolute()
    target = path.stat()
    if not stat.S_ISDIR(target.st_mode) or path.resolve() != path:
        raise Refused("unsafe_workspace")
    if target.st_uid != os.geteuid() or stat.S_IMODE(target.st_mode) & 0o077:
        raise Refused("unsafe_workspace")
    for suffix in ("", "-journal", "-wal", "-shm"):
        item = path / ("plugins.sqlite3" + suffix)
        try:
            prop = item.lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(prop.st_mode) or prop.st_uid != os.geteuid()
                or prop.st_nlink != 1 or stat.S_IMODE(prop.st_mode) & 0o077):
            raise Refused("unsafe_workspace")
    return path


def initialize(path):
    target = private_workspace(path) / "plugins.sqlite3"
    try:
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise Refused("workspace_exists") from None
    os.close(fd)
    db = sqlite3.connect(target)
    try:
        db.executescript("BEGIN IMMEDIATE;\n" + INIT + "\nCOMMIT;")
    finally:
        db.close()
    return {"ok": True, "revision": 0}


def open_registry(path):
    target = path / "plugins.sqlite3"
    if not target.exists():
        raise Refused("workspace_missing")
    db = sqlite3.connect(target.as_uri() + "?mode=rw", uri=True, timeout=2)
    if db.execute("PRAGMA user_version").fetchone()[0] != 1:
        db.close()
        raise Refused("workspace_version")
    return db


class Runner:
    def __init__(self, runtime, catalog, workspace):
        path = shutil.which(runtime)
        if not path:
            raise Refused("runtime_unavailable")
        self.exe = str(Path(path).resolve())
        self.catalog = catalog
        self.workspace = workspace
        self.env = {"PATH": os.defpath, "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
        check = self.spawn(["--version"], b"", workspace)
        if check.stdout.strip() != b"Thirsty-Lang 0.9.25":
            raise Refused("runtime_unavailable")

    def spawn(self, args, data, cwd):
        try:
            result = subprocess.run([self.exe, *args], input=data, capture_output=True,
                                    timeout=STAGE_TTL, cwd=cwd, env=self.env)
            if result.returncode or result.stderr:
                raise Refused("runtime_unavailable")
            return result
        except (OSError, subprocess.TimeoutExpired) as error:
            raise Refused("runtime_unavailable") from error

    def run(self, program, request):
        data = wire(request)
        if len(data) + 1 > MAX_WIRE:
            raise Refused("input_limit")
        with tempfile.TemporaryDirectory(prefix="approved-", dir=self.workspace) as stage:
            folder = Path(stage)
            code = folder / "entry.thirsty"
            policy = folder / "stdio.tarl"
            code.write_bytes(program)
            policy.write_bytes(self.catalog.policy)
            response = self.spawn(
                ["run", "--policy", str(policy), "--authority", "approved-bundled-fixture",
                 "--max-stdin-bytes", str(MAX_WIRE), "--max-stdout-bytes", "2048",
                 "--max-steps", "10000", str(code)], data + b"\n", folder)
        try:
            result = decode(response.stdout)
        except (ValueError, RecursionError) as error:
            raise Refused("runtime_unavailable") from error
        if type(result) is not dict:
            raise Refused("runtime_unavailable")
        return result

    def execute(self, plugin, event, active, grants, approvals, data=""):
        capability = "invoke" if event == "invoke" else "lifecycle"
        gate = self.run(self.catalog.admission, {"event": event, "pinned": True,
            "active": active, "explicit": plugin.spec in approvals,
            "granted": capability in grants, "declared": capability in plugin.capabilities})
        if set(gate) != {"ok", "reason"} or type(gate["ok"]) is not bool:
            raise Refused("runtime_unavailable")
        if not gate["ok"]:
            if gate["reason"] not in ("approval_required", "capability_required", "not_active", "invalid_event"):
                raise Refused("runtime_unavailable")
            raise Refused(gate["reason"])
        if gate["reason"] != "allowed":
            raise Refused("runtime_unavailable")
        reply = self.run(plugin.program, {"event": event, "data": data})
        if (set(reply) != {"ok", "value"} or type(reply["ok"]) is not bool
                or type(reply["value"]) is not str or len(reply["value"]) > 200):
            raise Refused("runtime_unavailable")
        if not reply["ok"]:
            raise Refused("plugin_rejected")
        return reply["value"]


def active_records(db, catalog):
    state = {}
    for name, spec, digest, revision in db.execute("SELECT * FROM active ORDER BY name"):
        item = catalog.get(spec)
        if item.digest != digest or item.name != name:
            raise Refused("registry_pin_mismatch")
        state[name] = (item, revision)
    return state


def require_approval(catalog, approvals):
    for approved in approvals:
        catalog.get(approved)


def registry(path, catalog, runtime, command, target, grants, approvals, data):
    directory = private_workspace(path)
    require_approval(catalog, approvals)
    db = open_registry(directory)
    try:
        db.execute("BEGIN IMMEDIATE" if command != "status" else "BEGIN")
        state = active_records(db, catalog)
        before = db.execute("SELECT value FROM generation").fetchone()[0]
        if command == "status":
            return {"ok": True, "revision": before, "active": [
                {"spec": p.spec, "sha256": p.digest, "activated_at": r} for p, r in state.values()]}
        plugin = catalog.get(target)
        current = state.get(plugin.name)
        runner = Runner(runtime, catalog, directory)
        if command == "invoke":
            active = current is not None and current[0].spec == plugin.spec
            value = runner.execute(plugin, "invoke", active, grants, approvals, data)
            db.commit()
            return {"ok": True, "revision": before, "value": value}
        after = before + 1
        hooks = []

        def hook(item, event):
            ack = runner.execute(item, event, item.name in state, grants, approvals)
            hooks.append({"spec": item.spec, "event": event, "value": ack})
            db.execute("INSERT INTO hooks VALUES (?,?,?,?,?,?)",
                       (after, len(hooks), item.spec, event, item.digest, ack))

        if command == "unload":
            if current is None:
                raise Refused("not_active")
            if current[0].spec != plugin.spec:
                raise Refused("version_conflict")
            if any(plugin.spec in item.requires for item, _ in state.values()):
                raise Refused("dependency_in_use")
            hook(plugin, "unload")
            db.execute("DELETE FROM active WHERE name = ?", (plugin.name,))
        elif command in {"load", "reload"}:
            if command == "reload":
                if current is None:
                    raise Refused("not_active")
                if current[0].spec == plugin.spec:
                    raise Refused("same_version")
                if any(current[0].spec in item.requires for item, _ in state.values()):
                    raise Refused("dependency_in_use")
            # Require every pinned dependency in the plan to be approved, even if active.
            planned = catalog.resolve(plugin.spec)
            if any(item.spec not in approvals for item in planned):
                raise Refused("approval_required")
            if "lifecycle" not in grants:
                raise Refused("capability_required")
            for item in planned:
                old = state.get(item.name)
                if old is not None:
                    if item.spec == old[0].spec:
                        continue
                    if command != "reload" or item.name != plugin.name:
                        raise Refused("version_conflict")
                hook(item, "load")
                if old is not None:
                    hook(old[0], "unload")
                db.execute(
                    "INSERT INTO active VALUES (?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
                    "spec=excluded.spec, sha256=excluded.sha256, activated_at=excluded.activated_at",
                    (item.name, item.spec, item.digest, after),
                )
        else:
            raise Refused("invalid_event")
        if hooks:
            db.execute("UPDATE generation SET value = ?", (after,))
        db.commit()
        return {"ok": True, "revision": after if hooks else before, "hooks": hooks}
    finally:
        db.close()


def registration(catalog):
    return {"schema":"HAP-1","adapter_id":"tl-plugin","adapter_version":"0.1.0",
            "host_profile":"linux-approved-local-fixtures","owner":"Thirsty's Projects LLC",
            "adapter_sha256":blob_sha(Path(__file__).read_bytes()+catalog.admission+catalog.policy),
            "declared_capabilities":[
                {"capability_id":cap,"action":"execute","resource_selector":"bundled-plugin-version",
                 "input_schema_ref":"contracts/plugin.md#runtime-call",
                 "output_schema_ref":"contracts/plugin.md#receipts-and-results",
                 "max_bytes":MAX_WIRE,"timeout_ms":STAGE_TTL*1000,"effect_class":"execute"}
                for cap in sorted(CAPS)]}
