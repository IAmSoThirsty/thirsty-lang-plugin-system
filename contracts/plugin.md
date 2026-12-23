# Local plugin capability and lifecycle contract

## Catalog and trust

`catalog.json` has a closed schema and an exact runtime version. Each entry
declares an ID, exact version, basename for a bundled artifact, artifact
SHA-256, named capabilities, and distinct exact dependency pins. The
separate bundled trust lock pins the catalog, admission program, TARL policy,
and all artifact contents. An altered file or catalog/lock mismatch refuses
operation. Discovery does not walk a user-controlled path. The installer and
its trust lock are trusted; there is no signature verification or key system.

A bounded deterministic depth-first resolver detects cycles and conflicting
versions before effects and visits dependencies before dependents. Multiple
versions can appear in the catalog but only one version per plugin name can
be active. An active dependent prevents unloading or changing its exact pin.

## Runtime call

`--approve id@version` is an explicit operator authorization for that named,
registered artifact in this one command. It is not remembered as a general
grant. A load or reload requires the resolved dependency approvals and a
`lifecycle` grant. Reload also needs approval to unload the old version.
Invoking an active plugin needs the separate `invoke` grant and declared
capability; `core@1.0.0` deliberately does not declare it. Native admission
runs before each fixture hook after the state lock has been acquired.

Only the registered, digest-checked artifact bytes held in memory are staged
in a private temporary directory. The version-checked native runtime
receives one fixed, bounded JSON event and emits one bounded JSON response.
Its TARL policy allows imports of only JSON, collections and text standard
modules, stdin read and stdout write. It denies other governed effects.
The host never exposes subprocess stderr or raw failures to the caller.
The guest time budget is 20 seconds per bounded call. The app stages no
shell commands, user-supplied modules, remote calls or outbound events.

## Receipts and results

The Linux host binds each state transition and its fixture-hook receipts to a
single SQLite transaction and state revision. `status` reads the verified
active pins, the activation revision and the global state revision.
A load already present is an idempotent no-op after approval checks.
On reload the candidate's native start runs before the old stop hook; their
buffered hook observations and active registry only publish if both succeed.
Hook rejection, dependency mismatch or failure to record a receipt leaves
the previous committed state. The fixture hooks have no real-world effects;
transactional registry rollback must not be mistaken for undoing arbitrary
outside work.

`contract` emits HAP-1 capability registration. The local hook table stores
artifact hash, event, revision, order and the buffered fixture response.
The CLI returns JSON with a zero exit on success and an error code with exit
2 on refusal. Successful invokes return a native response and current
revision without mutating it. No hook record or registry mutation is claimed
for refused operations.

## Not implemented

OS-level isolation is not established. The bundled trust boundary and TARL
scope are not an OS sandbox for untrusted executable content. There is no
arbitrary third-party installation, public marketplace, remote lifecycle or
Windows verification in this reference project.
