# Thirsty-Lang Plugin System

A version-locked runtime for trusted local Thirsty-Lang 0.9.25 plugins.
It discovers the bundled catalog, resolves exact dependencies, runs native
lifecycle hooks, and requires explicit authority for each operation.
It does not load untrusted plugins, arbitrary user paths, Python modules,
OS executables, or remote packages.

## Run the checked-in fixture

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install .
mkdir -m 700 local-plugins
tl-plugin catalog
tl-plugin init --workspace local-plugins

tl-plugin load --workspace local-plugins greeter@1.0.0 \
  --approve core@1.0.0 --approve greeter@1.0.0 --grant lifecycle

tl-plugin invoke --workspace local-plugins greeter@1.0.0 \
  --approve greeter@1.0.0 --grant invoke --data Riley

tl-plugin reload --workspace local-plugins greeter@1.1.0 \
  --approve core@1.0.0 --approve greeter@1.0.0 --approve greeter@1.1.0 --grant lifecycle

tl-plugin invoke --workspace local-plugins greeter@1.1.0 \
  --approve greeter@1.1.0 --grant invoke --data Riley

tl-plugin unload --workspace local-plugins greeter@1.1.0 \
  --approve greeter@1.1.0 --grant lifecycle
tl-plugin unload --workspace local-plugins core@1.0.0 \
  --approve core@1.0.0 --grant lifecycle
```

The first version returns “Hello, Riley!”; the reload switches the next call to
“Welcome, Riley!” without an empty or mixed registry state. In contrast,
`greeter@2.0.0` is an intentionally rejecting, registered fixture: its native
start hook refuses and the prior registry and receipts stay intact.

The catalog is local discovery, not a public marketplace. A private owned
Linux workspace and a trusted local operator are assumed. Package pins protect
relative to the installed lock; they are not signatures or a defense against
an administrator replacing the entire trusted installation. The default-deny
TARL policy is a language-level rule, not an OS sandbox.

Run `python tests/verify.py` from the checkout after installing the package.
See [the boundary contract](contracts/plugin.md) and
[feature ledger](feature-ledger.json) for exact behavior and open items.

MIT. The project has its own distribution name and does not replace the
published Thirsty-Lang 0.9.25 release.
