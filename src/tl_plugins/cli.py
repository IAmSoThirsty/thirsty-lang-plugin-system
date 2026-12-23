"""Local CLI entry point with no external connector or untrusted module loader."""
import argparse
import sqlite3
import sys

from .manager import Catalog, Refused, initialize, registration, registry, wire


def main(argv=None):
    parser = argparse.ArgumentParser(description="Thirsty-Lang trusted local plugin fixtures")
    parser.add_argument("--runtime", default="thirsty", help="operator-trusted 0.9.25 runtime")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("catalog")
    commands.add_parser("contract")
    for cmd in ("init", "status", "load", "unload", "reload", "invoke"):
        sub = commands.add_parser(cmd)
        sub.add_argument("--workspace", required=True)
        if cmd not in ("init", "status"):
            sub.add_argument("target")
            sub.add_argument("--approve", action="append", default=[])
            sub.add_argument("--grant", choices=["lifecycle", "invoke"], action="append", default=[])
        if cmd == "invoke":
            sub.add_argument("--data", default="")
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            result = initialize(args.workspace)
        else:
            catalog = Catalog()
            if args.command == "catalog":
                result = {"ok": True, "runtime": "0.9.25", "plugins": catalog.listing()}
            elif args.command == "contract":
                result = registration(catalog)
            else:
                data = getattr(args, "data", "")
                if len(data.encode("utf-8")) > 1000:
                    raise Refused("input_limit")
                result = registry(args.workspace, catalog, args.runtime, args.command,
                    getattr(args, "target", ""), set(getattr(args, "grant", [])),
                    set(getattr(args, "approve", [])), data)
        sys.stdout.buffer.write(wire(result) + b"\n")
        return 0
    except Refused as error:
        code = str(error)
    except (ValueError, RecursionError, UnicodeError):
        code = "invalid_request"
    except (OSError, sqlite3.Error):
        code = "storage_failed"
    sys.stdout.buffer.write(wire({"ok":False,"error":code}) + b"\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
