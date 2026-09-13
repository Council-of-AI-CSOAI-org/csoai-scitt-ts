# SPDX-License-Identifier: MIT
"""Command-line interface for the CSOAI SCITT Transparency Service."""
from __future__ import annotations

import argparse
import sys


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="csoai-scitt-ts",
        description="CSOAI SCITT Transparency Service",
    )
    sub = parser.add_subparsers(dest="command")

    # serve
    serve_p = sub.add_parser("serve", help="Start the HTTP API server")
    serve_p.add_argument("--host", default="0.0.0.0")
    serve_p.add_argument("--port", type=int, default=8443)
    serve_p.add_argument("--db", default=":memory:", help="SQLite database path")
    serve_p.add_argument("--key", help="Path to Ed25519 private key PEM file")

    args = parser.parse_args(argv)

    if args.command == "serve":
        from .api import run_server
        key_pem = None
        if args.key:
            with open(args.key, "rb") as f:
                key_pem = f.read()
        run_server(host=args.host, port=args.port, db_path=args.db, log_private_key_pem=key_pem)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
