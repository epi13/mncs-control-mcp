"""Bounded CLI for verified Environment operational source activation."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mncs_control_mcp.config import load_config
from mncs_control_mcp.environment_source import (
    activate_environment_source,
    environment_source_status,
)
from mncs_control_mcp.errors import ControlError


def _parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", default=argparse.SUPPRESS,
                        help="path to a control TOML configuration")
    parser = argparse.ArgumentParser(
        prog="mncs-control-mcp environment-source",
        parents=[common],
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", parents=[common])
    activate = sub.add_parser("activate", parents=[common])
    activate.add_argument("--revision", default=None,
                          help="local main or one of its ancestor revisions")
    activate.add_argument("--path", dest="checkout_path", type=Path, default=None,
                          help="operational checkout under workspace .mncs/operational")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    config_path = getattr(args, "config", None)
    try:
        config = load_config(config_path)
        if args.command == "status":
            result: dict[str, Any] = environment_source_status(config)
            print(json.dumps(result, sort_keys=True))
            return 0 if result.get("available") else 1
        result = activate_environment_source(
            config, revision=args.revision, checkout_path=args.checkout_path,
        )
        print(json.dumps(result, sort_keys=True))
        return 0
    except ControlError as error:
        print(json.dumps({
            "error": error.code,
            "message": error.message,
            "details": error.details,
        }, sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
