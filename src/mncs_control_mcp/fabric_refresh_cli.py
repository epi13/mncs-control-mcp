"""Fixed Environment entrypoint for bounded Fabric capability observation."""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from pathlib import Path

_SOURCE_ROOT = str(Path(__file__).resolve().parents[1])
if _SOURCE_ROOT not in sys.path:
    sys.path.insert(0, _SOURCE_ROOT)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments:
        result = {
            "schema_version": "mncs.control.fabric-capability-refresh/1",
            "operation": "fleet.refresh",
            "status": "fail",
            "phase": "arguments",
            "error_type": "UnexpectedArguments",
            "worker_names_or_endpoints_included": False,
        }
        print(json.dumps(result, sort_keys=True, separators=(",", ":")), file=sys.stderr)
        return 2

    try:
        from mncs_control_mcp.adapters import FabricAdapter
        from mncs_control_mcp.config import load_config

        result = FabricAdapter(load_config()).refresh_capability_inventory()
    except Exception as error:  # noqa: BLE001 - do not expose local paths or endpoints
        result = {
            "schema_version": "mncs.control.fabric-capability-refresh/1",
            "operation": "fleet.refresh",
            "status": "fail",
            "phase": "provider",
            "error_type": type(error).__name__,
            "worker_names_or_endpoints_included": False,
        }

    output = json.dumps(result, sort_keys=True, separators=(",", ":"))
    if result.get("status") == "fail":
        print(output, file=sys.stderr)
        return 2
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
