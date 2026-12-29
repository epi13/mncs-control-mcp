"""Small JSON-lines carrier for the single local Environment tool.

The SDK supplies the published schema. The existing bridge and Control owner
retain every project, grant, operation and reconciliation decision.
"""
import json
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def serve(invoke, description, fallback, max_frame, outstanding):
    schema = json.loads(Path(__file__).with_name("resources").joinpath("stdio.json").read_bytes())
    output = threading.Lock()
    state = threading.RLock()
    calls = {}
    stop = threading.Event()
    help_text = description() or fallback

    def send(**packet):
        raw = json.dumps(dict(jsonrpc="2.0", **packet), ensure_ascii=True,
                         separators=(",", ":"), allow_nan=False).encode() + b"\n"
        with output:
            sys.stdout.buffer.write(raw)
            sys.stdout.buffer.flush()

    def error(key, code, message):
        send(id=key, error={"code": code, "message": message})

    def refresh():
        nonlocal help_text
        while not stop.wait(2):
            text = description()
            if text and text != help_text:
                help_text = text
                send(method="notifications/tools/list_changed")

    def execute(key, args):
        try:
            result = invoke(**args)
            wire = json.dumps(result, ensure_ascii=True, separators=(",", ":"))
            send(id=key, result={"content": [{"type": "text", "text": wire}],
                                 "structuredContent": result, "isError": False})
        except Exception:
            error(key, -32603, "Call failed. Reconcile durable state before retrying.")
        finally:
            with state:
                calls.pop(key, None)

    ready = initialized = watching = False
    # Serialize access to this client's mutable grant selection. Other clients
    # have their own processes and remain concurrent at the owner.
    with ThreadPoolExecutor(max_workers=1) as worker:
        try:
            while not stop.is_set():
                line = sys.stdin.buffer.readline(max_frame + 1)
                if not line:
                    break
                if len(line) > max_frame:
                    while line and not line.endswith(b"\n"):
                        line = sys.stdin.buffer.readline(max_frame + 1)
                    error(None, -32600, "Frame exceeds local transport bound")
                    continue
                try:
                    req = json.loads(line.decode("utf-8"))
                except (ValueError, RecursionError):
                    error(None, -32700, "Invalid JSON")
                    continue
                if (not isinstance(req, dict) or req.get("jsonrpc") != "2.0"
                        or not isinstance(req.get("method"), str)):
                    error(None, -32600, "Invalid request")
                    continue
                method, params, key = req["method"], req.get("params", {}), req.get("id")
                if "id" not in req:
                    if method == "notifications/initialized" and initialized:
                        ready = True
                    if method == "notifications/cancelled" and isinstance(params, dict):
                        target = params.get("requestId")
                        if type(target) in (int, str):
                            with state:
                                pending = calls.get(target)
                                if pending and pending.cancel():
                                    calls.pop(target)
                    continue
                if type(key) not in (int, str) or not isinstance(params, dict):
                    error(None, -32600, "Invalid request")
                elif method == "ping":
                    send(id=key, result={})
                elif method == "initialize" and not initialized:
                    version = params.get("protocolVersion")
                    if (not isinstance(version, str) or not isinstance(params.get("capabilities"), dict)
                            or not isinstance(params.get("clientInfo"), dict)):
                        error(key, -32602, "Invalid initialization")
                        continue
                    initialized = True
                    send(id=key, result={
                        "protocolVersion": version if version in schema["versions"] else schema["latest"],
                        "serverInfo": {"name": "MNCS Environment", "version": "0.4.10"},
                        "capabilities": {"tools": {"listChanged": True}}})
                elif not ready:
                    error(key, -32600, "Initialize first")
                elif method == "tools/list":
                    help_text = description() or help_text
                    send(id=key, result={"tools": [dict(schema["tool"], description=help_text)]})
                    if not watching:
                        threading.Thread(target=refresh, daemon=True).start()
                        watching = True
                elif method == "tools/call":
                    args = params.get("arguments")
                    if (params.get("name") != schema["tool"]["name"] or not isinstance(args, dict)
                            or set(args) - {"project", "operation", "arguments", "cwd"}
                            or any(not isinstance(args.get(k), str) for k in ("project", "operation"))
                            or not isinstance(args.get("cwd", ""), str)
                            or not isinstance(args.get("arguments"), (type(None), dict))):
                        error(key, -32602, "Invalid tool arguments")
                        continue
                    with state:
                        if key in calls or len(calls) >= outstanding:
                            error(key, -32600, "Duplicate or busy request")
                        else:
                            calls[key] = worker.submit(execute, key, args)
                elif method in ("resources/list", "prompts/list", "resources/templates/list"):
                    field = {"resources/list":"resources", "prompts/list":"prompts",
                             "resources/templates/list":"resourceTemplates"}[method]
                    send(id=key, result={field: []})
                else:
                    error(key, -32601, "Method not found")
        finally:
            stop.set()
            with state:
                for task in list(calls.values()):
                    task.cancel()
