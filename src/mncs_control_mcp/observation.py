"""Transport of local, operator-selected compiler observations to MNCS."""
import hashlib
import json
import os
import stat
import subprocess
import tempfile
from pathlib import Path


def _read(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("expected regular file")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("observation too large")
        return data


def _digest(value):
    if value is None:
        return bytes(32)
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).digest()


def _call(work, args):
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=output,
                                stderr=subprocess.DEVNULL, cwd=work, timeout=5)
        if result.returncode not in (0, 1) or output.tell() > 4194304:
            raise ValueError("compiler observation unavailable")
        output.seek(0)
        return json.load(output)


def _decision(work, hashes, valid, count):
    values = [{"sequence": {"values": [{"byte": {"value": n}} for n in value]}}
              for value in hashes]
    return _native(work, "project", values + [{"boolean": {"value": valid}},
                                              {"integer": {"value": count}}])


def _native(work, function, values):
    root = Path(__file__).with_name("resources")
    args = work / "args.json"
    args.write_text(json.dumps(values))
    receipt = _call(work, ["mncs-gen10", "call", str(root / "observation.mncs"),
                           "--library", str(root / "library"), "--module",
                           "mncs.control.observation.v1", "--function", function,
                           "--args", str(args)])
    if (receipt.get("status") != "returned" or receipt["call"]["status"] != "returned"
            or receipt["call"]["backend"] != "mncs-research-bytecode"):
        raise ValueError("native context projection unavailable")
    fields = receipt["call"]["returned"][0]["record"]["fields"]
    return {k: next(iter(v.values()))["value"] for k, v in fields}, receipt["call"]["artifact_sha256"]


def attach(stdout, cwd, session_id, limit):
    # Only operator configuration selects source files. Never follow a path
    # from a compiler receipt, project configuration or client argument.
    config = os.environ.get("MNCS_CONTROL_DECLARATIONS")
    if not config:
        return stdout
    try:
        payload = json.loads(stdout)
        if (payload.get("session_id") != session_id
                or cwd.name not in payload.get("writable_repositories", [])):
            return stdout
        selection = json.loads(config).get(str(cwd))
        if not selection:
            return stdout
        if not isinstance(selection, dict) or len(selection) > 4:
            raise ValueError("invalid observation selection")
        runtime = Path(os.environ["XDG_RUNTIME_DIR"])
        views = {}
        with tempfile.TemporaryDirectory(prefix="mncs-observe-") as tmp:
            work = Path(tmp)
            pairs = {}
            for relative in selection:
                path = cwd / relative
                if (not path.is_relative_to(cwd) or path.resolve(strict=True) != path
                        or path.suffix != ".mncs"):
                    raise ValueError("invalid source path")
                name = subprocess.check_output(["systemd-escape", "--path", str(path)],
                                               timeout=2, text=True).strip()
                view = runtime / ("mncs-declarations-" + name + ".current.json")
                try:
                    prior = json.loads(_read(view, 4194304)).get("inventory")
                except FileNotFoundError:
                    prior = None
                copy = work / path.name
                copy.write_bytes(_read(path, 262144))
                current = _call(work, ["mncs-gen10", "declaration-inventory", str(copy)])
                pairs[relative] = (current, prior)
            for relative, dependency in selection.items():
                current, prior = pairs[relative]
                source = current.get("inventory")
                upstream, prior_input = pairs[dependency]
                rows = (source or {}).get("declarations", [])
                decision, artifact = _decision(work, [_digest(source), _digest(prior),
                    _digest(upstream.get("inventory")), _digest(prior_input)],
                    current.get("valid") is True, len(rows))
                views[relative] = dict(decision, artifact=artifact,
                    source_identity=(source or {}).get("source_artifact_identity"),
                    names=[row["name"][:96] for row in rows[:decision["shown"]]],
                    diagnostics=[d["code"][:32] for d in current.get("diagnostics", [])[:4]])
        payload["language_observations"] = views
        wire = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        return wire if len(wire.encode()) <= limit else stdout
    except (AttributeError, KeyError, IndexError, ValueError, TypeError, OSError,
            RecursionError, subprocess.SubprocessError, StopIteration):
        return stdout


def page(argv, snapshot):
    import re
    bindings = snapshot.get("bindings")
    if not isinstance(bindings, list) or not all(isinstance(b, dict) for b in bindings):
        return None
    match = re.fullmatch(r"--summary(?: --limit=([0-9]{1,3}))?(?: --offset=([0-9]{1,7}))?",
                         " ".join(argv))
    if not match or any(" " in arg for arg in argv):
        return None
    limit, offset = int(match[1] or 25), int(match[2] or 0)
    with tempfile.TemporaryDirectory(prefix="mncs-page-") as tmp:
        decision, _ = _native(Path(tmp), "capability_page", [
            {"integer": {"value": n}} for n in (len(bindings), offset, limit)])
    if not decision["valid"]:
        return None
    fields = ("binding_id", "capability", "provider", "contract_revision", "availability")
    return dict(session_id=snapshot["session_id"], observation="recorded-session",
                bindings=[{k: row.get(k) for k in fields}
                          for row in bindings[decision["start"]:decision["end"]]],
                binding_count=len(bindings), offset=offset,
                next_offset=decision["end"] if decision["more"] else None,
                detail="capabilities SESSION --capability ID; --preflight ID for effect and claim requirements")
