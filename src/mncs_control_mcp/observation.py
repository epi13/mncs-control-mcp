"""Transport of local, operator-selected compiler observations to MNCS."""
import hashlib
import json
import os
import shutil
import stat
import threading
import subprocess
import tempfile
from pathlib import Path

from .residency import Window

# Only public compiler products for exact operator-selected inputs. Keep
# serialized receipts, never snapshots, authority or client request bodies.
_products = Window(512 * 1024, 32)
_products_lock = threading.Lock()


def _tool():
    path = Path(shutil.which("mncs-gen10") or "").resolve(strict=True)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or not os.access(path, os.X_OK):
        raise ValueError("compiler unavailable")
    return str(path), info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _products_for(work, command, key, inputs):
    tool = _tool()
    before = inputs()
    identity = (tool, key, before)
    with _products_lock:
        saved = _products.get(identity)
    if saved is not None:
        return json.loads(saved)
    result = _call(work, [tool[0], *command])
    if _tool() != tool or inputs() != before:
        raise ValueError("compiler inputs changed during observation")
    if result.get("valid") is True or result.get("status") == "returned":
        encoded = json.dumps(result, separators=(",", ":")).encode()
        with _products_lock:
            _products[identity] = encoded
    return result


def _closure(root):
    library = root / "library"
    files = [root / "observation.mncs", *sorted(library.rglob("*.mncs"))]
    if len(files) > 16 or any(p.resolve(strict=True) != p for p in files):
        raise ValueError("unbounded observation library")
    # Packaged, operator-owned sources only. Live workspace reads still
    # require no-follow descriptors and never take this Windows path.
    products = []
    for path in files:
        if not path.is_file():
            raise ValueError("missing observation input")
        with path.open("rb") as stream:
            data = stream.read(262145)
        if len(data) > 262144:
            raise ValueError("oversized observation input")
        products.append((str(path), hashlib.sha256(data).digest()))
    return tuple(products)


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
                                stderr=subprocess.DEVNULL, cwd=work, timeout=20)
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
    root = Path(__file__).resolve(strict=True).with_name("resources")
    if os.environ.get("MNCS_CONTROL_VIEW_ARTIFACT"):
        return _resident(root, function, values)
    args = work / "args.json"
    args.write_text(json.dumps(values))
    receipt = _products_for(work, ["call", str(root / "observation.mncs"),
                           "--library", str(root / "library"), "--module",
                           "mncs.control.observation.v1", "--function", function,
                           "--args", str(args)], ("call", function, _digest(values)),
                            lambda: _closure(root))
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
                current = _products_for(work, ["declaration-inventory", str(copy)],
                    ("inventory", str(path)), lambda: hashlib.sha256(_read(copy, 262144)).digest())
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


def claim_selector(argv):
    """Only the exact read frame emitted by the local SDK. No CLI abbreviations."""
    import re

    if (not isinstance(argv, list) or len(argv) != 8
            or not all(isinstance(arg, str) for arg in argv)
            or argv[::2] != ["claims", "--repository", "--offset", "--limit"]
            or not re.fullmatch(r"ses_[0-9a-f]{16}", argv[1])
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}", argv[3])
            or not re.fullmatch(r"[0-9]{1,10}", argv[5])
            or not re.fullmatch(r"[0-9]{1,3}", argv[7])):
        return None
    return int(argv[5]), int(argv[7])


def _same_provider(pkg, service, session_id, store):
    selected = pkg.session_store._session_store_provider(service.state_dir, session_id)
    raw = store.backend._store
    if raw._closed:
        return False
    if not raw.read_only:
        original = getattr(store.backend, "_promotion_owner", None)
        if (original is None or original._closed or not original.read_only
                or original.path != raw.path or original.session is not raw.session):
            return False
    if selected is None:
        return True
    import inspect

    package = Path(inspect.getfile(type(raw))).resolve(strict=True).parents[1]
    return (str(package) == selected["python_package"]
            and raw.session._selection == selected.get("runtime_environment"))


def lifecycle_shape(argv):
    """Recognize only the bounded SDK forms, never abbreviated CLI options."""
    import re
    if (not isinstance(argv, list) or len(argv) < 2
            or not all(isinstance(x, str) and "\0" not in x for x in argv)
            or not re.fullmatch(r"ses_[0-9a-f]{16}", argv[1])):
        return None
    tail = argv[2:]
    if argv[0] == "checkpoint":
        if tail[:1] == ["--progress"]:
            if len(tail) < 2 or tail[1].startswith("-"):
                return None
            tail = tail[2:]
        if tail and (tail[0] != "--remaining" or any(x.startswith("-") for x in tail[1:])):
            return None
        return 1
    if (argv[0] == "complete" and len(tail) in (2, 4)
            and tail[0] == "--outcome" and not tail[1].startswith("-")
            and (len(tail) == 2 or (tail[2] == "--summary" and not tail[3].startswith("-")))):
        return 2
    return None


def lifecycle_frame(service, argv, principal, request_id, snapshot, selected):
    """Borrow the authorized lease only before dispatch. Never replay a mutation."""
    import importlib.util
    from types import SimpleNamespace
    kind = lifecycle_shape(argv)
    if (not kind or not os.environ.get("MNCS_CONTROL_VIEW_ARTIFACT")
            or not isinstance(snapshot, dict) or not principal or not request_id
            or snapshot.get("session_id") != argv[1] or selected != argv[1]
            or snapshot.get("authenticated_principal_id") != principal):
        return None
    pkg = service._pkg()
    path = Path(pkg.__file__).resolve(strict=True).with_name("cli.py")
    if (hashlib.sha256(_read(path, 524288)).hexdigest() !=
            "4c83eee72dbaf3f988f481466c6cf8443c650d24cfc3aa79251d18151c570ac3"
            or hashlib.sha256(_read(path.with_name("sessions.py"), 1048576)).hexdigest() !=
            "078d9ec2bf147ed340306f43057d09ac2d87579dc5cd02dcaa788a329c10784f"):
        return None
    store = service._store(pkg)
    try:
        same = _same_provider(pkg, service, argv[1], store)
        root = Path(__file__).resolve(strict=True).with_name("resources")
        admitted, _ = _resident(root, "lifecycle_lease", [
            {"boolean": {"value": same}}, {"boolean": {"value": selected == argv[1]}},
            {"boolean": {"value": snapshot.get("authenticated_principal_id") == principal}},
            *({"integer": {"value": n}} for n in
              (kind, len(argv), sum(len(x.encode()) for x in argv)))])
        if not same or admitted["reuse"] is not True or admitted["operation"] != kind:
            return None
        # Load a request-local CLI namespace. Never modify process globals,
        # cwd, sys.stdout, or the Environment modules used by other clients.
        spec = importlib.util.spec_from_file_location("mncs_env._control_frame", path)
        owner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(owner)
        if owner.sessions_module is not pkg.sessions:
            return None
        args = owner.build_parser().parse_args(
            ["--state-dir", str(service.state_dir), "--persistence", "store", *argv])
        if args.func is not (owner.cmd_checkpoint if kind == 1 else owner.cmd_complete) or args.session != argv[1]:
            return None

        class Bound:
            @staticmethod
            def open(**kw):
                return pkg.sessions.Session.open(**kw, store=store)

            @staticmethod
            def resume(**kw):
                if kw.pop("store", None) is not None:
                    raise ValueError("unexpected Store override")
                return pkg.sessions.Session.resume(**kw, store=store)

        owner.sessions_module = SimpleNamespace(
            Session=Bound, LifecycleError=pkg.sessions.LifecycleError,
            CampaignStateConflict=pkg.sessions.CampaignStateConflict)
        owner.os = SimpleNamespace(environ={"MNCS_ENV_AUTH_PRINCIPAL_ID": principal,
                                            "MNCS_ENV_RPC_REQUEST_ID": request_id})
        import io
        out, err = io.StringIO(), io.StringIO()
        owner.sys = SimpleNamespace(stderr=err)
        def emit(*args, file=None, **kw):
            print(*args, file=out if file is None else file, **kw)
        owner.print = emit
        # From this point an effect may be durable even if the reply fails.
        # The outer RPC receipt owns reconciliation. No CLI fallback here.
        try:
            code = args.func(args)
            if code:
                store.close()
                service.relinquish_store()
            return code, out.getvalue(), err.getvalue()
        except (Exception, SystemExit) as exc:
            if not getattr(store, "_closed", False):
                store.invalidate()
            store.close()
            service.relinquish_store()
            from .errors import ControlError
            raise ControlError("ENVIRONMENT_PUBLICATION_AMBIGUOUS",
                               "Reconcile the original lifecycle request before retrying") from exc
    finally:
        store.close()


def claim_page(service, argv):
    """Provide per-call I/O to the installed Environment's exact read handler.

    Keep the original parser, history handling, owner liveness and pagination.
    No changes to shared module globals, stdout, environment or working directory.
    Other provider releases keep their existing isolated CLI.
    """
    import importlib.util

    selector = claim_selector(argv)
    if selector is None:
        return None
    pkg = service._pkg()
    path = Path(pkg.__file__).resolve(strict=True).with_name("cli.py")
    if hashlib.sha256(_read(path, 524288)).hexdigest() != (
            "4c83eee72dbaf3f988f481466c6cf8443c650d24cfc3aa79251d18151c570ac3"):
        return None
    store = service._store(pkg)
    try:
        same = _same_provider(pkg, service, argv[1], store)
        with tempfile.TemporaryDirectory(prefix="mncs-claim-") as tmp:
            decision, _ = _native(Path(tmp), "claim_read", [
                {"boolean": {"value": same}},
                *({"integer": {"value": n}} for n in selector),
            ])
        if not same or decision["reuse"] is not True:
            return None
        spec = importlib.util.spec_from_file_location("mncs_env._claim_reader", path)
        owner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(owner)
        args = owner.build_parser().parse_args(
            ["--state-dir", str(service.state_dir), "--persistence", "store", *argv])
        if args.func is not owner.cmd_claims or args.session != argv[1]:
            return None
        response = []

        def opened(state, backend, *, session_id):
            if Path(state) != service.state_dir or backend != "store" or session_id != argv[1]:
                raise ValueError("Environment changed its Store selection")
            # An audit append may already have promoted this lease. Export
            # only the read methods used by the pinned owner projection.
            from types import SimpleNamespace
            return SimpleNamespace(read_claims=store.read_claims,
                                   load_snapshot=store.load_snapshot,
                                   read_event_page=store.read_event_page,
                                   read_event_tail=store.read_event_tail)

        owner.open_store = opened
        owner.out = response.append
        owner.fail = lambda *args, **kwargs: 1
        try:
            code = owner.cmd_claims(args)
        finally:
            del owner.open_store, owner.out, owner.fail
        if code or len(response) != 1:
            return None
        wire = json.dumps(response[0], ensure_ascii=False, indent=2, sort_keys=True)
        if len(wire.encode()) > decision["max_bytes"]:
            return None
        return response[0]
    finally:
        store.close()


# A single operator-admitted bytecode session. Only typed, grant-free calls
# with fixed-size inputs and outputs cross this boundary. No client can
# supply an artifact, library, module name or executable path.
_vm_lock = threading.Lock()
_vm = None


def _view_identity(root):
    return _digest([(str(Path(path).relative_to(root)), digest.hex())
                    for path, digest in _closure(root)]).hex()


class _ViewVM:
    def __init__(self, artifact, library, expected):
        import ctypes as c

        raw = _read(artifact, 8 << 20)
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError("unqualified observation artifact")
        document = json.loads(raw)
        if document["status"] != "PASS" or not all(
            name in document["exports"] for name in ("project", "claim_read", "capability_page", "lifecycle_lease")
        ):
            raise ValueError("missing native projection entry point")
        self.identity = document["bytes_sha256"]
        self.counts = {}
        with library.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != os.environ.get(
                    "MNCS_CONTROL_VIEW_RUNTIME_SHA256"):
                raise ValueError("unqualified embedding runtime")
        lib = self.lib = c.CDLL(str(library))
        pointer = c.c_void_p
        for name, result, args in (
            ("session_open", pointer, [pointer, c.c_size_t]),
            ("session_close", None, [pointer]),
            ("session_call_batch", pointer, [pointer, c.c_char_p]),
            ("response_text", c.c_char_p, [pointer]),
            ("response_free", None, [pointer]),
        ):
            fn = getattr(lib, "mncs_" + name)
            fn.restype, fn.argtypes = result, args
        self.handle = lib.mncs_session_open(raw, len(raw))
        if not self.handle:
            raise ValueError("native projection admission failed")

    def close(self):
        if self.handle:
            self.lib.mncs_session_close(self.handle)
            self.handle = None

    def call(self, function, values):
        if function not in ("project", "claim_read", "capability_page", "lifecycle_lease"):
            raise ValueError("unexpected projection")
        # Unlike the CLI the embedded ABI requires explicit integer widths.
        typed = [{"integer": {"type": {"bits": 64, "signed": False},
                              "value": arg["integer"]["value"]}}
                 if "integer" in arg else arg for arg in values]
        request = json.dumps([dict(module="mncs.control.observation.v1",
            function=function, args=typed, step_budget=600000, grants=[])]).encode()
        if len(request) > 16384 or not self.handle:
            raise ValueError("invalid projection request")
        reply = self.lib.mncs_session_call_batch(self.handle, request)
        if not reply:
            raise ValueError("native projection failed")
        try:
            data = self.lib.mncs_response_text(reply)
            if not data or len(data) > 65536:
                raise ValueError("invalid projection response")
            call, = json.loads(data)
        finally:
            self.lib.mncs_response_free(reply)
        if call.get("status") != "returned" or len(call["returned"]) != 1:
            raise ValueError("native projection refused")
        self.counts[function] = 1 + self.counts.get(function, 0)
        fields = call["returned"][0]["record"]["fields"]
        return {k: next(iter(v.values()))["value"] for k, v in fields}, self.identity


def _resident(root, function, values):
    global _vm
    with _vm_lock:
        source = _view_identity(root)
        if source != os.environ.get("MNCS_CONTROL_VIEW_SOURCE"):
            raise ValueError("projection source changed")
        path = Path(os.environ["MNCS_CONTROL_VIEW_ARTIFACT"])
        library = Path(os.environ["MNCS_CONTROL_VIEW_RUNTIME"])
        if not path.is_absolute() or not library.is_absolute():
            raise ValueError("absolute installation paths required")
        key = (path, library, source, os.environ["MNCS_CONTROL_VIEW_RUNTIME_SHA256"],
               os.environ["MNCS_CONTROL_VIEW_SHA256"])
        if _vm is None:
            _vm = key, _ViewVM(path, library, key[-1])
        if key != _vm[0]:
            raise ValueError("projection activation changed during service lifetime")
        return _vm[1].call(function, values)


def view_status():
    with _vm_lock:
        if _vm is None:
            return {"resident": False}
        return {"resident": True, "artifact": _vm[1].identity, "calls": dict(_vm[1].counts)}


def close_view():
    global _vm
    with _vm_lock:
        if _vm is not None:
            _vm[1].close()
            _vm = None
