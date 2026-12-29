import pytest

from mncs_control_mcp.errors import ControlError
from mncs_control_mcp.residency import Replay, Window, limits


def test_policy_and_limits(tmp_path):
    assert limits()["idle_index_bytes"] == 0
    print(limits()["mode"], limits()["artifact"])
    queue = Window(4096, 7)
    for i in range(1000):
        queue[i] = {"large": ("x" * (i % 512),)}
        assert queue.used <= 4096 and len(queue) <= 7
    queue.clear()
    assert queue.used == 0
    queue[0] = "x" * 4097
    assert not queue


def test_retry_after_eviction_and_crash(tmp_path):
    replay = Replay(tmp_path)
    replay.reserve("req_one", "alice", "operation", True)
    result = {"ok": True, "result": {"value": [1]}}
    replay.remember("req_one", "alice", "operation", result)
    result["result"]["value"].append(2)
    assert replay.lookup("req_one")[2]["result"]["value"] == [1]
    for i in range(1000):
        replay.remember(str(i), "alice", "read", {"data": "x"*32768})
        assert replay.used <= replay.budget
    assert replay.lookup("req_one") is None
    for cache in (replay, Replay(tmp_path)):
        with pytest.raises(ControlError, match="reconcile"):
            cache.reserve("req_one", "alice", "operation", True)
        with pytest.raises(ControlError, match="already bound"):
            cache.reserve("req_one", "bob", "operation", False)
    replay.reserve("req_crash", "alice", "op", True)
    with pytest.raises(ControlError, match="reconcile"):
        Replay(tmp_path).reserve("req_crash", "alice", "op", True)


def test_burst_exclusive_expiry_and_shutdown():
    import threading
    from mncs_control_mcp.residency import BurstLease
    closed = []
    slot = BurstLease(10000, closed.append)
    slot.put("a", 1)
    token = slot.slot[0]
    slot.put("a", 2)
    assert slot.take("a") == 1
    slot.put("a", 3)
    slot._expire(token)
    assert slot.take("b") is None
    slot.put("a", 4)
    slot.close()
    slot.put("a", 5)
    BurstLease(0, closed.append).put("a", 6)
    assert closed == [2, 3, 4, 5, 6]
    done = threading.Event()
    timed = BurstLease(20, lambda _: done.set())
    timed.put("a", 7)
    assert done.wait(3)
    assert timed.take("a") is None


def test_native_language_environment_join(tmp_path):
    import shutil
    if not shutil.which("mncs-gen10"):
        pytest.skip("requires native compiler")
    from mncs_control_mcp.observation import _decision
    a, b = bytes([1])*32, bytes([2])*32
    fresh, artifact = _decision(tmp_path, [a,a,b,b], True, 12)
    assert fresh["usable"] and fresh["shown"] == 8 and fresh["omitted"] == 4
    stale, _ = _decision(tmp_path, [a,a,b,a], True, 12)
    assert stale["reconcile"] and stale["stale"] and not stale["shown"]
    print("context artifact", artifact)


def test_no_unbound_compiler_access(tmp_path, monkeypatch):
    from mncs_control_mcp.observation import attach
    import json
    monkeypatch.setenv("MNCS_CONTROL_DECLARATIONS", json.dumps({str(tmp_path): {"../x.mncs":"../x.mncs"}}))
    for value in ({"session_id":"other"}, {"session_id":"s","writable_repositories":[]},
                  {"session_id":"s","writable_repositories":[tmp_path.name]}):
        wire = json.dumps(value)
        assert attach(wire, tmp_path, "s", 65536) == wire


def test_native_recorded_page():
    import shutil
    if not shutil.which("mncs-gen10"):
        pytest.skip("requires native compiler")
    from mncs_control_mcp.observation import page
    snapshot = {"session_id":"s", "bindings":[{"binding_id":str(i), "private":"omit"} for i in range(6)]}
    result = page(["--summary","--limit=2","--offset=3"],snapshot)
    assert [row["binding_id"] for row in result["bindings"]] == ["3","4"]
    assert result["next_offset"] == 5 and "private" not in result["bindings"][0]
    assert page(["--summary","--offset=8"],snapshot)["bindings"] == []
    assert page(["--summary","--limit=0"],snapshot) is None
    assert page(["--summary","--preflight=x"],snapshot) is None


def test_local_stdio_negotiation_and_bounds(tmp_path):
    import sys
    import json
    import os
    import subprocess
    from pathlib import Path
    from mncs_control_mcp import local_environment_mcp as local
    root = str(Path(local.__file__).resolve().parents[1])
    p = subprocess.Popen([sys.executable, "-B", "-m", "mncs_control_mcp.local_environment_mcp"],
                         env={**os.environ, "PYTHONPATH": root, "HOME": str(tmp_path),
                              "USERPROFILE": str(tmp_path)}, stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True)
    def send(method, key=None, **params):
        q = dict(jsonrpc="2.0", method=method, params=params)
        if key is not None:
            q["id"] = key
        p.stdin.write(json.dumps(q) + "\n")
        p.stdin.flush()
        if key is not None:
            return json.loads(p.stdout.readline())
    try:
        assert send("tools/list",1)["error"]["code"] == -32600
        init = send("initialize",2,capabilities={},protocolVersion="2025-06-18",
                    clientInfo={"name":"test","version":"1"})
        assert init["result"]["protocolVersion"] == "2025-06-18"
        send("notifications/initialized")
        assert send("tools/list",3)["result"]["tools"][0]["name"] == "mncs_environment"
        assert send("tools/call",4,name="other",arguments={})["error"]["code"] == -32602
        assert send("ping",5,oversized="x"*local.MAX_FRAME)["error"]["code"] == -32600
        assert send("ping",6)["result"] == {}
        value = send("tools/call",7,name="mncs_environment",
                     arguments={"project":"example","operation":"complete","arguments":{}})
        assert value["result"]["structuredContent"]["ok"] is False
    finally:
        p.stdin.close()
        assert p.wait(timeout=15) == 0


def test_relinquish_before_child_keeps_active_borrowers_independent():
    import threading
    from mncs_control_mcp.environment_sessions import EnvironmentService
    from mncs_control_mcp.residency import BurstLease

    disposed = []
    service = object.__new__(EnvironmentService)
    service._request_store = threading.local()
    service._close_store_quietly = disposed.append
    service._burst = BurstLease(30000, disposed.append)
    with service.request_store_scope():
        service._request_store.lease = ("owner", "idle")
        other = threading.Thread(target=service.relinquish_store)
        other.start()
        other.join()
        assert not disposed
        service._burst.put("owner", "between")
        service.relinquish_store()
        service.relinquish_store()
        assert service._request_store.lease is None
        assert disposed == ["idle", "between"]
        service._request_store.lease = ("owner", "audit")
    assert service._burst.take("owner") == "audit"
    service._burst.close()


def test_authorized_section_transport_has_no_extra_options():
    from mncs_control_mcp.environment_rpc import _inspection_section

    for section in ("authority", "readiness", "bindings", "workspace", "events"):
        request = ["inspect", "session", "--section=" + section]
        assert _inspection_section(request) == section
        assert _inspection_section(request + ["--compact"]) == section
        assert _inspection_section(request + ["--other"]) is None
        assert _inspection_section(request + ["--compact", "--compact"]) is None
    for request in ([], ["inspect", "session"], ["inspect", "session", "--section=unknown"],
                    ["invoke", "session", "--section=authority"]):
        assert _inspection_section(request) is None


def test_missing_activation_lock_fails_before_open(tmp_path, monkeypatch):
    import sys
    from mncs_control_mcp.environment_source import _state_lock

    monkeypatch.setitem(sys.modules, "fcntl", None)
    with pytest.raises(ControlError, match="requires Unix file locking"):
        with _state_lock(tmp_path / "state"):
            pytest.fail("unlocked activation")
    assert not list(tmp_path.iterdir())


def test_publication_lane_excludes_duplicate_writers_and_allows_nested_reads():
    import threading
    from mncs_control_mcp.environment_rpc import EnvironmentRPCServer, STRUCTURED_RPC_PROTOCOL

    server = object.__new__(EnvironmentRPCServer)
    server._publication_lane = threading.Lock()
    server._discovery_lock = threading.Lock()
    started, entered = threading.Event(), threading.Event()

    def other():
        started.set()
        with server._request_lane({"argv": ["claims", "session", "--acquire", "repo"]}):
            entered.set()

    with server._request_lane({"argv": ["enter"]}):
        worker = threading.Thread(target=other)
        worker.start()
        assert started.wait(3)
        for op in ("claims", "checkpoint", "complete"):
            assert server._request_lane({"argv": [op]}) is server._publication_lane
        for req in ({"argv": ["invoke"]}, {"argv": ["continuation"]},
                    {"protocol": STRUCTURED_RPC_PROTOCOL, "argv": ["enter"]}):
            assert server._request_lane(req) is not server._publication_lane
        assert not entered.is_set()
    worker.join(3)
    assert entered.is_set()


def test_observation_reuse_requires_same_input_and_compiler(tmp_path, monkeypatch):
    from mncs_control_mcp import observation as obs
    calls = []
    tool = ["compiler", 1]
    source = [b"one"]

    def run(work, command):
        calls.append(command)
        return {"valid": True, "inventory": {"name": len(calls)}}

    monkeypatch.setattr(obs, "_tool", lambda: tuple(tool))
    monkeypatch.setattr(obs, "_call", run)
    def get():
        return obs._products_for(tmp_path, ["inventory"], str(tmp_path), lambda: source[0])

    get()["inventory"].clear()
    assert get()["inventory"]["name"] == 1
    source[0] = b"two"
    assert get()["inventory"]["name"] == 2
    tool[1] += 1
    assert get()["inventory"]["name"] == 3
    assert obs._products.used <= obs._products.budget
    source[0] = b"three"
    def race(work, command):
        tool[1] += 1
        return {"valid": True}
    monkeypatch.setattr(obs, "_call", race)
    with pytest.raises(ValueError, match="changed"):
        get()


def test_installed_parent_alias_resolves_before_package_validation(monkeypatch):
    from pathlib import Path
    from mncs_control_mcp import observation as obs

    module = Path(obs.__file__).resolve()
    alias = module.parent / ".." / module.parent.name / module.name
    monkeypatch.setattr(obs, "__file__", str(alias))
    def check(work, command, key, inputs):
        assert len(inputs()) == 3
        assert Path(command[1]).parent == module.parent / "resources"
        raise RuntimeError("canonical inputs")
    monkeypatch.setattr(obs, "_products_for", check)
    import tempfile
    with tempfile.TemporaryDirectory() as tmp, pytest.raises(RuntimeError, match="canonical inputs"):
        obs._native(Path(tmp), "capability_page", [])


def test_only_exact_claim_read_can_borrow():
    from mncs_control_mcp.observation import claim_selector, claim_page

    argv = ["claims", "ses_1234567890abcdef", "--repository", "mncs-store",
            "--offset", "0", "--limit", "2"]
    assert claim_selector(argv) == (0, 2)
    for bad in [argv[:-1], argv + ["--history"], argv + ["--release-claim=a"],
                argv[:3] + ["--release"] + argv[4:], argv[:4] + ["--acquire", "x"],
                argv[:-1] + ["-1"], argv[:-1] + ["1000"], argv[:1] + ["--help"] + argv[2:]]:
        assert claim_selector(bad) is None
        assert claim_page(None, bad) is None


def test_provider_must_match_active_read_handle(monkeypatch):
    from types import SimpleNamespace as N
    from pathlib import Path
    from mncs_control_mcp.observation import _same_provider

    class Reader:
        read_only = True
        _closed = False
        session = N(_selection={"root": "/one"})

    selected = {"python_package": str(Path(__file__).resolve().parents[1]),
                "runtime_environment": {"root": "/one"}}
    pkg = N(session_store=N(_session_store_provider=lambda *_: selected))
    store = N(backend=N(_store=Reader()))
    service = N(state_dir="test")
    assert _same_provider(pkg, service, "session", store)
    selected["runtime_environment"] = {"root": "/other"}
    assert not _same_provider(pkg, service, "session", store)
    selected["runtime_environment"] = {"root": "/one"}
    selected["python_package"] += "-other"
    assert not _same_provider(pkg, service, "session", store)
    store.backend._store.read_only = False
    assert not _same_provider(pkg, service, "session", store)


def test_promoted_read_needs_original_live_vm():
    from types import SimpleNamespace as N
    from mncs_control_mcp.observation import _same_provider
    pkg = N(session_store=N(_session_store_provider=lambda *_: None))
    vm = object()
    reader = N(read_only=True, _closed=False, path="/a", session=vm)
    writer = N(read_only=False, _closed=False, path="/a", session=vm)
    store = N(backend=N(_store=writer, _promotion_owner=reader))
    assert _same_provider(pkg, N(state_dir="test"), "session", store)
    reader.session = object()
    assert not _same_provider(pkg, N(state_dir="test"), "session", store)
    reader.session, reader._closed = vm, True
    assert not _same_provider(pkg, N(state_dir="test"), "session", store)


def test_view_lease_excludes_changed_source_and_reopens(tmp_path, monkeypatch):
    from mncs_control_mcp import observation as module

    source = tmp_path / "observation.mncs"
    source.write_bytes(b"one")
    root = tmp_path.resolve()
    instances = []

    class Runtime:
        def __init__(self, artifact, library, digest):
            self.closed = False
            instances.append(self)

        def call(self, function, args):
            assert not self.closed
            return function

        def close(self):
            self.closed = True

    monkeypatch.setattr(module, "_ViewVM", Runtime)
    for name, value in {"ARTIFACT": str(source.resolve()), "RUNTIME": str(source.resolve()),
                        "RUNTIME_SHA256": "runtime", "SHA256": "view",
                        "SOURCE": module._view_identity(root)}.items():
        monkeypatch.setenv("MNCS_CONTROL_VIEW_" + name, value)
    try:
        for _ in range(3):
            assert module._resident(root, "project", []) == "project"
        assert len(instances) == 1
        source.write_bytes(b"two")
        with pytest.raises(ValueError, match="source changed"):
            module._resident(root, "project", [])
        source.write_bytes(b"one")
        monkeypatch.setenv("MNCS_CONTROL_VIEW_SHA256", "replacement")
        with pytest.raises(ValueError, match="activation changed"):
            module._resident(root, "project", [])
        module.close_view()
        assert instances[0].closed
        assert module._resident(root, "project", []) == "project"
        assert len(instances) == 2
    finally:
        module.close_view()


def test_view_rejects_unqualified_bytes_before_runtime_load(tmp_path, monkeypatch):
    from mncs_control_mcp import observation as module

    monkeypatch.setattr(module, "_read", lambda path, limit: b"other")
    with pytest.raises(ValueError, match="unqualified observation"):
        module._ViewVM(tmp_path, tmp_path, "wrong")


def test_claim_read_joins_discovery_handoff_and_mutations_stay_isolated():
    import threading
    from mncs_control_mcp.environment_rpc import EnvironmentRPCServer

    server = object.__new__(EnvironmentRPCServer)
    server._publication_lane = threading.Lock()
    server._discovery_lock = threading.Lock()
    page = ["claims", "ses_1234567890abcdef", "--repository", "mncs-store",
            "--offset", "0", "--limit", "2"]
    with server._request_lane({"argv": page}):
        assert server._request_lane({"argv": ["context", page[1]]}).locked()
        assert not server._publication_lane.locked()
        for extra in ("--acquire", "--release", "--release-claim", "--transfer-to"):
            assert server._request_lane({"argv": page+[extra, "x"]}) is server._publication_lane
    assert not server._discovery_lock.locked()


def test_exact_lifecycle_frames_exclude_ambiguous_options():
    from mncs_control_mcp.observation import lifecycle_shape as shape
    sid = "ses_1234567890abcdef"
    cp = ["checkpoint", sid, "--progress", "ok", "--remaining", "a", "b"]
    done = ["complete", sid, "--outcome", "completed", "--summary", "ok"]
    assert shape(cp) == 1 and shape(cp[:2]) == 1
    assert shape(done) == 2 and shape(done[:4]) == 2
    for bad in (cp + ["--progress", "later"], done + ["--retry-pending"],
                done[:2] + ["--out", "ok"], cp[:3], cp[:2] + ["--help"],
                cp[:2] + ["--remaining", "--consumer", "x"], done[:2],
                ["complete", "other", "--outcome", "ok"], done[:-1] + ["a\0b"]):
        assert shape(bad) is None


def test_lifecycle_handoff_excludes_both_readers_and_other_publications():
    import threading
    from mncs_control_mcp.environment_rpc import EnvironmentRPCServer
    obj = object.__new__(EnvironmentRPCServer)
    obj._publication_lane = threading.Lock()
    obj._discovery_lock = threading.Lock()
    sid = "ses_1234567890abcdef"
    for frame in (["checkpoint", sid], ["complete", sid, "--outcome", "completed"]):
        with obj._request_lane({"argv": frame}):
            assert obj._request_lane({"argv": ["context", sid]}).locked()
            assert obj._request_lane({"argv": ["enter"]}).locked()
            with obj._request_lane({"argv": ["invoke", sid]}):
                pass
        assert not obj._discovery_lock.locked() and not obj._publication_lane.locked()


def test_lifecycle_admission_requires_selected_authenticated_snapshot(monkeypatch):
    from mncs_control_mcp.observation import lifecycle_frame
    sid = "ses_1234567890abcdef"
    frame = ["checkpoint", sid]
    monkeypatch.setenv("MNCS_CONTROL_VIEW_ARTIFACT", "fixture")
    snap = {"session_id": sid, "authenticated_principal_id": "principal"}
    for selected, principal, request, snapshot in [
        (None, "principal", "req_a", snap), (sid, "other", "req_a", snap),
        (sid, "principal", "", snap), (sid, "principal", "req_a", {}),
        (sid, "principal", "req_a", dict(snap, session_id="other")),
    ]:
        assert lifecycle_frame(None, frame, principal, request, snapshot, selected) is None
