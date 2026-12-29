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
