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
