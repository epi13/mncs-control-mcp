import hashlib
import json
import os
from types import SimpleNamespace

import pytest

from mncs_control_mcp.config import load_config
from mncs_control_mcp.environment_rpc import EnvironmentRPCServer
from mncs_control_mcp.errors import ControlError


def test_restart_and_receiver_bound_handoff(tmp_path):
    state = tmp_path / "state"
    snapshot, handoff = {}, {}
    store = SimpleNamespace(load_snapshot=lambda sid: snapshot,
                            load_handoff=lambda sid, hid: handoff, close=lambda: None)
    service = SimpleNamespace(state_dir=state, _pkg=lambda: None, _store=lambda pkg: store)

    def server(namespace=None):
        path = tmp_path / "control.toml"
        path.write_text("[integration]\n" + (
            f'environment_principal_namespace = "{namespace}"' if namespace is not None else ""))
        return EnvironmentRPCServer(load_config(path), service, object())

    legacy = json.dumps({"service": "mncs-control-environment-principal/1", "uid": os.getuid(),
                         "state_dir": str(state.resolve())}, sort_keys=True).encode()
    assert server().principal_id == "ctrl_" + hashlib.sha256(legacy).hexdigest()[:32]
    owner, receiver, other = (server(n).principal_id for n in ("owner", "receiver", "other"))
    assert len({owner, receiver, other}) == 3
    assert server("owner").principal_id == owner
    snapshot.update(authenticated_principal_id=owner, consumer_id="a", lifecycle="handed_off",
                    pending_handoff_id="hff_test", handoffs=["hff_test"])
    handoff.update(identity="hff_test", session_id="ses_test", from_consumer="a",
                   from_authenticated_principal_id=owner, to_authenticated_principal_id=receiver,
                   to_consumer="b", to_consumer_kind="agent")
    rpc = server("receiver")
    with pytest.raises(ControlError):
        rpc._authorize_session("ses_test", receiver)
    rpc._authorize_handoff_accept("ses_test", "hff_test", receiver, "b", "agent")
    with pytest.raises(ControlError):
        rpc._authorize_handoff_accept("ses_test", "hff_test", other, "b", "agent")
    with pytest.raises(ControlError):
        server("../bad")
