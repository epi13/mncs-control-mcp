from types import SimpleNamespace
import json
import subprocess

import pytest

from mncs_control_mcp.environment_rpc import EnvironmentRPCServer
from mncs_control_mcp.errors import ControlError


def dispatch(tmp_path, monkeypatch, args, snapshot, *, denied=False):
    server = object.__new__(EnvironmentRPCServer)
    grant = SimpleNamespace(sandbox_root=tmp_path, host_root=tmp_path.resolve(),
                            working_root=None, principal_id="principal", bound_session_id="ses_abc")
    server.environment_service = SimpleNamespace(environment_path=tmp_path,
                                                  state_dir=tmp_path)
    server.socket_path = tmp_path / "control.sock"
    monkeypatch.setattr(server, "_grant", lambda *a: grant)
    monkeypatch.setattr(server, "_translate_argv", lambda argv, *_: argv)
    def authorize(sid, principal):
        assert (sid, principal) == ("ses_abc", "principal")
        if denied:
            raise ControlError("ENVIRONMENT_AUTHORITY_DENIED", "foreign")
        return snapshot
    monkeypatch.setattr(server, "_authorize_session", authorize)
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(
        [], 0, stdout="standard CLI", stderr=""))
    return server._dispatch_once(
        dict(argv=["capabilities", "ses_abc", *args], cwd=str(tmp_path), request_id="req_detail"),
        peer_uid=1,
    )["result"]


def test_recorded_detail_reuses_only_the_authorized_snapshot(tmp_path, monkeypatch):
    rows = [dict(capability="app:test/a", binding_id="cap_1", label="café"),
            dict(capability="app:test/b", binding_id="cap_2"),
            dict(capability="app:test/a", binding_id="cap_3")]
    snap = dict(session_id="ses_abc", bindings=rows, authenticated_principal_id="principal")
    for selector, expected in [("app:test/a", [rows[0], rows[2]]), ("cap_2", [rows[1]])]:
        result = dispatch(tmp_path, monkeypatch, ["--capability=" + selector], snap)
        assert result == dict(stdout=json.dumps(expected, ensure_ascii=False, indent=2, sort_keys=True)+"\n",
                              stderr="", exit_code=0, request_id="req_detail", principal_id="principal")
    with pytest.raises(ControlError):
        dispatch(tmp_path, monkeypatch, ["--capability=cap_1"], snap, denied=True)


@pytest.mark.parametrize("options", [
    ["--preflight", "cap_1"], ["--summary"], ["--capability=cap_1", "--compact"],
    ["--capability=unknown"], ["--capability=cap_1", "--effect-repository", "app"],
])
def test_recorded_detail_preserves_cli_for_other_grammars(tmp_path, monkeypatch, options):
    snapshot = dict(session_id="ses_abc", authenticated_principal_id="principal",
                    bindings=[dict(binding_id="cap_1")])
    assert dispatch(tmp_path, monkeypatch, options, snapshot)["stdout"] == "standard CLI"
