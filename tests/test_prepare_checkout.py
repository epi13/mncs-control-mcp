"""Authenticated, path-free checkout preparation over real temporary Git registrations."""
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace as NS

import pytest

from mncs_control_mcp.config import ControlConfig
from mncs_control_mcp.environment_rpc import EnvironmentRPCServer
from mncs_control_mcp.errors import ControlError
from mncs_control_mcp.git_adapter import GitService
from mncs_control_mcp.local_environment_mcp import LocalEnvironmentMCP, _build_argv
from mncs_control_mcp.workspace import WorkspacePolicy


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], check=True, text=True,
                          capture_output=True).stdout.strip()


@pytest.fixture
def prep(tmp_path, monkeypatch):
    root = tmp_path / "app"
    root.mkdir()
    git(root, "init", "-b", "main")
    git(root, "config", "user.name", "Test")
    git(root, "config", "user.email", "test@example.invalid")
    git(root, "commit", "--allow-empty", "-m", "base")
    git(root, "clone", "--bare", ".", str(tmp_path / "remote"))
    git(root, "remote", "add", "origin", str(tmp_path / "remote"))
    head = git(root, "rev-parse", "HEAD")
    config = ControlConfig(workspace_root=tmp_path, repositories={"app": "app"},
                           environment_rpc_socket=tmp_path / "socket")
    policy = WorkspacePolicy(config)
    def facts(path, **kwargs):
        return dict(path=str(path), repository="app", repository_root=str(root),
                    head=git(path, "rev-parse", "HEAD"), branch=git(path, "branch", "--show-current"),
                    manifest_identity="manifest", git_common_directory_identity="common",
                    checkout_identity=f"id:{path.name}")
    selected = dict(**facts(root), version_control="git", clean=True)
    snap = dict(session_id="ses_abc", authenticated_principal_id="principal",
                lifecycle="active", workspace=dict(root=str(tmp_path)),
                campaign=dict(identity="cmp_a"), bindings=[dict(capability="app:test/a")],
                selected_checkouts={"app": selected})
    auth = dict(revision="1" * 64, writable=["app"], invocable=["*"])
    session = NS(snapshot=snap, effective_authority=lambda: auth)
    claims = {}
    pkg = NS(sessions=NS(Session=NS(open=lambda **kw: session)),
             workspace=NS(verify_registered_checkout=facts),
             claims=NS(active_claims=lambda c: c, normalize_scope=lambda c, repo: c,
                       scopes_conflict=lambda a, b: "overlap"))
    service = NS(state_dir=tmp_path, environment_path=tmp_path, _pkg=lambda: pkg,
                 _store=lambda p: NS(close=lambda: None), _read_latest_claims=lambda *a: claims)
    server = EnvironmentRPCServer(config, service, policy, git_service=GitService(config, policy, None))
    grant = NS(scope="project", sandbox_root=root, host_root=root,
               working_root=None, principal_id="principal", bound_session_id="ses_abc")
    monkeypatch.setattr(server, "_grant", lambda *a: grant)
    monkeypatch.setattr(server, "_project_repository", lambda *a, **k: "app")
    monkeypatch.setattr(server, "_configured_project_root", lambda *a: root)
    monkeypatch.setattr(server, "_authorize_session", lambda *a: snap)
    def authorize(argv, cwd, record):
        assert argv[0:4] == ["scope-grant", "ses_abc", "--campaign-id", "cmp_a"]
        assert argv[argv.index("--expected-authority-revision") + 1] == auth["revision"]
        assert argv[argv.index("--approval-reference") + 1] == "campaign-writable-checkout:cmp_a:app:ses_abc"
        path = tmp_path / argv[argv.index("--workspace-checkout") + 1]
        argv.extend(["--owner-authorized-checkout-json", json.dumps(facts(path)),
                     "--campaign-writable-checkout"])
    monkeypatch.setattr(server, "_authorize_scope_grant_argv", authorize)
    argv = ["prepare-checkout", "ses_abc", "app:test/a"]
    return NS(server=server, snap=snap, root=root, grant=grant, claims=claims, auth=auth,
              head=head, argv=argv, prepare=lambda: server._prepare_verification_checkout(argv, root, grant))


def test_reuse_only_exact_pending_checkout_after_unpublished_conflict(prep, monkeypatch):
    real_run = subprocess.run
    calls = []
    def run(cmd, **kwargs):
        if "scope-grant" not in cmd:
            return real_run(cmd, **kwargs)
        facts = json.loads(cmd[cmd.index("--owner-authorized-checkout-json") + 1])
        calls.append(facts)
        if len(calls) == 1:
            return subprocess.CompletedProcess(cmd, 3, "", json.dumps({"diagnostics": {
                "code": "authority-scope-conflict", "publication_completed": False}}))
        receipt = dict(session_id="ses_abc", repository="app", campaign_id="cmp_a",
                       authorized_by_principal_id="principal", identity="scope_abc",
                       authority_revision_after="2" * 64, repository_identity=facts)
        return subprocess.CompletedProcess(cmd, 0, json.dumps(receipt), "")
    monkeypatch.setattr(subprocess, "run", run)
    def call():
        result = prep.server._dispatch_once(
            dict(argv=prep.argv, cwd=str(prep.root), request_id="req_test"), peer_uid=1)
        return json.loads(result["result"]["stdout"])
    first = call()
    assert "verify" not in first and first["retry"]["operation"] == "prepare_checkout"
    path = Path(first["cleanup_after_complete"]["path"])
    assert path.parent == prep.root.parent
    (path / "foreign").touch()
    with pytest.raises(ControlError):
        call()
    (path / "foreign").unlink()
    second = call()
    assert second["status"] == "prepared" and len(calls) == 2 and calls[0] == calls[1]
    assert second["verify"]["arguments"] == dict(session_id="ses_abc", capability="app:test/a")
    assert second["cleanup_after_complete"]["expected_head"] == prep.head
    assert len(git(prep.root, "worktree", "list").splitlines()) == 2
    with pytest.raises(ControlError):
        call()


@pytest.mark.parametrize("case", [
    "wrong_project", "wrong_session", "extra_path", "foreign", "readonly", "protected",
    "unbound", "existing_grant", "claim", "dirty", "stale", "no_remote", "revision",
])
def test_refuse_before_creating_any_checkout(prep, case):
    if case == "wrong_project":
        prep.argv[2] = "other:test/a"
    elif case == "wrong_session":
        prep.grant.bound_session_id = "ses_other"
    elif case == "extra_path":
        prep.argv.append("--checkout")
    elif case == "foreign":
        prep.snap["authenticated_principal_id"] = "other"
    elif case == "readonly":
        prep.auth["writable"] = []
    elif case == "protected":
        prep.auth["protected_repositories"] = ["app"]
    elif case == "unbound":
        prep.snap["bindings"] = []
    elif case == "existing_grant":
        prep.auth["scope_grants"] = [{"repository": "app"}]
    elif case == "claim":
        prep.claims["claim"] = {"repository": "app", "scope": {}}
    elif case == "dirty":
        (prep.root / "foreign").touch()
    elif case == "stale":
        git(prep.root, "commit", "--allow-empty", "-m", "unpublished")
        prep.snap["selected_checkouts"]["app"]["head"] = git(prep.root, "rev-parse", "HEAD")
    elif case == "no_remote":
        git(prep.root, "remote", "remove", "origin")
    elif case == "revision":
        prep.auth["revision"] = "malformed"
    with pytest.raises(ControlError):
        prep.prepare()
    assert len(git(prep.root, "worktree", "list").splitlines()) == 1
    assert not list(prep.root.parent.glob("verify-*"))


def test_explicit_local_grammar_rejects_caller_paths_and_cross_project():
    context = NS(selected_session_id="ses_abc")
    params = dict(session_id="ses_abc", capability="app:test/a")
    assert _build_argv("prepare_checkout", params, context, "app") == (
        ["prepare-checkout", "ses_abc", "app:test/a"], True)
    for change in (dict(capability="other:test/a"), dict(session_id="ses_other"), dict(branch="main")):
        with pytest.raises(ValueError):
            _build_argv("prepare_checkout", {**params, **change}, context, "app")
    for invalid in (dict(capability="app:test/a"), dict(**params, checkout_path="elsewhere")):
        assert LocalEnvironmentMCP().invoke("app", "prepare_checkout", invalid)["ok"] is False
