"""Phase V-A tests: exact-effect relational admission, authenticated principals, and structured RPC v2."""

from __future__ import annotations

import json
import socket
import struct
import time
from pathlib import Path

import pytest

from mncs_control_mcp.config import load_config
from mncs_control_mcp.effect_admission import (
    MUTATING_TOOL_EFFECTS,
    STRUCTURED_RPC_PROTOCOL,
)
from mncs_control_mcp.errors import ControlError
from mncs_control_mcp.server import build_server


def _make_isolated_config(tmp_path: Path):
    workspace = tmp_path / "projects"
    (workspace / "alpha").mkdir(parents=True)
    (workspace / "beta").mkdir(parents=True)
    (workspace / "alpha" / "hello.txt").write_text("hello\n", encoding="utf-8")
    (workspace / "beta" / "secret.txt").write_text("beta\n", encoding="utf-8")
    rpc_dir = tmp_path / "rpc"
    rpc_dir.mkdir(mode=0o700)
    cfg_path = tmp_path / "control.toml"
    cfg_path.write_text(
        f"""
[workspace]
root = {str(workspace)!r}
[sandbox]
backend = "none"
require_real_sandbox = false
home = {str(tmp_path / "sandbox-home")!r}
[terminal]
job_state_path = {str(tmp_path / "state" / "jobs.json")!r}
[server]
audit_path = {str(tmp_path / "state" / "audit.jsonl")!r}
[integration]
environment_rpc_socket = {str(rpc_dir / "environment.sock")!r}
environment_state_dir = {str(tmp_path / "env-state")!r}
""",
        encoding="utf-8",
    )
    return load_config(cfg_path), workspace


def _rpc_call(sock_path: Path, payload: dict[str, object]) -> dict[str, object]:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(10.0)
        conn.connect(str(sock_path))
        conn.sendall(struct.pack(">I", len(raw)) + raw)
        hdr = b""
        while len(hdr) < 4:
            chunk = conn.recv(4 - len(hdr))
            if not chunk:
                raise EOFError("short header")
            hdr += chunk
        length = struct.unpack(">I", hdr)[0]
        body = b""
        while len(body) < length:
            chunk = conn.recv(length - len(body))
            if not chunk:
                raise EOFError("short body")
            body += chunk
    return json.loads(body.decode("utf-8"))


def test_zero_unmediated_mutating_tools_and_distinct_principals(tmp_path: Path) -> None:
    pytest.importorskip("mcp.server.fastmcp")
    cfg, _workspace = _make_isolated_config(tmp_path)
    server = build_server(cfg)
    try:
        tools = server._tool_manager.list_tools()
        non_ro = {
            t.name
            for t in tools
            if t.annotations is None or not bool(getattr(t.annotations, "readOnlyHint", False))
        }
        ro = {t.name for t in tools} - non_ro
        assert len(tools) == 108
        assert len(ro) == 63
        assert len(non_ro) == 45
        assert non_ro == set(MUTATING_TOOL_EFFECTS), (
            f"unmediated={sorted(non_ro - set(MUTATING_TOOL_EFFECTS))} "
            f"extra={sorted(set(MUTATING_TOOL_EFFECTS) - non_ro)}"
        )
        assert "journal_context_collect" in non_ro
        assert "journal_context_collect" in MUTATING_TOOL_EFFECTS
        tools_by_name = {t.name: t.fn for t in tools}
        st = tools_by_name["system_status"]()
        assert st["effect_admission"]["unmediated_mutating_tools"] == 0
        assert st["effect_admission"]["mediated_mutating_tools"] == 45

        # Operator root principal != default client principal != distinct client principals
        registry = server._control_principal_registry
        rpc = server._control_environment_rpc
        assert registry.default_client_principal.principal_id.startswith("cli_")
        assert rpc.principal_id.startswith("ctrl_")
        assert registry.default_client_principal.principal_id != rpc.principal_id

        p1 = registry.issue_client_principal(client_id="agent-alpha", session_id="ses_a")
        p2 = registry.issue_client_principal(client_id="agent-beta", session_id="ses_b")
        assert len({rpc.principal_id, p1.principal_id, p2.principal_id}) == 3
    finally:
        server._control_close()


def test_effect_admission_confinement_delegation_and_revocation(tmp_path: Path) -> None:
    pytest.importorskip("mcp.server.fastmcp")
    cfg, workspace = _make_isolated_config(tmp_path)
    server = build_server(cfg)
    try:
        registry = server._control_principal_registry
        gate = server._control_effect_admission
        tools_by_name = {t.name: t.fn for t in server._tool_manager.list_tools()}

        parent = registry.issue_client_principal(
            client_id="campaign-lead",
            session_id="ses_lead",
            allowed_projects=["alpha"],
            allowed_actions=["write", "mutate", "execute"],
            allow_workspace_scope=False,
            allow_network=False,
        )
        # Delegation cannot expand scope, actions, workspace, or network
        with pytest.raises(ControlError) as exc_act:
            registry.delegate_principal(
                parent.principal_id,
                child_client_id="bad-child-1",
                allowed_actions=["write", "delete"],
            )
        assert exc_act.value.code == "DELEGATION_SCOPE_EXPANSION"

        with pytest.raises(ControlError) as exc_proj:
            registry.delegate_principal(
                parent.principal_id,
                child_client_id="bad-child-2",
                allowed_projects=["alpha", "beta"],
            )
        assert exc_proj.value.code == "DELEGATION_SCOPE_EXPANSION"

        with pytest.raises(ControlError) as exc_ws:
            registry.delegate_principal(
                parent.principal_id,
                child_client_id="bad-child-3",
                allow_workspace_scope=True,
            )
        assert exc_ws.value.code == "DELEGATION_SCOPE_EXPANSION"

        with pytest.raises(ControlError) as exc_net:
            registry.delegate_principal(
                parent.principal_id,
                child_client_id="bad-child-4",
                allow_network=True,
            )
        assert exc_net.value.code == "DELEGATION_SCOPE_EXPANSION"

        # Valid narrowed child
        child = registry.delegate_principal(
            parent.principal_id,
            child_client_id="worker-alpha",
            allowed_projects=["alpha"],
            allowed_actions=["write", "mutate", "execute"],
        )

        prev = registry.set_active_principal(child.principal_id)
        try:
            # Allowed write inside alpha
            res_ok = tools_by_name["file_write"](path="alpha/new.txt", content="ok\n")
            assert "error" not in res_ok
            assert (workspace / "alpha" / "new.txt").read_text(encoding="utf-8") == "ok\n"

            # Denied write in unauthorized project beta
            res_beta = tools_by_name["file_write"](path="beta/pwn.txt", content="no\n")
            assert res_beta["error"] == "EFFECT_ADMISSION_DENIED"
            assert not (workspace / "beta" / "pwn.txt").exists()

            # Denied delete in alpha (action confinement)
            res_del = tools_by_name["file_delete"](path="alpha/new.txt")
            assert res_del["error"] == "EFFECT_ADMISSION_DENIED"
            assert (workspace / "alpha" / "new.txt").exists()

            # Denied workspace-scoped terminal_exec (capability confinement, not command-string parsing)
            res_ws = tools_by_name["terminal_exec"](command="echo hi", scope="workspace")
            assert res_ws["error"] == "EFFECT_ADMISSION_DENIED"

            # Denied network-enabled terminal_start
            res_net = tools_by_name["terminal_start"](
                command="echo hi", project="alpha", network=True
            )
            assert res_net["error"] == "EFFECT_ADMISSION_DENIED"

            # Denied git_merge & git_push (action/network confinement)
            res_merge = tools_by_name["git_merge"](repository="alpha", source_branch="feat")
            assert res_merge["error"] == "EFFECT_ADMISSION_DENIED"
            res_push = tools_by_name["git_push"](repository="alpha")
            assert res_push["error"] == "EFFECT_ADMISSION_DENIED"

            # Verify tamper-evident receipt and audit linkage for allowed write
            receipts = gate.recent_receipts()
            assert any(
                r["tool"] == "file_write"
                and r["principal_id"] == child.principal_id
                and r["delegated_from"] == parent.principal_id
                and r["relational_outcome"] == "Proceed"
                for r in receipts
            )
            audit_lines = [
                json.loads(line)
                for line in cfg.audit_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            assert any(
                entry.get("tool") == "file_write"
                and entry.get("success") is True
                and entry.get("principal_id") == child.principal_id
                and str(entry.get("admission_id", "")).startswith("adm_")
                for entry in audit_lines
            )

            # Session continuity: unrelated principal cannot hijack ses_lead
            stranger = registry.issue_client_principal(client_id="stranger")
            with pytest.raises(ControlError) as exc_hijack:
                registry.verify_session_continuity(stranger.principal_id, "ses_lead")
            assert exc_hijack.value.code == "SESSION_CONTINUITY_DENIED"

            # Fenced session rejection
            server._control_environment_rpc._fenced_sessions.add("ses_lead")
            res_fenced = tools_by_name["file_write"](path="alpha/fenced.txt", content="no\n")
            assert res_fenced["error"] == "EFFECT_ADMISSION_DENIED"
            server._control_environment_rpc._fenced_sessions.discard("ses_lead")

            # Transitive revocation: revoking parent revokes child immediately
            registry.revoke_principal(parent.principal_id, reason="operator-revoked")
            res_rev = tools_by_name["file_write"](path="alpha/after_revoke.txt", content="no\n")
            assert res_rev["error"] == "EFFECT_ADMISSION_DENIED"
            assert not (workspace / "alpha" / "after_revoke.txt").exists()
        finally:
            registry.set_active_principal(prev)
    finally:
        server._control_close()


def test_structured_rpc_v2_and_simultaneous_sessions_and_ro_latency(tmp_path: Path) -> None:
    pytest.importorskip("mcp.server.fastmcp")
    cfg, workspace = _make_isolated_config(tmp_path)
    server = build_server(cfg)
    try:
        rpc = server._control_environment_rpc
        tools_by_name = {t.name: t.fn for t in server._tool_manager.list_tools()}

        # Issue two simultaneous project-scoped RPC grants for alpha and beta
        from types import SimpleNamespace

        grant_a = rpc.issue_grant(
            SimpleNamespace(scope="project", project="alpha", host_root=workspace / "alpha")
        )
        grant_b = rpc.issue_grant(
            SimpleNamespace(scope="project", project="beta", host_root=workspace / "beta")
        )
        tok_a = grant_a.token_file.read_text(encoding="ascii").strip()
        tok_b = grant_b.token_file.read_text(encoding="ascii").strip()

        # Structured RPC v2: principal_info shows distinct client principals per grant!
        info_a = _rpc_call(
            rpc.socket_path,
            {
                "protocol": STRUCTURED_RPC_PROTOCOL,
                "grant": tok_a,
                "request_id": "req_v2_info_a",
                "operation": "principal_info",
                "params": {},
            },
        )
        info_b = _rpc_call(
            rpc.socket_path,
            {
                "protocol": STRUCTURED_RPC_PROTOCOL,
                "grant": tok_b,
                "request_id": "req_v2_info_b",
                "operation": "principal_info",
                "params": {},
            },
        )
        assert info_a["ok"] is True and info_b["ok"] is True
        assert info_a["protocol"] == STRUCTURED_RPC_PROTOCOL
        assert info_a["principal_id"] != info_b["principal_id"]
        assert info_a["principal_id"] != rpc.principal_id
        assert info_a["result"]["allowed_projects"] == ["alpha"]
        assert info_b["result"]["allowed_projects"] == ["beta"]

        # Structured RPC v2: status advertises both argv/1 and structured/2
        st = _rpc_call(
            rpc.socket_path,
            {
                "protocol": STRUCTURED_RPC_PROTOCOL,
                "grant": tok_a,
                "request_id": "req_v2_status",
                "operation": "status",
                "params": {},
            },
        )
        assert st["ok"] is True
        assert st["result"]["supported_protocols"] == ["argv/1", "structured/2"]

        # Structured RPC v2: check_effect enforces project confinement cleanly
        ok_eff = _rpc_call(
            rpc.socket_path,
            {
                "protocol": STRUCTURED_RPC_PROTOCOL,
                "grant": tok_a,
                "request_id": "req_v2_eff_ok",
                "operation": "check_effect",
                "params": {"tool": "file_write", "kwargs": {"path": "alpha/ok.txt"}},
            },
        )
        assert ok_eff["ok"] is True
        assert ok_eff["result"]["verdict"] == "allow"
        assert ok_eff["result"]["relational_outcome"] == "Proceed"

        # Replay with same request_id + same params returns cached response
        ok_eff_replay = _rpc_call(
            rpc.socket_path,
            {
                "protocol": STRUCTURED_RPC_PROTOCOL,
                "grant": tok_a,
                "request_id": "req_v2_eff_ok",
                "operation": "check_effect",
                "params": {"tool": "file_write", "kwargs": {"path": "alpha/ok.txt"}},
            },
        )
        assert ok_eff_replay["result"]["admission_id"] == ok_eff["result"]["admission_id"]

        # Cross-project check_effect is denied
        denied_eff = _rpc_call(
            rpc.socket_path,
            {
                "protocol": STRUCTURED_RPC_PROTOCOL,
                "grant": tok_a,
                "request_id": "req_v2_eff_deny",
                "operation": "check_effect",
                "params": {"tool": "file_write", "kwargs": {"path": "beta/nope.txt"}},
            },
        )
        assert denied_eff["ok"] is False
        assert denied_eff["error"]["code"] == "EFFECT_ADMISSION_DENIED"

        # Read-only tools stay fast (< 250 ms) and unencumbered
        t0 = time.monotonic()
        info = tools_by_name["workspace_info"]()
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        assert info.get("exists") is True and info.get("default_scope") == "project"
        assert elapsed_ms < 250.0, f"workspace_info took {elapsed_ms:.1f}ms"
    finally:
        server._control_close()


def test_phase6_hardening_traversal_unrevoke_v2_scope_and_legacy_revocation(tmp_path: Path) -> None:
    pytest.importorskip("mcp.server.fastmcp")
    import builtins
    from types import SimpleNamespace
    from unittest import mock

    cfg, workspace = _make_isolated_config(tmp_path)
    server = build_server(cfg)
    try:
        registry = server._control_principal_registry
        gate = server._control_effect_admission
        rpc = server._control_environment_rpc
        tools_by_name = {t.name: t.fn for t in server._tool_manager.list_tools()}

        p = registry.issue_client_principal(
            client_id="p6-hardened",
            session_id="ses_p6",
            allowed_projects=["alpha"],
            allowed_actions=["write", "mutate", "execute"],
            allow_workspace_scope=False,
            allow_network=False,
        )
        prev = registry.set_active_principal(p.principal_id)
        try:
            # Lexical .. path traversal escaping alpha into beta MUST be denied
            res_trav = tools_by_name["file_write"](path="alpha/../beta/escape.txt", content="no\n")
            assert res_trav["error"] == "EFFECT_ADMISSION_DENIED"
            assert not (workspace / "beta" / "escape.txt").exists()

            # file_move destination outside alpha MUST be denied
            (workspace / "alpha" / "src.txt").write_text("ok\n", encoding="utf-8")
            res_mv = tools_by_name["file_move"](source="alpha/src.txt", destination="beta/moved.txt")
            assert res_mv["error"] == "EFFECT_ADMISSION_DENIED"
            assert not (workspace / "beta" / "moved.txt").exists()

            # fabric_work_status & fabric_work_result default to sync_commons=False (no Commons write!)
            with mock.patch.object(server._control_integrations.fabric, "work_status", return_value={"state": "completed"}):
                with mock.patch.object(server._control_integrations.commons, "transition_work") as tr_mock:
                    tools_by_name["fabric_work_status"](work_id="sha256:abc")
                    assert tr_mock.call_count == 0

            # Fail-closed ImportError: missing mncs_rights_provenance must Decline, never silently Proceed
            real_import = builtins.__import__

            def _deny_rp(name, *args, **kwargs):
                if name.startswith("mncs_rights_provenance"):
                    raise ImportError("simulated missing rp")
                return real_import(name, *args, **kwargs)

            with mock.patch("builtins.__import__", side_effect=_deny_rp):
                with pytest.raises(ControlError) as exc_imp:
                    gate.admit("file_write", call_kwargs={"path": "alpha/imp.txt"})
                assert exc_imp.value.code == "EFFECT_ADMISSION_DENIED"
                details = exc_imp.value.details
                assert details["reason"] == "rights_provider_import_failed"
                assert details["evaluation"] == "not_run"
                assert details["relational_outcome"] == "Decline"
                assert "file_read" in details["next"]
                assert tools_by_name["system_status"]()["effect_admission"]["rights_provider"]["status"] == "unavailable"
                assert not (workspace / "alpha/imp.txt").exists()

            # Revoked parent cannot delegate or be activated
            registry.revoke_principal(p.principal_id, reason="p6-test")
            with pytest.raises(ControlError):
                registry.delegate_principal(p.principal_id, child_client_id="zombie-child")
            with pytest.raises(ControlError):
                registry.set_active_principal(p.principal_id)
        finally:
            registry.set_active_principal(prev)

        # Structured RPC v2: continuation confined to grant project scope
        grant_a = rpc.issue_grant(
            SimpleNamespace(scope="project", project="alpha", host_root=workspace / "alpha")
        )
        tok_a = grant_a.token_file.read_text(encoding="ascii").strip()
        cross_cont = _rpc_call(
            rpc.socket_path,
            {
                "protocol": STRUCTURED_RPC_PROTOCOL,
                "grant": tok_a,
                "request_id": "req_p6_cross_cont",
                "operation": "continuation",
                "params": {"repository": "beta"},
            },
        )
        assert cross_cont["ok"] is False
        assert cross_cont["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"

        # Legacy argv/1 dispatch rejects revoked client principal too
        info_a = _rpc_call(
            rpc.socket_path,
            {
                "protocol": STRUCTURED_RPC_PROTOCOL,
                "grant": tok_a,
                "request_id": "req_p6_info_a",
                "operation": "principal_info",
                "params": {},
            },
        )
        registry.revoke_principal(info_a["principal_id"], reason="p6-legacy-revoke")
        legacy_rev = _rpc_call(
            rpc.socket_path,
            {
                "grant": tok_a,
                "request_id": "req_p6_legacy_rev",
                "argv": ["continuation", "alpha"],
            },
        )
        assert legacy_rev["ok"] is False
        assert legacy_rev["error"]["code"] == "EFFECT_ADMISSION_DENIED"
    finally:
        server._control_close()

