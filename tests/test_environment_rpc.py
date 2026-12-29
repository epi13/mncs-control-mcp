from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

import pytest

from mncs_control_mcp import environment_rpc as environment_rpc_module
from mncs_control_mcp.config import DEFAULT_REPOSITORIES, ControlConfig
from mncs_control_mcp.environment_rpc import (
    MAX_ARGUMENT_BYTES,
    MAX_RESPONSE_BYTES,
    EnvironmentRPCServer,
    _environment_pythonpath,
    _GrantRecord,
)
from mncs_control_mcp.errors import ControlError
from mncs_control_mcp.project_identity import resolve_workspace_project_identity


def test_environment_pythonpath_includes_only_a_present_configured_rights_package(
    tmp_path: Path,
) -> None:
    environment_path = tmp_path / "environment"
    rights_path = tmp_path / "rights"
    package = rights_path / "src" / "mncs_rights_provenance"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")

    value = _environment_pythonpath(environment_path, rights_path)
    assert value == os.pathsep.join((str(environment_path), str(rights_path / "src")))
    assert _environment_pythonpath(environment_path, tmp_path / "missing") == str(environment_path)


def test_post_commit_response_drop_requires_exact_successful_checkpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request_id = "req_post_commit_crash_test"
    request = {"request_id": request_id, "argv": ["checkpoint", "ses_test"]}
    response = {"ok": True, "result": {"exit_code": 0}}
    variable = "MNCS_CONTROL_TEST_DROP_CHECKPOINT_RESPONSE_REQUEST_ID"
    monkeypatch.delenv(variable, raising=False)
    assert not EnvironmentRPCServer._test_drop_checkpoint_response_after_commit(
        request, response,
    )

    monkeypatch.setenv(variable, request_id)
    assert EnvironmentRPCServer._test_drop_checkpoint_response_after_commit(
        request, response,
    )
    assert variable not in os.environ

    monkeypatch.setenv(variable, request_id)
    assert not EnvironmentRPCServer._test_drop_checkpoint_response_after_commit(
        {**request, "request_id": "req_other"}, response,
    )
    assert not EnvironmentRPCServer._test_drop_checkpoint_response_after_commit(
        {**request, "argv": ["inspect", "ses_test"]}, response,
    )
    assert not EnvironmentRPCServer._test_drop_checkpoint_response_after_commit(
        request, {"ok": True, "result": {"exit_code": 1}},
    )


def test_post_commit_service_termination_requires_exact_successful_checkpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request_id = "req_post_commit_terminate_test"
    request = {"request_id": request_id, "argv": ["checkpoint", "ses_test"]}
    response = {"ok": True, "result": {"exit_code": 0}}
    variable = "MNCS_CONTROL_TEST_TERMINATE_CHECKPOINT_SERVICE_REQUEST_ID"
    monkeypatch.delenv(variable, raising=False)
    assert not EnvironmentRPCServer._test_terminate_checkpoint_service_after_commit(
        request, response,
    )

    monkeypatch.setenv(variable, request_id)
    assert EnvironmentRPCServer._test_terminate_checkpoint_service_after_commit(
        request, response,
    )
    assert variable not in os.environ

    monkeypatch.setenv(variable, request_id)
    assert not EnvironmentRPCServer._test_terminate_checkpoint_service_after_commit(
        {**request, "request_id": "req_other"}, response,
    )
    assert not EnvironmentRPCServer._test_terminate_checkpoint_service_after_commit(
        {**request, "argv": ["inspect", "ses_test"]}, response,
    )
    assert not EnvironmentRPCServer._test_terminate_checkpoint_service_after_commit(
        request, {"ok": True, "result": {"exit_code": 1}},
    )


def test_path_options_are_mapped_in_split_and_equals_forms(tmp_path: Path) -> None:
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=tmp_path,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    host_root = tmp_path / "project"
    host_root.mkdir()
    grant = _GrantRecord(
        grant_id="grant-path-test",
        principal_id="principal-test",
        host_root=host_root,
        sandbox_root="/workspace/project",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    split = server._translate_argv(
        ["enter", "--workspace", "/workspace/project/nested"],
        host_root,
        grant,
    )
    equals = server._translate_argv(
        ["enter", "--workspace=/workspace/project/nested"],
        host_root,
        grant,
    )
    assert split == ["enter", "--workspace", str(host_root / "nested")]
    assert equals == ["enter", "--workspace=" + str(host_root / "nested")]


def test_dispatch_records_only_redacted_read_only_operation_outcomes(
    tmp_path: Path,
) -> None:
    recorded: list[dict[str, Any]] = []
    service = SimpleNamespace(
        state_dir=tmp_path / "state",
        record_read_operation_activity=lambda **values: recorded.append(values),
    )
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=tmp_path,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=service,
        policy=object(),
    )
    project = tmp_path / "mncs-control-mcp"
    project.mkdir()
    grant_token = "read-operation-grant-token"
    grant = _GrantRecord(
        grant_id="a" * 32,
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-control-mcp",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    server._grants[hashlib.sha256(grant_token.encode()).hexdigest()] = grant
    response = {
        "ok": True,
        "result": {
            "exit_code": 2,
            "stdout": "private response body",
            "stderr": json.dumps({"diagnostics": {"code": "campaign-state-missing"}}),
        },
    }
    server._dispatch_once = lambda *_args, **_kwargs: response  # type: ignore[method-assign]
    request = {
        "grant": grant_token,
        "request_id": "req_authenticated_read_operation",
        "argv": ["campaign-state", "ses_activity_control", "--evidence-limit", "8"],
        "cwd": "/workspace/mncs-control-mcp",
    }

    result = server.dispatch(request, peer_uid=0)
    replay = server.dispatch(request, peer_uid=0)

    assert result == response
    assert replay == result
    assert len(recorded) == 1
    assert recorded[0]["session_id"] == "ses_activity_control"
    assert recorded[0]["operation"] == "campaign.state"
    assert recorded[0]["outcome_status"] == "failed"
    assert recorded[0]["failure_code"] == "campaign-state-missing"
    assert recorded[0]["control_grant_id"] == "a" * 32
    assert "private response body" not in json.dumps(recorded)
    assert "stderr" not in recorded[0]
    assert EnvironmentRPCServer._read_only_operation_identity(
        ["claims", "ses_activity_control", "--acquire", "mncs-control-mcp"],
    ) is None
    assert EnvironmentRPCServer._read_only_operation_identity(
        ["invoke", "ses_activity_control", "mncs-compiler:build"],
    ) is None
    assert EnvironmentRPCServer._read_only_operation_identity(
        ["health", "ses_activity_control", "--live"],
    ) is None

    server._dispatch_once = lambda *_args, **_kwargs: {
        "ok": False,
        "error": {
            "code": "ENVIRONMENT_AUTHORITY_DENIED",
            "message": "private denial details",
        },
    }  # type: ignore[method-assign]
    denied = server.dispatch({
        **request,
        "request_id": "req_denied_read_operation",
    }, peer_uid=0)
    assert denied["ok"] is False
    assert len(recorded) == 2
    assert recorded[1]["session_id"] == "ses_activity_control"
    assert recorded[1]["operation"] == "campaign.state"
    assert recorded[1]["outcome_status"] == "failed"
    assert recorded[1]["exit_code"] is None
    assert recorded[1]["failure_code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert "private denial details" not in json.dumps(recorded)

    context = {
        "schema_version": "mncs.environment.entry-context/1",
        "capabilities": {
            "available": [{
                "binding_id": "cap_" + "a" * 64,
                "capability": "mncs-test:run",
                "provider": "mncs-test",
                "contract_revision": "r1",
            }],
            "available_count": 1,
            "unavailable_count": 2,
            "unknown_count": 3,
            "truncated": False,
        },
    }
    context_response = {
        "ok": True,
        "result": {"exit_code": 0, "stdout": json.dumps(context), "stderr": ""},
    }
    server._dispatch_once = lambda *_args, **_kwargs: context_response  # type: ignore[method-assign]
    context_request = {
        **request,
        "request_id": "req_context_response_summary",
        "argv": ["context", "ses_activity_control"],
    }
    context_result = server.dispatch(context_request, peer_uid=0)

    assert context_result == context_response
    assert len(recorded) == 3
    context_record = recorded[2]
    summary = context_record["context_response_summary"]
    assert context_record["operation"] == "session.context"
    assert summary["capture_status"] == "captured"
    assert summary["available_count"] == 1
    assert summary["listed_available_count"] == 1
    assert summary["identity_digest_status"] == "complete"
    assert summary["schema_version"] == (
        "mncs.environment.context-response-summary/2"
    )
    assert summary["available_binding_ids"] == ["cap_" + "a" * 64]
    assert summary["binding_ids_status"] == "complete"
    assert "mncs-test:run" not in json.dumps(context_record)
    assert json.dumps(context["capabilities"]) not in json.dumps(context_record)

    missing_binding_id = json.loads(json.dumps(context))
    missing_binding_id["capabilities"]["available"][0].pop("binding_id")
    partial_binding_capture = server._context_response_summary(
        {"stdout": json.dumps(missing_binding_id)}, succeeded=True,
    )
    assert partial_binding_capture["capture_status"] == "captured"
    assert partial_binding_capture["identity_digest_status"] == "complete"
    assert partial_binding_capture["available_binding_ids"] == []
    assert partial_binding_capture["binding_ids_status"] == "partial"


def test_claim_worktree_path_can_name_an_exact_checkout_in_the_workspace(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    environment = workspace / "mncs-environment"
    compiler = workspace / "mncs-compiler"
    for root in (environment, compiler):
        (root / ".git").mkdir(parents=True)
    provider = (
        compiler / ".worktrees" / "native-application" / "mncs-forge"
    )
    provider.mkdir(parents=True)
    (provider / ".git").write_text(
        "gitdir: ../../../../mncs-compiler/.git/worktrees/native-application-mncs-forge\n"
    )

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="cross-project-claim-path",
        principal_id="principal-test",
        host_root=environment,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    translated = server._translate_argv(
        [
            "claims", "ses_cross_project_path",
            "--acquire", "mncs-forge",
            "--worktree", "/workspace/mncs-compiler/.worktrees/native-application/mncs-forge",
            "--branch", "main",
        ],
        environment,
        grant,
    )
    assert translated == [
        "claims", "ses_cross_project_path",
        "--acquire", "mncs-forge",
        "--worktree", str(provider),
        "--branch", "main",
    ]

    # Campaign worktrees can be registered outside the repository's immediate
    # directory while remaining inside the authorized workspace. The owner
    # verifies registration and repository identity after this path mapping.
    atlas = workspace / "mncs-atlas"
    (atlas / ".git").mkdir(parents=True)
    campaign_checkout = (
        workspace / ".campaign-20260927-agent-native" / "mncs-atlas"
    )
    campaign_checkout.mkdir(parents=True)
    (campaign_checkout / ".git").write_text(
        "gitdir: ../mncs-atlas/.git/worktrees/agent-native\n"
    )
    campaign_translated = server._translate_argv(
        [
            "claims", "ses_cross_project_path",
            "--acquire", "mncs-atlas",
            "--worktree",
            "/workspace/.campaign-20260927-agent-native/mncs-atlas",
            "--branch", "campaign/agent-native-20260927-atlas",
        ],
        environment,
        grant,
    )
    assert campaign_translated == [
        "claims", "ses_cross_project_path",
        "--acquire", "mncs-atlas",
        "--worktree", str(campaign_checkout),
        "--branch", "campaign/agent-native-20260927-atlas",
    ]

    unmarked = workspace / ".campaign-unregistered" / "mncs-atlas"
    unmarked.mkdir(parents=True)
    with pytest.raises(ControlError) as not_checkout:
        server._translate_argv(
            [
                "claims", "ses_cross_project_path",
                "--acquire", "mncs-atlas",
                "--worktree", "/workspace/.campaign-unregistered/mncs-atlas",
            ],
            environment,
            grant,
        )
    assert not_checkout.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"

    symlink_marker = workspace / ".campaign-invalid-marker" / "mncs-atlas"
    symlink_marker.mkdir(parents=True)
    (symlink_marker / ".git").symlink_to(atlas / ".git", target_is_directory=True)
    with pytest.raises(ControlError) as invalid_marker:
        server._translate_argv(
            [
                "claims", "ses_cross_project_path",
                "--acquire", "mncs-atlas",
                "--worktree", "/workspace/.campaign-invalid-marker/mncs-atlas",
            ],
            environment,
            grant,
        )
    assert invalid_marker.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"

    outside = tmp_path / "outside-worktree"
    outside.mkdir()
    (compiler / "escape").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ControlError) as symlink:
        server._translate_argv(
            [
                "claims", "ses_cross_project_path",
                "--acquire", "mncs-forge",
                "--worktree", "/workspace/mncs-compiler/escape",
            ],
            environment,
            grant,
        )
    assert symlink.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"

    with pytest.raises(ControlError) as external:
        server._translate_argv(
            [
                "claims", "ses_cross_project_path",
                "--acquire", "mncs-forge",
                "--worktree", str(outside),
            ],
            environment,
            grant,
        )
    assert external.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"

    with pytest.raises(ControlError) as traversal:
        server._translate_argv(
            [
                "claims", "ses_cross_project_path",
                "--acquire", "mncs-forge",
                "--worktree", "/workspace/mncs-compiler/../outside-worktree",
            ],
            environment,
            grant,
        )
    assert traversal.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"


def test_scope_grant_rpc_requires_exact_campaign_approval_and_selected_project_grant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    environment = workspace / "mncs-environment"
    target = workspace / "mncs-control-mcp"
    language = workspace / "mncs-language"
    compiler = workspace / "mncs-compiler"
    for checkout in (environment, target, language, compiler):
        (checkout / ".git").mkdir(parents=True)
    approval = "user-approval:campaign-scope-test"
    language_approval = "user-approval:language-scope-test"
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
            environment_scope_grants={
                "cmp_scope_test": {
                    "mncs-control-mcp": approval,
                    "mncs-language": language_approval,
                },
            },
        ),
        environment_service=SimpleNamespace(
            state_dir=tmp_path / "state", environment_path=tmp_path / "environment-source",
        ),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="scope-grant-test",
        principal_id="principal-test",
        host_root=environment,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_scope_test",
    )
    args = [
        "scope-grant", "ses_scope_test",
        "--campaign-id", "cmp_scope_test",
        "--repository", "mncs-control-mcp",
        "--expected-authority-revision", "a" * 64,
        "--approval-reference", approval,
    ]

    assert server._translate_argv(args, environment, grant) == args
    trailing_session_args = [
        "scope-grant",
        "--campaign-id", "cmp_scope_test",
        "--repository", "mncs-control-mcp",
        "--expected-authority-revision", "a" * 64,
        "--approval-reference", approval,
        "ses_scope_test",
    ]
    assert server._translate_argv(
        trailing_session_args, environment, grant,
    ) == trailing_session_args
    no_token_args = args[:-2]
    assert server._translate_argv(no_token_args, environment, grant) == [
        *no_token_args, "--approval-reference", approval,
    ]
    for changed in (
        args[:-1] + ["user-approval:other"],
        args[:3] + ["cmp_other"] + args[4:],
        args[:5] + ["mncs-unapproved"] + args[6:],
    ):
        with pytest.raises(ControlError) as raised:
            server._translate_argv(changed, environment, grant)
        assert raised.value.code == "ENVIRONMENT_AUTHORITY_DENIED"

    # A denied expansion is not a campaign-wide authority denial. The caller
    # can request an independent, normally authorized target-project intent.
    independent = args[:5] + ["mncs-compiler"] + args[6:-2]
    with pytest.raises(ControlError) as denied_expansion:
        server._translate_argv(independent, environment, grant)
    assert denied_expansion.value.code == "ENVIRONMENT_AUTHORITY_DENIED"
    assert denied_expansion.value.details["next_operation"] == {
        "operation": "enter", "project": "mncs-compiler",
        "arguments": {"campaign_id": "cmp_scope_test"},
    }

    authorized_sessions: list[str] = []
    monkeypatch.setattr(server, "_grant", lambda _request, _peer: grant)
    monkeypatch.setattr(
        server, "_authorize_session", lambda session_id, _principal:
        authorized_sessions.append(session_id),
    )
    monkeypatch.setattr(
        environment_rpc_module.subprocess, "run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0, stdout="{}\n", stderr="",
        ),
    )
    response = server._dispatch_once(
        {
            "cwd": "/workspace/mncs-environment",
            "argv": args,
            "request_id": "req_scope_grant_dispatch_test",
        },
        peer_uid=grant.uid,
    )
    assert response["ok"] is True
    assert authorized_sessions == ["ses_scope_test"]

    unselected_grant = _GrantRecord(
        **{**grant.__dict__, "bound_session_id": "ses_other"},
    )
    monkeypatch.setattr(server, "_grant", lambda _request, _peer: unselected_grant)
    with pytest.raises(ControlError) as raised:
        server._dispatch_once(
            {
                "cwd": "/workspace/mncs-environment",
                "argv": args,
                "request_id": "req_scope_grant_unselected_session_test",
            },
            peer_uid=grant.uid,
        )
    assert raised.value.code == "ENVIRONMENT_AUTHORITY_DENIED"

    language_grant = _GrantRecord(
        **{
            **grant.__dict__,
            "host_root": language,
            "sandbox_root": "/workspace/mncs-language",
        },
    )
    language_args = [
        "scope-grant", "ses_scope_test",
        "--campaign-id", "cmp_scope_test",
        "--repository", "mncs-language",
        "--expected-authority-revision", "b" * 64,
        "--approval-reference", language_approval,
    ]
    assert server._translate_argv(language_args, language, language_grant) == language_args
    compiler_grant = _GrantRecord(
        **{
            **grant.__dict__,
            "host_root": compiler,
            "sandbox_root": "/workspace/mncs-compiler",
        },
    )
    assert server._translate_argv(language_args, compiler, compiler_grant) == language_args

    workspace_grant = _GrantRecord(
        **{**grant.__dict__, "scope": "workspace", "host_root": workspace},
    )
    with pytest.raises(ControlError) as raised:
        server._translate_argv(args, environment, workspace_grant)
    assert raised.value.code == "ENVIRONMENT_AUTHORITY_DENIED"

    linked_target = workspace / "mncs-other-control"
    linked_target.symlink_to(target, target_is_directory=True)
    server.config.environment_scope_grants["cmp_scope_test"] = {
        "mncs-other-control": approval,
    }
    linked_args = args[:5] + ["mncs-other-control"] + args[6:]
    with pytest.raises(ControlError) as raised:
        server._translate_argv(linked_args, environment, grant)
    assert raised.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"


def test_scope_grant_resolves_configured_alias_for_caller_and_target(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    caller = workspace / "mncs-environment"
    project = workspace / "machine-native-complexity-development-specification"
    metadata = project / ".mncs"
    caller.mkdir(parents=True)
    (caller / ".git").mkdir()
    metadata.mkdir(parents=True)
    (project / ".git").mkdir()
    (metadata / "project.json").write_text(
        json.dumps({"repository": "mncds"}), encoding="utf-8",
    )
    approval = "user-approval:mncds-alias-scope-test"
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            repositories={
                "mncds": "machine-native-complexity-development-specification",
            },
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
            environment_scope_grants={
                "cmp_mncds_alias_scope_test": {"mncds": approval},
            },
        ),
        environment_service=SimpleNamespace(
            state_dir=tmp_path / "state",
            environment_path=tmp_path / "environment-source",
        ),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="mncds-alias-project-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncds",
        scope="project",
        uid=os.getuid(),
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_mncds_alias_scope_test",
    )
    args = [
        "scope-grant", "ses_mncds_alias_scope_test",
        "--campaign-id", "cmp_mncds_alias_scope_test",
        "--repository", "mncds",
        "--expected-authority-revision", "a" * 64,
        "--approval-reference", approval,
    ]

    assert server._translate_argv(args, project, grant) == args

    cross_project_grant = _GrantRecord(
        **{
            **grant.__dict__,
            "host_root": caller,
            "sandbox_root": "/workspace/mncs-environment",
        },
    )
    assert server._translate_argv(args, caller, cross_project_grant) == args


def test_scope_grant_binds_existing_project_checkout_without_second_approval(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    environment = workspace / "mncs-environment"
    linked = environment / ".worktrees" / "feature" / "mncs-environment"
    environment.mkdir(parents=True)
    (environment / ".git").mkdir()
    linked.mkdir(parents=True)
    checkout_facts = {
        "repository": "mncs-environment",
        "path": str(linked.resolve()),
        "workspace_root": str(workspace.resolve()),
        "repository_root": str(environment.resolve()),
        "git_common_directory": str((environment / ".git").resolve()),
        "git_common_directory_identity": "git-common-environment",
        "checkout_identity": "checkout-environment-feature",
        "observed_path": "mncs-environment/.worktrees/feature/mncs-environment",
        "branch": "campaign/feature",
        "head": "a" * 40,
    }
    verify = mock.Mock(return_value=checkout_facts)
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(
            state_dir=tmp_path / "state",
            _pkg=lambda: SimpleNamespace(
                workspace=SimpleNamespace(verify_registered_checkout=verify),
            ),
        ),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="same-project-checkout-selection",
        principal_id="principal-test",
        host_root=environment,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=os.getuid(),
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_scope_test",
    )
    args = [
        "scope-grant", "ses_scope_test",
        "--campaign-id", "cmp_scope_test",
        "--repository", "mncs-environment",
        "--expected-authority-revision", "b" * 64,
        "--checkout", ".worktrees/feature/mncs-environment",
    ]

    translated = server._translate_argv(args, environment, grant)

    assert translated[-1] == "--campaign-writable-checkout"
    assert translated[-5:-3] == [
        "--approval-reference",
        "campaign-writable-checkout:cmp_scope_test:mncs-environment:ses_scope_test",
    ]
    assert translated[-3] == "--owner-authorized-checkout-json"
    assert json.loads(translated[-2]) == checkout_facts

    checkout_binding_reference = (
        "campaign-writable-checkout:cmp_scope_test:"
        "mncs-environment:ses_scope_test"
    )
    explicit_binding_args = [
        *args[:-2],
        "--approval-reference", checkout_binding_reference,
        "--checkout", args[-1],
    ]
    assert server._translate_argv(explicit_binding_args, environment, grant) == translated

    for invalid_reference in (
        "user-authorization:unconfigured",
        checkout_binding_reference.replace("ses_scope_test", "ses_other"),
    ):
        invalid_binding_args = [
            *args[:-2],
            "--approval-reference", invalid_reference,
            "--checkout", args[-1],
        ]
        with pytest.raises(ControlError) as denied:
            server._translate_argv(invalid_binding_args, environment, grant)
        assert denied.value.code == "ENVIRONMENT_AUTHORITY_DENIED"

    other_repo_args = [
        "scope-grant", "ses_scope_test",
        "--campaign-id", "cmp_scope_test",
        "--repository", "mncs-control-mcp",
        "--expected-authority-revision", "b" * 64,
        "--workspace-checkout", "mncs-control-mcp/.worktrees/feature",
    ]
    with pytest.raises(ControlError) as unauthorized:
        server._translate_argv(other_repo_args, environment, grant)
    assert unauthorized.value.code == "ENVIRONMENT_AUTHORITY_DENIED"


def test_environment_cli_uses_verified_source_not_callers_stale_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = tmp_path / "mncs-environment"
    selected_source = tmp_path / "selected-environment-main"
    stale_package = project / "mncs_env"
    selected_package = selected_source / "mncs_env"
    stale_package.mkdir(parents=True)
    selected_package.mkdir(parents=True)
    (stale_package / "__init__.py").write_text("", encoding="utf-8")
    (selected_package / "__init__.py").write_text("", encoding="utf-8")
    (stale_package / "cli.py").write_text(
        "def main():\n    print('stale-project-package')\n    return 0\n",
        encoding="utf-8",
    )
    (selected_package / "cli.py").write_text(
        "def main():\n    print(__file__)\n    return 0\n",
        encoding="utf-8",
    )
    project.mkdir(exist_ok=True)
    grant = _GrantRecord(
        grant_id="environment-source-precedence",
        principal_id="principal-test",
        host_root=project,
        sandbox_root=str(project),
        scope="project",
        uid=os.getuid(),
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_source_precedence",
    )
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=tmp_path,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(
            state_dir=tmp_path / "state",
            environment_path=selected_source,
        ),
        policy=object(),
    )
    monkeypatch.setattr(server, "_grant", lambda _request, _peer: grant)
    monkeypatch.setattr(server, "_authorize_session", lambda *_args: None)

    response = server._dispatch_once(
        {
            "cwd": str(project),
            "argv": ["inspect", "ses_source_precedence"],
            "request_id": "req_environment_source_precedence",
        },
        peer_uid=grant.uid,
    )

    assert response["ok"] is True
    stdout = response["result"]["stdout"]
    assert str(selected_package / "cli.py") in stdout
    assert "stale-project-package" not in stdout


def test_scope_grant_forwards_only_control_verified_registered_worktree(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    compiler = workspace / "mncs-compiler"
    environment = workspace / "mncs-environment"
    nested = environment / ".worktrees" / "compiler-scope" / "mncs-environment"
    compiler.mkdir(parents=True)
    nested.mkdir(parents=True)
    (compiler / ".git").mkdir()
    (environment / ".git").mkdir()
    approval = "user-approval:compiler-environment-scope"
    checkout_facts = {
        "repository": "mncs-environment",
        "path": str(nested.resolve()),
        "workspace_root": str(workspace.resolve()),
        "repository_root": str(environment.resolve()),
        "git_common_directory": str((environment / ".git").resolve()),
        "git_common_directory_identity": "git-common-environment",
        "checkout_identity": "checkout-environment-campaign",
        "observed_path": "mncs-environment/.worktrees/compiler-scope/mncs-environment",
        "branch": "campaign/compiler-scope",
        "head": "a" * 40,
    }
    verify = mock.Mock(return_value=checkout_facts)
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
            environment_scope_grants={
                "cmp_scope_test": {"mncs-environment": approval},
            },
        ),
        environment_service=SimpleNamespace(
            state_dir=tmp_path / "state",
            _pkg=lambda: SimpleNamespace(
                workspace=SimpleNamespace(verify_registered_checkout=verify),
            ),
        ),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="scope-grant-nested-checkout",
        principal_id="principal-test",
        host_root=compiler,
        sandbox_root="/workspace/mncs-compiler",
        scope="project",
        uid=os.getuid(),
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_scope_test",
    )
    args = [
        "scope-grant", "ses_scope_test",
        "--campaign-id", "cmp_scope_test",
        "--repository", "mncs-environment",
        "--expected-authority-revision", "b" * 64,
        "--approval-reference", approval,
        "--checkout", ".worktrees/compiler-scope/mncs-environment",
    ]

    translated = server._translate_argv(args, compiler, grant)

    verify.assert_called_once_with(
        nested.resolve(), repository="mncs-environment",
        workspace_root=workspace.resolve(), expected_repository_root=environment.resolve(),
    )
    assert translated[:len(args) - 2] == args[:-2]
    assert "--checkout" not in translated
    assert translated[-2] == "--owner-authorized-checkout-json"
    assert json.loads(translated[-1]) == checkout_facts

    verify.reset_mock()
    legacy_selector = json.dumps({
        "path": "/workspace/mncs-environment/.worktrees/compiler-scope/mncs-environment",
        "repository_root": "/workspace/mncs-environment",
    })
    legacy_args = args[:-2] + [
        "--owner-authorized-checkout-json", legacy_selector,
    ]
    legacy_translated = server._translate_argv(legacy_args, compiler, grant)
    verify.assert_called_once_with(
        nested.resolve(), repository="mncs-environment",
        workspace_root=workspace.resolve(), expected_repository_root=environment.resolve(),
    )
    assert "--owner-authorized-checkout-json" in legacy_translated
    assert json.loads(legacy_translated[-1]) == checkout_facts

    invalid_legacy_args = args[:-2] + [
        "--owner-authorized-checkout-json",
        json.dumps({
            "path": "/workspace/mncs-compiler/unregistered/mncs-environment",
            "repository_root": "/workspace/mncs-forge",
        }),
    ]
    with pytest.raises(ControlError) as invalid_owner_selector:
        server._translate_argv(invalid_legacy_args, compiler, grant)
    assert invalid_owner_selector.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"

    with pytest.raises(ControlError) as raised:
        server._translate_argv(
            args[:-2] + ["--checkout", "../mncs-compiler"], compiler, grant,
        )
    assert raised.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"


def test_scope_grant_accepts_exact_workspace_relative_registered_worktree(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    compiler = workspace / "mncs-compiler"
    environment = workspace / "mncs-environment"
    vm_root = workspace / "mncs-vm"
    nested = (
        compiler / ".worktrees" / "native-app-readiness" / "mncs-vm"
    )
    for path in (compiler, environment, vm_root, nested):
        path.mkdir(parents=True, exist_ok=True)
    for root in (compiler, environment, vm_root):
        (root / ".git").mkdir(exist_ok=True)
    approval = "user-approval:compiler-vm-workspace-scope"
    checkout_facts = {
        "repository": "mncs-vm",
        "path": str(nested.resolve()),
        "workspace_root": str(workspace.resolve()),
        "repository_root": str(vm_root.resolve()),
        "git_common_directory": str((vm_root / ".git").resolve()),
        "git_common_directory_identity": "git-common-vm",
        "checkout_identity": "checkout-vm-campaign",
        "observed_path": (
            "mncs-compiler/.worktrees/native-app-readiness/mncs-vm"
        ),
        "branch": "campaign/native-app-vm",
        "head": "b" * 40,
    }
    verify = mock.Mock(return_value=checkout_facts)
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
            environment_scope_grants={
                "cmp_scope_test": {"mncs-vm": approval},
            },
        ),
        environment_service=SimpleNamespace(
            state_dir=tmp_path / "state",
            _pkg=lambda: SimpleNamespace(
                workspace=SimpleNamespace(verify_registered_checkout=verify),
            ),
        ),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="scope-grant-workspace-checkout",
        principal_id="principal-test",
        host_root=environment,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=os.getuid(),
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_scope_test",
    )
    args = [
        "scope-grant", "ses_scope_test",
        "--campaign-id", "cmp_scope_test",
        "--repository", "mncs-vm",
        "--expected-authority-revision", "c" * 64,
        "--approval-reference", approval,
        "--workspace-checkout",
        "mncs-compiler/.worktrees/native-app-readiness/mncs-vm",
    ]

    translated = server._translate_argv(args, environment, grant)

    verify.assert_called_once_with(
        nested.resolve(), repository="mncs-vm",
        workspace_root=workspace.resolve(), expected_repository_root=vm_root.resolve(),
    )
    assert "--workspace-checkout" not in translated
    assert translated[:len(args) - 2] == args[:-2]
    assert translated[-2] == "--owner-authorized-checkout-json"
    assert json.loads(translated[-1]) == checkout_facts


def test_client_parent_paths_are_allowed_only_within_the_project_grant(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    environment = workspace / "mncs-environment"
    campaign_root = environment / ".worktrees" / "native-app-readiness"
    nested_checkout = campaign_root / "mncs-environment"
    nested_checkout.mkdir(parents=True)
    workspace.mkdir(exist_ok=True)
    definition = campaign_root / "environment.json"
    definition.write_text("{}", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (campaign_root / "escape").symlink_to(outside, target_is_directory=True)

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="safe-relative-path-grant",
        principal_id="principal-test",
        host_root=environment,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=os.getuid(),
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    assert server._map_client_path(
        "../environment.json", grant, nested_checkout,
    ) == definition.resolve()
    assert server._map_client_path(
        "..", grant, nested_checkout,
    ) == campaign_root.resolve()

    with pytest.raises(ControlError) as escape:
        server._map_client_path(
            "../../../../outside", grant, nested_checkout,
        )
    assert escape.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"

    with pytest.raises(ControlError) as symlink_escape:
        server._map_client_path(
            "../escape", grant, nested_checkout,
        )
    assert symlink_escape.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"


def test_host_worktree_paths_map_through_the_project_sandbox_without_widening(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    environment = workspace / "mncs-environment"
    compiler = workspace / "mncs-compiler"
    environment_checkout = environment / ".worktrees" / "environment-feature"
    compiler_checkout = compiler / ".worktrees" / "compiler-feature"
    outside = tmp_path / "outside"
    for path in (environment_checkout, compiler_checkout, outside):
        path.mkdir(parents=True)
    for path in (environment_checkout, compiler_checkout):
        (path / ".git").write_text("gitdir: ../../.git/worktrees/checkout\n")
    (environment / ".git").mkdir(parents=True)
    (compiler / ".git").mkdir(parents=True)
    symlink_checkout = environment / ".worktrees" / "checkout-alias"
    symlink_checkout.symlink_to(environment_checkout, target_is_directory=True)

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="host-worktree-path-grant",
        principal_id="principal-test",
        host_root=environment,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=os.getuid(),
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    assert server._map_client_path(
        str(environment_checkout), grant, environment,
        allow_workspace_worktree=True,
    ) == environment_checkout.resolve()
    assert server._map_client_path(
        str(compiler_checkout), grant, environment,
        allow_workspace_worktree=True,
    ) == compiler_checkout.resolve()

    with pytest.raises(ControlError) as symlink:
        server._map_client_path(
            str(symlink_checkout), grant, environment,
            allow_workspace_worktree=True,
        )
    assert symlink.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"

    with pytest.raises(ControlError) as outside_workspace:
        server._map_client_path(
            str(outside), grant, environment,
            allow_workspace_worktree=True,
        )
    assert outside_workspace.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"

    with pytest.raises(ControlError) as without_worktree_authority:
        server._map_client_path(
            str(environment_checkout), grant, environment,
        )
    assert without_worktree_authority.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"


def test_workspace_relative_scope_checkout_rejects_escape_and_unregistered_path(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    environment = workspace / "mncs-environment"
    vm_root = workspace / "mncs-vm"
    compiler = workspace / "mncs-compiler"
    lookalike = compiler / "unregistered" / "mncs-vm"
    for path in (environment, vm_root, lookalike):
        path.mkdir(parents=True, exist_ok=True)
    for root in (environment, vm_root, compiler):
        (root / ".git").mkdir(exist_ok=True)
    approval = "user-approval:compiler-vm-workspace-scope"
    verify = mock.Mock(side_effect=ValueError("not a registered worktree"))
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
            environment_scope_grants={"cmp_scope_test": {"mncs-vm": approval}},
        ),
        environment_service=SimpleNamespace(
            state_dir=tmp_path / "state",
            _pkg=lambda: SimpleNamespace(
                workspace=SimpleNamespace(verify_registered_checkout=verify),
            ),
        ),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="scope-grant-workspace-checkout-negative",
        principal_id="principal-test",
        host_root=environment,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=os.getuid(),
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_scope_test",
    )
    base_args = [
        "scope-grant", "ses_scope_test",
        "--campaign-id", "cmp_scope_test",
        "--repository", "mncs-vm",
        "--expected-authority-revision", "c" * 64,
        "--approval-reference", approval,
    ]

    with pytest.raises(ControlError) as traversal:
        server._translate_argv(
            [*base_args, "--workspace-checkout", "../mncs-vm"],
            environment, grant,
        )
    assert traversal.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"
    verify.assert_not_called()

    with pytest.raises(ControlError) as duplicate_selectors:
        server._translate_argv(
            [*base_args, "--checkout", ".worktrees/vm",
             "--workspace-checkout", "mncs-compiler/unregistered/mncs-vm"],
            environment, grant,
        )
    assert duplicate_selectors.value.code == "ENVIRONMENT_RPC_INVALID_REQUEST"
    verify.assert_not_called()

    with pytest.raises(ControlError) as unregistered:
        server._translate_argv(
            [*base_args, "--workspace-checkout",
             "mncs-compiler/unregistered/mncs-vm"],
            environment, grant,
        )
    assert unregistered.value.code == "ENVIRONMENT_WORKSPACE_UNKNOWN"
    verify.assert_called_once_with(
        lookalike.resolve(), repository="mncs-vm",
        workspace_root=workspace.resolve(), expected_repository_root=vm_root.resolve(),
    )

    escape_link = compiler / "escape"
    escape_link.symlink_to(vm_root, target_is_directory=True)
    with pytest.raises(ControlError) as symlink:
        server._translate_argv(
            [*base_args, "--workspace-checkout", "mncs-compiler/escape"],
            environment, grant,
        )
    assert symlink.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"
    verify.assert_called_once()


@pytest.mark.parametrize("claim_id", [
    "claim:mncs-compiler",
    "claim:mncs-compiler:paths:012345abcdef",
    "claim:mncs-compiler:worktree:abcdef012345",
    "claim:mncs-compiler:project:012345abcdef",
])
def test_claim_recovery_rpc_requires_exact_owner_approval_generation_and_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    claim_id: str,
) -> None:
    workspace = tmp_path / "projects"
    environment = workspace / "mncs-environment"
    environment.mkdir(parents=True)
    approval = "user-approval:compiler-claim-recovery"
    approved = {
        "repository": "mncs-compiler",
        "claim_version": 63,
        "owner_session_id": "ses_old_compiler",
        "owner_consumer_id": "luna-compiler-self-consumption-admission-20261009",
        "requester_session_id": "ses_new_campaign",
        "approval_reference": approval,
    }

    class Store:
        def load_snapshot(self, _session_id: str) -> dict:
            return {
                "authenticated_principal_id": "principal-test",
                "campaign": {"identity": "cmp_mncs_continuity_20261010"},
            }

        def close(self) -> None:
            pass

    service = SimpleNamespace(
        state_dir=tmp_path / "state",
        environment_path=tmp_path / "environment-source",
        _pkg=lambda: object(),
        _store=lambda _pkg: Store(),
    )
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
            environment_claim_recovery_grants={
                "cmp_mncs_continuity_20261010": {
                    claim_id: approved,
                },
            },
        ),
        environment_service=service,
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="claim-recovery-test",
        principal_id="principal-test",
        host_root=environment,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_new_campaign",
    )
    args = [
        "claim-recover", "ses_new_campaign",
        "--campaign-id", "cmp_mncs_continuity_20261010",
        "--claim-id", claim_id,
        "--repository", "mncs-compiler",
        "--owner-session-id", "ses_old_compiler",
        "--expected-version", "63",
        "--approval-reference", approval,
        "--reason", "operator-approved recovery after host reboot",
    ]
    authorized_sessions: list[str] = []
    monkeypatch.setattr(
        server, "_authorize_session",
        lambda session_id, _principal: authorized_sessions.append(session_id),
    )

    result = server._authorize_claim_recovery_argv(args, environment, grant)

    assert result["claim_id"] == claim_id
    assert result["expected_version"] == 63
    assert result["owner_consumer_id"] == approved["owner_consumer_id"]
    assert authorized_sessions == ["ses_new_campaign"]
    trailing_session_args = [
        "claim-recover",
        "--campaign-id", "cmp_mncs_continuity_20261010",
        "--claim-id", claim_id,
        "--repository", "mncs-compiler",
        "--owner-session-id", "ses_old_compiler",
        "--expected-version", "63",
        "--approval-reference", approval,
        "--reason", "operator-approved recovery after host reboot",
        "ses_new_campaign",
    ]
    trailing_result = server._authorize_claim_recovery_argv(
        trailing_session_args, environment, grant,
    )
    assert trailing_result["session_id"] == "ses_new_campaign"
    assert authorized_sessions == ["ses_new_campaign", "ses_new_campaign"]
    malformed_claim = list(args)
    malformed_claim[malformed_claim.index("--claim-id") + 1] = (
        "claim:mncs-compiler:paths:not-a-digest"
    )
    with pytest.raises(ControlError) as invalid_claim:
        server._authorize_claim_recovery_argv(malformed_claim, environment, grant)
    assert invalid_claim.value.code == "ENVIRONMENT_RPC_INVALID_REQUEST"
    for changed in (
        args[:11] + ["64"] + args[12:],
        args[:-3] + ["user-approval:other", "--reason", "operator-approved recovery"],
    ):
        with pytest.raises(ControlError) as raised:
            server._authorize_claim_recovery_argv(changed, environment, grant)
        assert raised.value.code == "ENVIRONMENT_AUTHORITY_DENIED"
    wrong_session = _GrantRecord(
        **{**grant.__dict__, "bound_session_id": "ses_other"},
    )
    with pytest.raises(ControlError) as raised:
        server._authorize_claim_recovery_argv(args, environment, wrong_session)
    assert raised.value.code == "ENVIRONMENT_AUTHORITY_DENIED"


def test_claim_recovery_liveness_correlates_jobs_and_excludes_only_current_grant() -> None:
    from mncs_control_mcp.processes import ProcessManager

    manager = ProcessManager.__new__(ProcessManager)
    manager._lock = threading.RLock()
    manager._claim_recovery_repositories = set()
    manager._jobs = {
        "old-session": SimpleNamespace(
            job_id="old-session", status="running", command="python task.py", cwd="/workspace/other",
            scope="project", project="mncs-language", kind="terminal",
            process=SimpleNamespace(pid=101),
        ),
        "repository": SimpleNamespace(
            job_id="repository", status="queued", command="python build.py", cwd="/workspace/compiler",
            scope="project", project="mncs-compiler", kind="terminal",
            process=None,
        ),
        "current-recovery": SimpleNamespace(
            job_id="current-recovery", status="running", command="mncs-env claim-recover", cwd="/workspace/environment",
            scope="project", project="mncs-environment", kind="terminal",
            process=SimpleNamespace(pid=103),
        ),
        "unrelated": SimpleNamespace(
            job_id="unrelated", status="running", command="python task.py", cwd="/workspace/language",
            scope="project", project="mncs-language", kind="terminal",
            process=SimpleNamespace(pid=104),
        ),
        "unbound-environment": SimpleNamespace(
            job_id="unbound-environment", status="running", command="python continuation.py", cwd="/workspace/environment",
            scope="project", project="mncs-environment", kind="terminal",
            process=SimpleNamespace(pid=105),
        ),
    }
    manager._environment_grants = {
        "old-session": SimpleNamespace(grant_id="grant-old"),
        "repository": SimpleNamespace(grant_id="grant-compiler"),
        "current-recovery": SimpleNamespace(grant_id="grant-current"),
        "unrelated": SimpleNamespace(grant_id="grant-unrelated"),
    }
    rows = manager.claim_recovery_job_candidates(
        "mncs-compiler",
        owner_session_id="ses_old_owner",
        current_grant_id="grant-current",
        environment_project="mncs-environment",
        grant_sessions={
            "grant-old": "ses_old_owner",
            "grant-compiler": "ses_current",
            "grant-current": "ses_requester",
            "grant-unrelated": "ses_other",
        },
    )
    assert {item["job_id"] for item in rows} == {
        "old-session", "repository", "unbound-environment",
    }


def test_process_manager_pauses_project_jobs_during_claim_recovery() -> None:
    from mncs_control_mcp.processes import ProcessManager

    manager = ProcessManager.__new__(ProcessManager)
    manager.config = SimpleNamespace(
        allow_terminal=True,
        default_timeout_seconds=30,
        max_timeout_seconds=60,
    )
    manager.policy = SimpleNamespace(resolve_scope=lambda **_kwargs: SimpleNamespace(
        scope="project", project="mncs-compiler",
        host_cwd=Path("/workspace/mncs-compiler"),
    ))
    manager._lock = threading.RLock()
    manager._claim_recovery_repositories = {"mncs-compiler"}

    with pytest.raises(ControlError) as raised:
        manager.start(
            "python compile_fixture.py",
            scope="project",
            project="mncs-compiler",
            cwd="/workspace/mncs-compiler",
            timeout_seconds=30,
            network=False,
        )
    assert raised.value.code == "ENVIRONMENT_OWNER_RECOVERY_ACTIVE"


def test_worktree_recovery_fence_leaves_disjoint_worktree_jobs_running(
    tmp_path: Path,
) -> None:
    from mncs_control_mcp.processes import ProcessManager

    project = tmp_path / "mncs-compiler"
    first = project / ".worktrees" / "first"
    second = project / ".worktrees" / "second"
    first.mkdir(parents=True)
    second.mkdir(parents=True)
    manager = ProcessManager.__new__(ProcessManager)
    manager._lock = threading.RLock()
    manager.policy = SimpleNamespace(project_path=lambda _repository: project)
    manager._claim_recovery_repositories = {"mncs-compiler"}
    manager._claim_recovery_checkouts = {"mncs-compiler": first}
    manager._environment_grants = {}
    manager._jobs = {
        "first": SimpleNamespace(
            job_id="first", status="running", command="python test.py",
            cwd="/workspace/mncs-compiler/.worktrees/first", scope="project",
            project="mncs-compiler", kind="terminal", process=SimpleNamespace(pid=101),
        ),
        "second": SimpleNamespace(
            job_id="second", status="running", command="python test.py",
            cwd="/workspace/mncs-compiler/.worktrees/second", scope="project",
            project="mncs-compiler", kind="terminal", process=SimpleNamespace(pid=102),
        ),
    }

    candidates = manager.claim_recovery_job_candidates(
        "mncs-compiler", owner_session_id="ses_old_owner",
        current_grant_id="current-grant", environment_project="mncs-environment",
        grant_sessions={}, checkout=str(first),
    )
    assert [item["job_id"] for item in candidates] == ["first"]
    assert manager._cwd_overlaps_claim_recovery("mncs-compiler", second, "python test.py") is False


def test_matching_user_services_uses_declared_worktree_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = tmp_path / "mncs-compiler"
    checkout = project / ".worktrees" / "selected"
    checkout.mkdir(parents=True)
    output = "\n\n".join((
        "Id=unrelated-name.service\nActiveState=active\nMainPID=101\n"
        f"WorkingDirectory={checkout}",
        "Id=mncs-codex.service\nActiveState=active\nMainPID=102\n"
        "WorkingDirectory=/workspace/mncs-compiler/.worktrees/selected/src",
        "Id=disjoint.service\nActiveState=active\nMainPID=103\n"
        f"WorkingDirectory={project / '.worktrees' / 'disjoint'}",
        "Id=repository-root.service\nActiveState=active\nMainPID=104\n"
        f"WorkingDirectory={project}",
        f"Id=stopped.service\nActiveState=inactive\nMainPID=0\n"
        f"WorkingDirectory={checkout}",
        "Id=ses_owner-helper.service\nActiveState=active\nMainPID=106\n"
        f"WorkingDirectory={project / '.worktrees' / 'disjoint'}",
    ))
    monkeypatch.setattr(
        environment_rpc_module.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=0, stdout=output),
    )
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=tmp_path,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )

    matches, examined, complete = server._matching_user_services(
        owner_session_id="ses_owner", repository="mncs-compiler",
        checkout=str(checkout),
    )

    assert complete is True
    assert examined == 6
    assert matches == ["unrelated-name.service", "mncs-codex.service",
                       "ses_owner-helper.service"]


def test_recovery_process_inventory_excludes_only_its_current_terminal_tree(
    tmp_path: Path,
) -> None:
    from mncs_control_mcp.processes import ProcessManager

    repository = "mncs-compiler"
    project = tmp_path / repository
    checkout = project / ".worktrees" / "active"
    disjoint_checkout = project / ".worktrees" / "disjoint"
    checkout.mkdir(parents=True)
    disjoint_checkout.mkdir(parents=True)
    owner_environment = dict(os.environ)
    owner_environment["MNCS_TEST_OWNER_SESSION"] = "ses_old_compiler"
    current = subprocess.Popen(
        [sys.executable, "-c",
         "import subprocess,sys,time; subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); time.sleep(30)"],
        cwd=checkout,
        start_new_session=True,
    )
    tracked_job = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)", str(project)],
        cwd=tmp_path,
        start_new_session=True,
    )
    owner = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        cwd=checkout,
        env=owner_environment,
    )
    disjoint = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)", str(project)],
        cwd=disjoint_checkout,
    )
    manager = ProcessManager.__new__(ProcessManager)
    manager._lock = threading.RLock()
    manager._request_processes = {}
    manager.register_claim_recovery_request_process(
        "grant-current", current.pid,
    )
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=tmp_path,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
        process_manager=manager,
    )
    try:
        (matches, _resident_services, excluded, _process_count,
         _same_uid_count, _boot_id, complete, diagnostics) = server._host_process_inventory(
            owner_session_id="ses_old_compiler",
            repository=repository,
            checkout=str(checkout),
            current_grant_id="grant-current",
            tracked_job_roots=[{
                "pid": tracked_job.pid,
                "start_ticks": ProcessManager._process_start_ticks(tracked_job.pid),
            }],
        )
        excluded_ids = {item["pid"] for item in excluded}
        assert complete is True
        assert diagnostics == {
            "request_process_tree_complete": True,
            "current_request_process_root": None,
            "current_request_processes_excluded": excluded,
            "tracked_job_process_tree_complete": True,
            "tracked_job_processes_excluded": [{
                "pid": tracked_job.pid,
                "start_ticks": ProcessManager._process_start_ticks(tracked_job.pid),
            }],
            "unreadable_match_count": 0,
            "unreadable_matches": [],
            "owner_execution_audit_complete": True,
            "owner_execution_audit_rows": 0,
                "operator_approved_resident_agent_hosts": [],
            "incomplete_reasons": [],
        }
        assert current.pid in excluded_ids
        assert owner.pid not in excluded_ids
        assert disjoint.pid not in excluded_ids
        assert {item["pid"] for item in matches} == {owner.pid}
    finally:
        try:
            os.killpg(current.pid, 15)
        except ProcessLookupError:
            pass
        for process in (current, tracked_job, owner, disjoint):
            try:
                process.terminate()
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)


def test_recovery_inventory_excludes_only_the_current_codex_shell_launcher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mncs_control_mcp.processes import ProcessManager

    repository = "mncs-compiler"
    project = tmp_path / repository
    checkout = project / ".worktrees" / "selected"
    checkout.mkdir(parents=True)
    owner = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        cwd=checkout,
    )
    launcher = subprocess.Popen(
        ["bash", "-c",
         "python3 -c 'import subprocess,sys,time; "
         "subprocess.Popen([sys.executable, \"-c\", "
         "\"import time; time.sleep(30)\"]); time.sleep(30)' "
         f"# {checkout}\nwait"],
        cwd=tmp_path,
        start_new_session=True,
    )
    wrapper_pid = None
    peer_pid = None
    try:
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            parents = {}
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    status = (entry / "status").read_text(encoding="utf-8")
                    parent = int(next(
                        line.split()[1] for line in status.splitlines()
                        if line.startswith("PPid:")
                    ))
                except (OSError, StopIteration, ValueError, IndexError):
                    continue
                parents[int(entry.name)] = parent
            wrapper_pid = next((
                pid for pid, parent in parents.items() if parent == launcher.pid
            ), None)
            if wrapper_pid is not None:
                peer_pid = next((
                    pid for pid, parent in parents.items() if parent == wrapper_pid
                ), None)
            if wrapper_pid is not None and peer_pid is not None:
                break
            time.sleep(0.02)
        assert wrapper_pid is not None
        assert peer_pid is not None

        manager = ProcessManager.__new__(ProcessManager)
        manager._lock = threading.RLock()
        manager._request_processes = {}
        server = EnvironmentRPCServer(
            ControlConfig(
                workspace_root=tmp_path,
                sandbox_home=tmp_path / "home",
                environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
            ),
            environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
            policy=object(),
            process_manager=manager,
        )
        read_bytes = Path.read_bytes

        def hide_launcher_environment(path: Path) -> bytes:
            if path == Path(f"/proc/{launcher.pid}/environ"):
                raise PermissionError("fixture-hidden request launcher environment")
            return read_bytes(path)

        monkeypatch.setattr(Path, "read_bytes", hide_launcher_environment)
        peer_identity = {
            "pid": peer_pid,
            "start_ticks": ProcessManager._process_start_ticks(peer_pid),
        }
        inventory = server._host_process_inventory(
            owner_session_id="ses_former_owner",
            repository=repository,
            checkout=str(checkout),
            current_grant_id="grant-current",
            current_peer_identity=peer_identity,
        )

        matches, _services, excluded, _count, _same_uid, _boot, complete, diagnostics = inventory
        excluded_ids = {item["pid"] for item in excluded}
        assert complete is True
        assert launcher.pid in excluded_ids
        assert peer_pid in excluded_ids
        assert {item["pid"] for item in matches} == {owner.pid}
        assert diagnostics["unreadable_match_count"] == 0
        assert diagnostics["incomplete_reasons"] == []
    finally:
        try:
            os.killpg(launcher.pid, 15)
        except ProcessLookupError:
            pass
        try:
            launcher.wait(timeout=3)
        except subprocess.TimeoutExpired:
            launcher.kill()
            launcher.wait(timeout=3)
        owner.terminate()
        owner.wait(timeout=3)


def test_recovery_inventory_matches_codex_node_shim_to_launcher_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mncs_control_mcp.processes import ProcessManager

    launcher = subprocess.Popen(
        ["bash", "-c", "python3 -c 'import time; time.sleep(30)' & wait"],
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 3
        peer_pid = None
        while time.monotonic() < deadline:
            try:
                children = [
                    int(entry.name) for entry in Path("/proc").iterdir()
                    if entry.name.isdigit()
                    and int(next(
                        line.split()[1] for line in
                        (entry / "status").read_text(encoding="utf-8").splitlines()
                        if line.startswith("PPid:")
                    )) == launcher.pid
                ]
            except (OSError, StopIteration, ValueError, IndexError):
                children = []
            if children:
                peer_pid = children[0]
                break
            time.sleep(0.02)
        assert peer_pid is not None

        manager = ProcessManager.__new__(ProcessManager)
        manager._lock = threading.RLock()
        manager._request_processes = {}
        server = EnvironmentRPCServer(
            ControlConfig(
                workspace_root=tmp_path,
                sandbox_home=tmp_path / "home",
                environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
            ),
            environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
            policy=object(),
            process_manager=manager,
        )
        read_bytes = Path.read_bytes

        def codex_cli_cmdlines(path: Path) -> bytes:
            if path == Path(f"/proc/{peer_pid}/cmdline"):
                return b"node\x00/opt/codex/codex.js\x00--yolo\x00"
            if path == Path(f"/proc/{launcher.pid}/cmdline"):
                return b"bash\x00-c\x00codex --yolo exec\x00"
            return read_bytes(path)

        readlink = os.readlink

        def node_cli_executable(path: str | os.PathLike[str]) -> str:
            if Path(path) == Path(f"/proc/{peer_pid}/exe"):
                return "/usr/bin/node"
            return readlink(path)

        monkeypatch.setattr(Path, "read_bytes", codex_cli_cmdlines)
        monkeypatch.setattr(environment_rpc_module.os, "readlink", node_cli_executable)
        launcher_identity = server._current_request_shell_launcher(
            {
                "pid": peer_pid,
                "start_ticks": server._proc_start_ticks(peer_pid),
            },
            [Path(f"/proc/{launcher.pid}"), Path(f"/proc/{peer_pid}")],
        )
        assert launcher_identity == {
            "pid": launcher.pid,
            "start_ticks": server._proc_start_ticks(launcher.pid),
        }
    finally:
        try:
            os.killpg(launcher.pid, 15)
        except ProcessLookupError:
            pass
        try:
            launcher.wait(timeout=3)
        except subprocess.TimeoutExpired:
            launcher.kill()
            launcher.wait(timeout=3)


def test_approved_claim_recovery_excludes_only_its_exact_shell_launcher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mncs_control_mcp.processes import ProcessManager

    repository = "mncs-compiler"
    checkout = tmp_path / repository / ".worktrees" / "selected"
    checkout.mkdir(parents=True)
    launcher = subprocess.Popen(
        [
            "bash", "-c",
            "python3 -c 'import time; time.sleep(30)' & "
            "python3 -c 'import time; time.sleep(30)' & wait",
        ],
        cwd=checkout,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 3
        children: list[int] = []
        while time.monotonic() < deadline:
            children = []
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    parent = int(next(
                        line.split()[1]
                        for line in (entry / "status").read_text(
                            encoding="utf-8",
                        ).splitlines()
                        if line.startswith("PPid:")
                    ))
                except (OSError, StopIteration, ValueError, IndexError):
                    continue
                if parent == launcher.pid:
                    children.append(int(entry.name))
            if len(children) >= 2:
                break
            time.sleep(0.02)
        assert len(children) == 2
        peer_pid, unrelated_sibling_pid = sorted(children)

        manager = ProcessManager.__new__(ProcessManager)
        manager._lock = threading.RLock()
        manager._request_processes = {}
        server = EnvironmentRPCServer(
            ControlConfig(
                workspace_root=tmp_path,
                sandbox_home=tmp_path / "home",
                environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
            ),
            environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
            policy=object(),
            process_manager=manager,
        )
        markers = (
            "claim-recover",
            "ses_requester",
            "cmp_environmental_capability",
            "claim:mncs-compiler:paths:012345abcdef",
            "ses_former_owner",
            "63",
        )
        shell_command = (
            "continuation --campaign-id cmp_environmental_capability && "
            "./scripts/mncs-env claim-recover ses_requester "
            "--campaign-id cmp_environmental_capability "
            "--claim-id claim:mncs-compiler:paths:012345abcdef "
            "--owner-session-id ses_former_owner --expected-version 63"
        )
        original_read_bytes = Path.read_bytes

        def request_cmdlines(path: Path) -> bytes:
            if path == Path(f"/proc/{launcher.pid}/cmdline"):
                return f"bash\0-lc\0{shell_command}\0".encode()
            if path == Path(f"/proc/{peer_pid}/cmdline"):
                peer_argv = [
                    "python3", "scripts/mncs-env", *markers,
                    "--campaign-id", "cmp_environmental_capability",
                    "--claim-id", "claim:mncs-compiler:paths:012345abcdef",
                    "--owner-session-id", "ses_former_owner",
                    "--expected-version", "63",
                ]
                return ("\0".join(peer_argv) + "\0").encode()
            return original_read_bytes(path)

        monkeypatch.setattr(Path, "read_bytes", request_cmdlines)
        peer_identity = {
            "pid": peer_pid,
            "start_ticks": ProcessManager._process_start_ticks(peer_pid),
        }
        entries = [Path(f"/proc/{pid}") for pid in (launcher.pid, *children)]
        assert server._current_request_shell_launcher(
            peer_identity, entries,
        ) is None

        inventory = server._host_process_inventory(
            owner_session_id="ses_former_owner",
            repository=repository,
            checkout=str(checkout),
            current_grant_id="grant-requester",
            current_peer_identity=peer_identity,
            approved_recovery_shell_markers=markers,
        )
        matches, _services, excluded, _count, _same_uid, _boot, complete, _diagnostics = inventory
        excluded_ids = {item["pid"] for item in excluded}
        assert complete is True
        assert {launcher.pid, peer_pid} <= excluded_ids
        assert unrelated_sibling_pid not in excluded_ids
        assert {item["pid"] for item in matches} == {unrelated_sibling_pid}
    finally:
        try:
            os.killpg(launcher.pid, 15)
        except ProcessLookupError:
            pass
        try:
            launcher.wait(timeout=3)
        except subprocess.TimeoutExpired:
            launcher.kill()
            launcher.wait(timeout=3)


def test_claim_recovery_uses_persisted_audit_process_identity_when_cwd_is_hidden(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mncs_control_mcp.audit import AuditLog
    from mncs_control_mcp.processes import ProcessManager

    repository = "mncs-compiler"
    checkout = tmp_path / repository / ".worktrees" / "selected"
    checkout.mkdir(parents=True)
    owner = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        cwd=checkout,
    )
    try:
        start_ticks = ProcessManager._process_start_ticks(owner.pid)
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        assert start_ticks is not None
        audit_path = tmp_path / "state" / "audit.jsonl"
        AuditLog(audit_path).record(
            "mncs_environment",
            success=True,
            project=repository,
            session_id="ses_live_owner",
            client_pid=owner.pid,
            client_start_ticks=start_ticks,
            client_agent_pid=owner.pid,
            client_agent_start_ticks=start_ticks,
            client_host_boot_id=boot_id,
        )
        server = EnvironmentRPCServer(
            ControlConfig(
                workspace_root=tmp_path,
                sandbox_home=tmp_path / "home",
                environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
            ),
            environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
            policy=object(),
            process_manager=SimpleNamespace(),
            audit_log=AuditLog(audit_path),
        )
        readlink = os.readlink

        def hide_owner_cwd(path: str | os.PathLike[str], *args: object) -> str:
            if os.fspath(path) == f"/proc/{owner.pid}/cwd":
                raise PermissionError("fixture-hidden process working directory")
            return readlink(path, *args)

        monkeypatch.setattr(os, "readlink", hide_owner_cwd)
        matches, audit_complete, rows_read, execution_contexts = (
            server._audited_session_processes(
                owner_session_id="ses_live_owner",
                repository=repository,
                current_peer_identity=None,
                host_boot_id=boot_id,
            )
        )
        assert audit_complete is True
        assert rows_read == 1
        assert [item["pid"] for item in matches] == [owner.pid]
        assert matches[0]["reason"] == "former-session-authenticated-client"
        assert execution_contexts == {(owner.pid, start_ticks)}

        same_request, same_request_complete, _same_rows, _same_contexts = (
            server._audited_session_processes(
                owner_session_id="ses_live_owner",
                repository=repository,
                current_peer_identity={
                    "pid": owner.pid,
                    "start_ticks": start_ticks,
                },
                host_boot_id=boot_id,
            )
        )
        assert same_request_complete is True
        assert same_request == []
    finally:
        owner.terminate()
        owner.wait(timeout=3)

    matches_after_exit, audit_complete_after_exit, _rows_after_exit, _contexts_after_exit = (
        server._audited_session_processes(
            owner_session_id="ses_live_owner",
            repository=repository,
            current_peer_identity=None,
            host_boot_id=boot_id,
        )
    )
    assert audit_complete_after_exit is True
    assert matches_after_exit == []


def test_idle_environment_bridge_is_not_treated_as_an_active_writer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mncs_control_mcp.audit import AuditLog
    from mncs_control_mcp.processes import ProcessManager

    module_root = tmp_path / "adapter-source"
    module = module_root / "mncs_control_mcp" / "local_environment_mcp.py"
    module.parent.mkdir(parents=True)
    module.write_text("import time\ntime.sleep(30)\n", encoding="utf-8")
    adapter = subprocess.Popen(
        [sys.executable, "-B", "-m", "mncs_control_mcp.local_environment_mcp"],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(module_root)},
    )
    writer = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        cwd=tmp_path,
    )
    try:
        adapter_ticks = ProcessManager._process_start_ticks(adapter.pid)
        writer_ticks = ProcessManager._process_start_ticks(writer.pid)
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        assert adapter_ticks is not None
        assert writer_ticks is not None
        audit = AuditLog(tmp_path / "state" / "audit.jsonl")
        audit.record(
            "mncs_environment",
            success=True,
            project="mncs-compiler",
            session_id="ses_idle_bridge_owner",
            client_pid=adapter.pid,
            client_start_ticks=adapter_ticks,
            client_host_boot_id=boot_id,
        )
        server = EnvironmentRPCServer(
            ControlConfig(
                workspace_root=tmp_path,
                sandbox_home=tmp_path / "home",
                environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
            ),
            environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
            policy=object(),
            process_manager=SimpleNamespace(),
            audit_log=audit,
        )
        monkeypatch.setattr(server, "_agent_process_identity", lambda *_args, **_kwargs: None)

        idle_matches, complete, rows, contexts = server._audited_session_processes(
            owner_session_id="ses_idle_bridge_owner",
            repository="mncs-compiler",
            current_peer_identity=None,
            host_boot_id=boot_id,
        )
        assert complete is True
        assert rows == 1
        assert idle_matches == []
        assert contexts == set()

        audit.record(
            "mncs_environment",
            success=True,
            project="mncs-compiler",
            session_id="ses_idle_bridge_owner",
            client_pid=adapter.pid,
            client_start_ticks=adapter_ticks,
            client_agent_pid=writer.pid,
            client_agent_start_ticks=writer_ticks,
            client_host_boot_id=boot_id,
        )
        writer_matches, writer_complete, _writer_rows, writer_contexts = (
            server._audited_session_processes(
                owner_session_id="ses_idle_bridge_owner",
                repository="mncs-compiler",
                current_peer_identity=None,
                host_boot_id=boot_id,
            )
        )
        assert writer_complete is True
        assert [item["pid"] for item in writer_matches] == [writer.pid]
        assert writer_contexts == {(writer.pid, writer_ticks)}
    finally:
        for process in (writer, adapter):
            try:
                process.terminate()
            except ProcessLookupError:
                pass
        for process in (writer, adapter):
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)


def test_operator_approved_liveness_only_excludes_managed_codex_daemon(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=tmp_path,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
        process_manager=SimpleNamespace(
            claim_recovery_request_root_identities=lambda _grant: [],
        ),
    )
    codex_pid, user_systemd_pid = 77101, 77102
    proc_root = Path("/proc")
    root = tmp_path / "mncs-fixture"
    checkout = root / ".worktrees" / "selected"
    checkout.mkdir(parents=True)
    data = {
        str(proc_root / str(codex_pid) / "cmdline"):
            b"/opt/codex/codex\x00app-server\x00--listen\x00unix://\x00--managed-daemon\x00",
        str(proc_root / str(codex_pid) / "status"):
            f"Name:\tcodex\nPPid:\t{user_systemd_pid}\nUid:\t{os.getuid()}\t{os.getuid()}\t{os.getuid()}\t{os.getuid()}\n",
        str(proc_root / str(user_systemd_pid) / "cmdline"):
            b"/usr/lib/systemd/systemd\x00--user\x00",
        str(proc_root / str(user_systemd_pid) / "status"):
            f"Name:\tsystemd\nPPid:\t1\nUid:\t{os.getuid()}\t{os.getuid()}\t{os.getuid()}\t{os.getuid()}\n",
        str(proc_root / str(user_systemd_pid) / "comm"):
            "systemd\n",
    }
    original_read_bytes = Path.read_bytes
    original_read_text = Path.read_text
    original_readlink = os.readlink
    codex_cwd = {"path": str(tmp_path)}

    def read_bytes(path: Path) -> bytes:
        if str(path) == str(proc_root / str(user_systemd_pid) / "cmdline"):
            raise PermissionError("user manager command line is hidden")
        if str(path) in data:
            return data[str(path)]
        return original_read_bytes(path)

    def read_text(path: Path, *args: object, **kwargs: object) -> str:
        if str(path) in data:
            value = data[str(path)]
            return value.decode() if isinstance(value, bytes) else value
        return original_read_text(path, *args, **kwargs)

    def readlink(path: str | os.PathLike[str], *args: object) -> str:
        selected = os.fspath(path)
        if selected == f"/proc/{codex_pid}/exe":
            return "/opt/codex/codex"
        if selected == f"/proc/{codex_pid}/cwd":
            return codex_cwd["path"]
        if selected == f"/proc/{user_systemd_pid}/exe":
            raise PermissionError("user manager executable link is hidden")
        return original_readlink(path, *args)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    monkeypatch.setattr(Path, "read_text", read_text)
    monkeypatch.setattr(os, "readlink", readlink)
    monkeypatch.setattr(
        server, "_proc_start_ticks",
        lambda pid: "25111" if pid == codex_pid else None,
    )

    assert server._is_managed_codex_app_server(
        codex_pid, "25111", repository_root=root, selected_checkout=checkout,
    )

    def hidden_codex_links(path: str | os.PathLike[str], *args: object) -> str:
        selected = os.fspath(path)
        if selected in {
            f"/proc/{codex_pid}/exe", f"/proc/{codex_pid}/cwd",
        }:
            raise PermissionError("Codex links are hidden by ProtectHome")
        return readlink(path, *args)

    monkeypatch.setattr(os, "readlink", hidden_codex_links)
    assert server._is_managed_codex_app_server(
        codex_pid, "25111", repository_root=root, selected_checkout=checkout,
    )
    data[str(proc_root / str(codex_pid) / "cmdline")] = (
        b"codex\x00app-server\x00--listen\x00unix://\x00--managed-daemon\x00"
    )
    assert not server._is_managed_codex_app_server(
        codex_pid, "25111", repository_root=root, selected_checkout=checkout,
    )
    data[str(proc_root / str(codex_pid) / "cmdline")] = (
        f"{checkout / 'codex'}\x00app-server\x00--listen\x00unix://\x00"
        "--managed-daemon\x00"
    ).encode()
    assert not server._is_managed_codex_app_server(
        codex_pid, "25111", repository_root=root, selected_checkout=checkout,
    )
    data[str(proc_root / str(codex_pid) / "cmdline")] = (
        b"/opt/codex/codex\x00app-server\x00--listen\x00unix://\x00"
        b"--managed-daemon\x00"
    )
    monkeypatch.setattr(os, "readlink", readlink)

    assert not server._is_managed_codex_app_server(
        codex_pid, "stale-start", repository_root=root,
        selected_checkout=checkout,
    )
    data[str(proc_root / str(codex_pid) / "cmdline")] = (
        b"/opt/codex/codex\x00app-server\x00--listen\x00unix://\x00"
    )
    assert not server._is_managed_codex_app_server(
        codex_pid, "25111", repository_root=root, selected_checkout=checkout,
    )
    data[str(proc_root / str(codex_pid) / "cmdline")] += b"--managed-daemon\x00"
    codex_cwd["path"] = str(checkout)
    assert not server._is_managed_codex_app_server(
        codex_pid, "25111", repository_root=root, selected_checkout=checkout,
    )


def test_claim_recovery_records_only_operator_approved_resident_agent_hosts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = "mncs-fixture"
    (tmp_path / repository).mkdir()
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=tmp_path,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
        process_manager=SimpleNamespace(
            claim_recovery_request_root_identities=lambda _grant: [],
        ),
    )
    audited = [{
        "pid": 77103, "ppid": 1, "start_ticks": "25112", "comm": "codex",
        "reason": "former-session-authenticated-client",
    }]
    original_iterdir = Path.iterdir
    monkeypatch.setattr(
        Path, "iterdir",
        lambda path: iter([]) if path == Path("/proc") else original_iterdir(path),
    )
    monkeypatch.setattr(
        server, "_audited_session_processes",
        lambda **_kwargs: (audited, True, 1, {(77103, "25112")}),
    )
    monkeypatch.setattr(
        server, "_is_managed_codex_app_server",
        lambda pid, ticks, **_kwargs: pid == 77103 and ticks == "25112",
    )

    strict = server._host_process_inventory(
        owner_session_id="ses_old", repository=repository,
        current_grant_id="grant", current_peer_identity=None,
    )
    assert [item["pid"] for item in strict[0]] == [77103]
    assert strict[7]["operator_approved_resident_agent_hosts"] == []

    approved = server._host_process_inventory(
        owner_session_id="ses_old", repository=repository,
        current_grant_id="grant", current_peer_identity=None,
        allow_persistent_codex_daemon=True,
    )
    assert approved[0] == []
    assert approved[7]["operator_approved_resident_agent_hosts"] == [{
        "pid": 77103,
        "start_ticks": "25112",
        "process_kind": "managed-codex-app-server",
    }]


def test_audit_identity_from_prior_host_boot_cannot_keep_a_reused_pid_live(
    tmp_path: Path,
) -> None:
    from mncs_control_mcp.audit import AuditLog
    from mncs_control_mcp.processes import ProcessManager

    repository = "mncs-compiler"
    checkout = tmp_path / repository / ".worktrees" / "selected"
    checkout.mkdir(parents=True)
    owner = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        cwd=checkout,
    )
    try:
        start_ticks = ProcessManager._process_start_ticks(owner.pid)
        current_boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        prior_boot_id = "00000000-0000-0000-0000-000000000000"
        assert start_ticks is not None
        assert current_boot_id != prior_boot_id

        audit_path = tmp_path / "state" / "audit.jsonl"
        audit_log = AuditLog(audit_path)
        audit_log.record(
            "mncs_environment",
            success=True,
            project=repository,
            session_id="ses_pre_reboot_owner",
            client_pid=owner.pid,
            client_start_ticks=start_ticks,
            client_agent_pid=owner.pid,
            client_agent_start_ticks=start_ticks,
            client_host_boot_id=prior_boot_id,
        )
        server = EnvironmentRPCServer(
            ControlConfig(
                workspace_root=tmp_path,
                sandbox_home=tmp_path / "home",
                environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
            ),
            environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
            policy=object(),
            process_manager=SimpleNamespace(),
            audit_log=audit_log,
        )

        matches, audit_complete, rows_read, execution_contexts = (
            server._audited_session_processes(
                owner_session_id="ses_pre_reboot_owner",
                repository=repository,
                current_peer_identity=None,
                host_boot_id=current_boot_id,
            )
        )

        assert audit_complete is True
        assert rows_read == 1
        assert matches == []
        assert execution_contexts == set()
    finally:
        owner.terminate()
        owner.wait(timeout=3)


def test_host_inventory_uses_audited_codex_launcher_when_cwd_is_hidden(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mncs_control_mcp.audit import AuditLog
    from mncs_control_mcp.processes import ProcessManager

    repository = "mncs-compiler"
    checkout = tmp_path / repository / ".worktrees" / "selected"
    checkout.mkdir(parents=True)
    launcher = subprocess.Popen(
        ["bash", "-c", "python3 -c 'import time; time.sleep(30)' & wait"],
        cwd=tmp_path,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 3
        owner_pid = None
        while time.monotonic() < deadline:
            try:
                owner_pid = next(
                    int(entry.name) for entry in Path("/proc").iterdir()
                    if entry.name.isdigit()
                    and int(next(
                        line.split()[1] for line in
                        (entry / "status").read_text(encoding="utf-8").splitlines()
                        if line.startswith("PPid:")
                    )) == launcher.pid
                )
                break
            except (OSError, StopIteration, ValueError, IndexError):
                time.sleep(0.02)
        assert owner_pid is not None

        owner_ticks = ProcessManager._process_start_ticks(owner_pid)
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        assert owner_ticks is not None
        audit_path = tmp_path / "state" / "audit.jsonl"
        audit_log = AuditLog(audit_path)
        audit_log.record(
            "mncs_environment",
            success=True,
            project=repository,
            session_id="ses_live_codex_launcher",
            client_pid=owner_pid,
            client_start_ticks=owner_ticks,
            client_agent_pid=owner_pid,
            client_agent_start_ticks=owner_ticks,
            client_host_boot_id=boot_id,
        )
        server = EnvironmentRPCServer(
            ControlConfig(
                workspace_root=tmp_path,
                sandbox_home=tmp_path / "home",
                environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
            ),
            environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
            policy=object(),
            process_manager=SimpleNamespace(
                claim_recovery_request_roots=lambda _grant: [],
                claim_recovery_job_candidates=lambda *_args, **_kwargs: [],
            ),
            audit_log=audit_log,
        )
        read_bytes = Path.read_bytes
        readlink = os.readlink

        def codex_process_context(path: Path) -> bytes:
            if path == Path(f"/proc/{owner_pid}/cmdline"):
                return b"node\x00/opt/codex/codex.js\x00--yolo\x00"
            if path == Path(f"/proc/{launcher.pid}/cmdline"):
                return (
                    b"bash\x00-c\x00codex --yolo exec "
                    + str(checkout).encode()
                    + b"\x00"
                )
            if path in {
                Path(f"/proc/{owner_pid}/environ"),
                Path(f"/proc/{launcher.pid}/environ"),
            }:
                raise PermissionError("fixture-hidden owner process environment")
            return read_bytes(path)

        def hidden_owner_context(path: str | os.PathLike[str], *args: object) -> str:
            if os.fspath(path) in {
                f"/proc/{owner_pid}/cwd", f"/proc/{launcher.pid}/cwd",
            }:
                raise PermissionError("fixture-hidden owner process working directory")
            if os.fspath(path) == f"/proc/{owner_pid}/exe":
                return "/usr/bin/node"
            return readlink(path, *args)

        monkeypatch.setattr(Path, "read_bytes", codex_process_context)
        monkeypatch.setattr(environment_rpc_module.os, "readlink", hidden_owner_context)
        inventory = server._host_process_inventory(
            owner_session_id="ses_live_codex_launcher",
            repository=repository,
            checkout=str(checkout),
            current_grant_id="grant-current",
        )
        matches, _services, _excluded, _count, _same_uid, _boot, complete, diagnostics = inventory
        assert complete is True, diagnostics
        assert diagnostics["owner_execution_audit_complete"] is True
        assert diagnostics["owner_execution_audit_rows"] == 1
        assert diagnostics["unreadable_match_count"] == 0
        assert diagnostics["incomplete_reasons"] == []
        assert owner_pid in {item["pid"] for item in matches}
        assert launcher.pid in {item["pid"] for item in matches}
    finally:
        try:
            os.killpg(launcher.pid, 15)
        except ProcessLookupError:
            pass
        try:
            launcher.wait(timeout=3)
        except subprocess.TimeoutExpired:
            launcher.kill()
            launcher.wait(timeout=3)


def test_host_process_inventory_explains_an_incomplete_request_tree(
    tmp_path: Path,
) -> None:
    project = tmp_path / "mncs-compiler"
    checkout = project / ".worktrees" / "selected"
    checkout.mkdir(parents=True)
    manager = SimpleNamespace(
        claim_recovery_request_roots=lambda _grant: [],
        claim_recovery_job_candidates=lambda *_args, **_kwargs: [],
    )
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=tmp_path,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
        process_manager=manager,
    )
    with mock.patch.object(
        server, "_current_request_process_inventory",
        return_value=(set(), [], False, ["request_process_root_unreadable"]),
    ):
        inventory = server._host_process_inventory(
            owner_session_id="ses_owner",
            repository="mncs-compiler",
            checkout=str(checkout),
            current_grant_id="grant-current",
        )

    assert inventory[6] is False
    assert inventory[7] == {
        "request_process_tree_complete": False,
        "current_request_process_root": None,
        "current_request_processes_excluded": [],
        "tracked_job_process_tree_complete": True,
        "tracked_job_processes_excluded": [],
        "unreadable_match_count": 0,
        "unreadable_matches": [],
        "owner_execution_audit_complete": True,
        "owner_execution_audit_rows": 0,
            "operator_approved_resident_agent_hosts": [],
        "incomplete_reasons": [
            {"reason": "current_request_process_tree_incomplete", "count": 1},
            {"reason": "request_process_root_unreadable", "count": 1},
        ],
    }


def test_host_process_inventory_identifies_unreadable_matching_processes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mncs_control_mcp.processes import ProcessManager

    project = tmp_path / "mncs-compiler"
    checkout = project / ".worktrees" / "selected"
    checkout.mkdir(parents=True)
    owner = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        cwd=checkout,
    )
    manager = ProcessManager.__new__(ProcessManager)
    manager._lock = threading.RLock()
    manager._request_processes = {}
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=tmp_path,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
        process_manager=manager,
    )
    read_bytes = Path.read_bytes
    readlink = os.readlink

    def hide_owner_environment(path: Path) -> bytes:
        if path == Path(f"/proc/{owner.pid}/environ"):
            raise PermissionError("fixture-hidden process environment")
        return read_bytes(path)

    def report_sandbox_cwd_alias(path: str | os.PathLike[str], *args: object) -> str:
        if os.fspath(path) == f"/proc/{owner.pid}/cwd":
            return "/workspace/mncs-compiler/.worktrees/selected"
        return readlink(path, *args)

    monkeypatch.setattr(Path, "read_bytes", hide_owner_environment)
    monkeypatch.setattr(os, "readlink", report_sandbox_cwd_alias)
    try:
        owner_status = Path(f"/proc/{owner.pid}/status").read_text()
        owner_ppid = int(next(
            line.split()[1] for line in owner_status.splitlines()
            if line.startswith("PPid:")
        ))
        owner_executable = Path(os.readlink(f"/proc/{owner.pid}/exe")).name
        inventory = server._host_process_inventory(
            owner_session_id="ses_old_owner",
            repository="mncs-compiler",
            checkout=str(checkout),
            current_grant_id="grant-current",
        )

        diagnostics = inventory[7]
        assert inventory[6] is False
        assert diagnostics["unreadable_match_count"] == 1
        match = diagnostics["unreadable_matches"][0]
        assert match == {
            "pid": owner.pid,
            "ppid": owner_ppid,
            "start_ticks": ProcessManager._process_start_ticks(owner.pid),
            "comm": match["comm"],
            "executable": owner_executable,
            "reason": "selected-worktree-working-directory",
        }
        assert match["comm"]
        assert set(match) == {
            "pid", "ppid", "start_ticks", "comm", "executable", "reason",
        }
        assert diagnostics["incomplete_reasons"] == [{
            "reason": "matching_process_context_unreadable", "count": 1,
        }]
    finally:
        owner.terminate()
        owner.wait(timeout=3)


def test_claim_recovery_request_tracks_selected_continuation_session() -> None:
    assert EnvironmentRPCServer._request_session(
        ["continuation", "--repository", "mncs-environment"],
        bound_session_id="ses_selected",
    ) == "ses_selected"
    assert EnvironmentRPCServer._request_session(
        ["campaign-bind", "--session-id", "ses_old_owner", "--task-identity", "task-1"],
    ) == "ses_old_owner"
    assert EnvironmentRPCServer._request_session(
        ["complete", "ses_old_owner", "--outcome", "done"],
    ) == "ses_old_owner"
    assert EnvironmentRPCServer._request_session([
        "claims", "--acquire", "mncs-environment", "--paths",
        "mncs_env/claims.py", "--reason", "claim files", "ses_selected",
    ]) == "ses_selected"
    assert EnvironmentRPCServer._request_session([
        "claims", "--transfer-to", "ses_recipient", "--claim-id",
        "claim:mncs-environment", "ses_selected",
    ]) == "ses_selected"
    assert EnvironmentRPCServer._request_session([
        "scope-grant", "--campaign-id", "cmp_scope", "--repository",
        "mncs-environment", "--expected-authority-revision", "a" * 64,
        "--approval-reference", "owner-grant", "ses_selected",
    ]) == "ses_selected"
    assert EnvironmentRPCServer._request_session([
        "claim-recover", "--owner-session-id", "ses_prior_owner",
        "--campaign-id", "cmp_recovery", "ses_selected",
    ]) == "ses_selected"


def test_claim_acquisition_rpc_binds_trailing_session_after_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    project.mkdir(parents=True)
    token = "claim-acquisition-session-order-grant"
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            repositories={"environment": "mncs-environment"},
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(
            state_dir=tmp_path / "state",
            environment_path=tmp_path / "environment-source",
            rights_provenance_path=tmp_path / "rights-provenance",
        ),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="claim-acquisition-session-order",
        principal_id="principal-agent",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_environment",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = grant
    authorized_sessions: list[str] = []
    calls: list[list[str]] = []
    monkeypatch.setattr(server, "_grant", lambda _request, _peer: grant)
    monkeypatch.setattr(
        server, "_authorize_session",
        lambda session_id, _principal: authorized_sessions.append(session_id),
    )
    monkeypatch.setattr(server, "_auto_recover_same_operator_claim", lambda *a, **k: None)

    def run(argv: list[str], **_kwargs: object) -> SimpleNamespace:
        calls.append(argv)
        return SimpleNamespace(
            returncode=0,
            stdout='{"claim_id":"claim:mncs-environment:paths:example"}\n',
            stderr="",
        )

    monkeypatch.setattr("mncs_control_mcp.environment_rpc.subprocess.run", run)
    argv = [
        "claims", "--acquire", "mncs-environment", "--paths",
        "mncs_env/claims.py", "--reason", "claim exact paths", "ses_environment",
    ]
    response = server.dispatch({
        "grant": token,
        "request_id": "req_claim_acquisition_session_order",
        "argv": argv,
        "cwd": "/workspace/mncs-environment",
    }, peer_uid=0)

    assert response["ok"] is True
    assert authorized_sessions == ["ses_environment"]
    assert calls[0][-len(argv):] == argv
    assert EnvironmentRPCServer._request_session(argv) == "ses_environment"


def test_claim_recovery_refuses_a_live_former_owner_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    claim = {
        "claim_id": "claim:mncs-compiler",
        "version": 63,
        "status": "held",
        "repository": "mncs-compiler",
        "session_id": "ses_old_compiler",
        "consumer_id": "old-compiler-consumer",
        "scope": {"kind": "repository", "exclusive": True},
        "acquired_at": "2026-10-13T00:00:00+00:00",
        "expires_at": "2026-10-20T00:00:00+00:00",
    }

    class Store:
        def load_snapshot(self, session_id: str) -> dict:
            if session_id == "ses_new_campaign":
                return {
                    "authenticated_principal_id": "principal-test",
                    "campaign": {"identity": "cmp_recovery_test"},
                }
            return {"session_id": session_id}

        def read_claims(self) -> list[dict]:
            return [claim]

        def close(self) -> None:
            pass

    service = SimpleNamespace(
        state_dir=tmp_path / "state",
        _pkg=lambda: SimpleNamespace(claims=SimpleNamespace(
            active_claims=lambda _records: {claim["claim_id"]: claim},
            scopes_conflict=lambda left, right: "overlap" if left == right else "overlap",
            _alive=lambda _claim: True,
        )),
        _store=lambda _pkg: Store(),
        recover_claim=mock.Mock(),
    )
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=tmp_path,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=service,
        policy=object(),
        process_manager=SimpleNamespace(
            begin_claim_recovery=mock.Mock(),
            end_claim_recovery=mock.Mock(),
        ),
    )
    observation = {
        "jobs": [], "grants": [], "active_requests": 0,
        "current_request_processes_excluded": [],
        "processes": [{"pid": 777, "reason": "former-session-environment"}],
        "processes_examined": 4, "same_uid_processes_examined": 2,
        "host_boot_id": "00000000-0000-0000-0000-000000000000",
        "process_complete": True, "services": [], "user_units_examined": 1,
        "services_complete": True,
    }
    monkeypatch.setattr(
        server, "_recovery_liveness_snapshot",
        lambda **_kwargs: observation,
    )
    grant = _GrantRecord(
        grant_id="recovery-live-owner-test",
        principal_id="principal-test",
        host_root=tmp_path,
        sandbox_root="/workspace/environment",
        scope="project",
        uid=os.getuid(),
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    with pytest.raises(ControlError) as raised:
        server._perform_claim_recovery(
            {
                "session_id": "ses_new_campaign",
                "campaign_id": "cmp_recovery_test",
                "claim_id": "claim:mncs-compiler",
                "repository": "mncs-compiler",
                "owner_session_id": "ses_old_compiler",
                "owner_consumer_id": "old-compiler-consumer",
                "expected_version": 63,
                "approval_reference": "user-approval:test",
                "reason": "test blocked live owner",
            },
            record=grant,
            request_id="req_live_owner_recovery_test",
        )

    assert raised.value.code == "ENVIRONMENT_OWNER_EXECUTION_ACTIVE"
    service.recover_claim.assert_not_called()
    server.process_manager.end_claim_recovery.assert_called_once_with("mncs-compiler")
    assert "ses_old_compiler" not in server._fenced_sessions


def test_ordinary_claim_acquisition_builds_same_operator_worktree_recovery(
    tmp_path: Path,
) -> None:
    project = tmp_path / "mncs-compiler"
    checkout = project / ".worktrees" / "fresh-campaign"
    checkout.mkdir(parents=True)
    explicit_checkout = project / "nested" / "requested-worktree"
    explicit_checkout.mkdir(parents=True)
    repository = "mncs-compiler"
    owner_scope = {
        "kind": "repository", "repository": repository, "checkout": None,
        "branch": None, "paths": None, "exclusive": True,
    }
    claim = {
        "claim_id": "claim:mncs-compiler", "version": 7, "status": "held",
        "repository": repository, "session_id": "ses_old_owner",
        "consumer_id": "old-agent", "scope": owner_scope,
    }
    principal = "same-local-operator"
    requester_snapshot = {
        "session_id": "ses_requester",
        "authenticated_principal_id": principal,
        "campaign": {"identity": "cmp_fresh_compiler"},
        "workspace": {"root": str(project)},
        "selected_checkouts": {repository: {
            "path": str(checkout), "branch": "campaign/fresh", "clean": True,
        }},
    }
    owner_snapshot = {
        "session_id": "ses_old_owner",
        "authenticated_principal_id": principal,
    }

    class Store:
        def load_snapshot(self, session_id: str) -> dict:
            return requester_snapshot if session_id == "ses_requester" else owner_snapshot

        def read_claims(self) -> list[dict]:
            return [claim]

        def close(self) -> None:
            pass

    claims_api = SimpleNamespace(
        normalize_scope=lambda scope, repo: {
            "kind": scope.get("kind", "repository"),
            "repository": repo,
            "checkout": scope.get("checkout") if scope.get("kind") == "worktree" else None,
            "branch": scope.get("branch"),
            "paths": None,
            "exclusive": bool(scope.get("exclusive", scope.get("kind") == "repository")),
        },
        active_claims=lambda _records: {claim["claim_id"]: claim},
        scopes_conflict=lambda left, right: (
            "repository-wide scope overlaps every checkout"
            if right.get("kind") == "repository"
            else "same checkout" if left.get("checkout") == right.get("checkout") else None
        ),
    )
    verify_checkout = mock.Mock(return_value={
        "path": str(explicit_checkout), "branch": "campaign/explicit-target",
    })
    package = SimpleNamespace(
        claims=claims_api,
        workspace=SimpleNamespace(verify_registered_checkout=verify_checkout),
        sessions=SimpleNamespace(Session=lambda _store, _session: SimpleNamespace(
            effective_authority=lambda: {
                "writable": [repository], "protected_repositories": [],
            },
        )),
    )
    service = SimpleNamespace(
        state_dir=tmp_path / "state",
        _pkg=lambda: package,
        _store=lambda _pkg: Store(),
    )
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=tmp_path,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=service,
        policy=object(),
    )
    record = _GrantRecord(
        grant_id="same-principal-auto-recovery",
        principal_id=principal,
        host_root=project,
        sandbox_root="/workspace/mncs-compiler",
        scope="project",
        uid=os.getuid(),
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_requester",
    )
    server._perform_claim_recovery = mock.Mock(return_value={
        "status": "recovered", "claim": {"claim_id": "claim:mncs-compiler:worktree"},
    })

    result = server._auto_recover_same_operator_claim(
        ["claims", "ses_requester", "--acquire", repository],
        record=record,
        request_id="req_ordinary_claim",
    )

    assert result["status"] == "recovered"
    request = server._perform_claim_recovery.call_args.args[0]
    assert server._perform_claim_recovery.call_args.kwargs["request_id"] != "req_ordinary_claim"
    assert server._perform_claim_recovery.call_args.kwargs["current_request_id"] == "req_ordinary_claim"
    assert request["claim_id"] == claim["claim_id"]
    assert request["expected_version"] == claim["version"]
    assert request["recovery_basis"] == "same-principal-host-liveness"
    assert request["approval_reference"] is None
    assert request["owner_scope"] == owner_scope
    assert request["target_scope"] == {
        "kind": "worktree", "repository": repository,
        "checkout": str(checkout), "branch": "campaign/fresh",
        "paths": None, "exclusive": False,
    }
    explicit_result = server._auto_recover_same_operator_claim(
        ["claims", "ses_requester", "--acquire", repository,
         "--worktree", str(explicit_checkout), "--branch", "campaign/explicit-target"],
        record=record,
        request_id="req_explicit_worktree_claim",
    )
    assert explicit_result["status"] == "recovered"
    explicit_request = server._perform_claim_recovery.call_args.args[0]
    verify_checkout.assert_called_once_with(
        explicit_checkout,
        repository=repository,
        workspace_root=tmp_path,
        expected_repository_root=project,
    )
    assert explicit_request["target_scope"] == {
        "kind": "worktree", "repository": repository,
        "checkout": str(explicit_checkout), "branch": "campaign/explicit-target",
        "paths": None, "exclusive": False,
    }
    owner_snapshot["authenticated_principal_id"] = "another-operator"
    assert server._auto_recover_same_operator_claim(
        ["claims", "ses_requester", "--acquire", repository],
        record=record,
        request_id="req_foreign_owner_claim",
    ) is None
    assert server._perform_claim_recovery.call_count == 2


def test_ordinary_claim_acquisition_preserves_registered_local_project_identity(
    tmp_path: Path,
) -> None:
    project = tmp_path / "mncs-alpine"
    project.mkdir()
    repository = "mncs-alpine"
    principal = "same-local-operator"
    selected_identity = {
        "version_control": "none",
        "project_identity": "mncs.local-project:mncs-alpine",
        "content_digest": "sha256:" + "b" * 64,
        "checkout_identity": "local-checkout:current",
        "git_common_directory_identity": "local-project:mncs-alpine",
        "manifest_identity": "manifest-current",
    }
    owner_scope = {
        "kind": "project",
        "repository": repository,
        "checkout": str(project),
        "branch": None,
        "paths": None,
        "exclusive": False,
        **{**selected_identity, "content_digest": "sha256:" + "a" * 64},
    }
    claim = {
        "claim_id": "claim:mncs-alpine:project:former-owner",
        "version": 23,
        "status": "held",
        "repository": repository,
        "session_id": "ses_old_owner",
        "consumer_id": "local-agent",
        "scope": owner_scope,
    }
    requester_snapshot = {
        "session_id": "ses_requester",
        "authenticated_principal_id": principal,
        "campaign": {"identity": "cmp_mncs_alpine"},
        "workspace": {"root": str(tmp_path)},
        "selected_checkouts": {repository: {
            "path": str(project),
            "branch": None,
            "clean": True,
            **selected_identity,
        }},
    }
    owner_snapshot = {
        "session_id": "ses_old_owner",
        "authenticated_principal_id": principal,
    }

    class Store:
        def load_snapshot(self, session_id: str) -> dict:
            return requester_snapshot if session_id == "ses_requester" else owner_snapshot

        def read_claims(self) -> list[dict]:
            return [claim]

        def close(self) -> None:
            pass

    def normalize_scope(scope: dict | None, repo: str) -> dict:
        scope = dict(scope or {})
        kind = scope.get("kind", "repository")
        result = {
            "kind": kind,
            "repository": repo,
            "checkout": scope.get("checkout") if kind in {"worktree", "project"} else None,
            "branch": scope.get("branch"),
            "paths": scope.get("paths"),
            "exclusive": bool(scope.get("exclusive", kind == "repository")),
        }
        if kind == "project":
            result.update({
                key: scope[key] for key in (
                    "project_identity", "content_digest", "version_control",
                    "checkout_identity", "git_common_directory_identity",
                    "manifest_identity",
                )
            })
        return result

    claims_api = SimpleNamespace(
        normalize_scope=normalize_scope,
        active_claims=lambda _records: {claim["claim_id"]: claim},
        scopes_conflict=lambda left, right: (
            "same registered local project identity"
            if left.get("repository") == right.get("repository")
            and left.get("project_identity") == right.get("project_identity")
            else None
        ),
    )
    package = SimpleNamespace(
        claims=claims_api,
        sessions=SimpleNamespace(Session=lambda _store, _session: SimpleNamespace(
            effective_authority=lambda: {
                "writable": [repository], "protected_repositories": [],
            },
        )),
    )
    service = SimpleNamespace(
        state_dir=tmp_path / "state",
        _pkg=lambda: package,
        _store=lambda _pkg: Store(),
    )
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=tmp_path,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=service,
        policy=object(),
    )
    record = _GrantRecord(
        grant_id="same-principal-auto-recovery",
        principal_id=principal,
        host_root=project,
        sandbox_root="/workspace/mncs-alpine",
        scope="project",
        uid=os.getuid(),
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_requester",
    )
    server._perform_claim_recovery = mock.Mock(return_value={
        "status": "recovered", "claim": {"claim_id": claim["claim_id"]},
    })

    result = server._auto_recover_same_operator_claim(
        ["claims", "ses_requester", "--acquire", repository],
        record=record,
        request_id="req_nongit_project_claim",
    )

    assert result["status"] == "recovered"
    request = server._perform_claim_recovery.call_args.args[0]
    assert request["claim_id"] == claim["claim_id"]
    assert request["expected_version"] == 23
    assert request["owner_scope"] == owner_scope
    assert request["target_scope"] == {
        "kind": "project",
        "repository": repository,
        "checkout": str(project),
        "branch": None,
        "paths": None,
        "exclusive": False,
        **selected_identity,
    }

    server._perform_claim_recovery.reset_mock()
    requester_snapshot["selected_checkouts"][repository].pop("manifest_identity")
    assert server._auto_recover_same_operator_claim(
        ["claims", "ses_requester", "--acquire", repository],
        record=record,
        request_id="req_nongit_project_missing_identity",
    ) is None
    server._perform_claim_recovery.assert_not_called()


def test_path_claim_recovery_keeps_requested_scope_and_ignores_disjoint_claims(
    tmp_path: Path,
) -> None:
    repository = "mncs-environment"
    project = tmp_path / repository
    checkout = project / ".worktrees" / "fresh-campaign"
    checkout.mkdir(parents=True)
    principal = "same-local-operator"
    target_file = "mncs_env/capability_intelligence.py"
    unrelated_file = "mncs_env/sessions.py"
    first_claim = {
        "claim_id": "claim:mncs-environment:paths:target",
        "version": 4,
        "status": "held",
        "repository": repository,
        "session_id": "ses_old_owner",
        "consumer_id": "old-agent",
        "scope": {
            "kind": "paths", "repository": repository,
            "checkout": None, "branch": None,
            "paths": [target_file], "exclusive": False,
        },
    }
    unrelated_claim = {
        "claim_id": "claim:mncs-environment:paths:unrelated",
        "version": 2,
        "status": "held",
        "repository": repository,
        "session_id": "ses_old_owner",
        "consumer_id": "old-agent",
        "scope": {
            "kind": "paths", "repository": repository,
            "checkout": None, "branch": None,
            "paths": [unrelated_file], "exclusive": False,
        },
    }
    live_claims = {
        first_claim["claim_id"]: first_claim,
        unrelated_claim["claim_id"]: unrelated_claim,
    }

    def normalize_scope(scope: dict[str, Any], repo: str) -> dict[str, Any]:
        paths = scope.get("paths")
        return {
            "kind": scope.get("kind", "repository"),
            "repository": repo,
            "checkout": scope.get("checkout"),
            "branch": scope.get("branch"),
            "paths": sorted(set(paths)) if paths is not None else None,
            "exclusive": bool(scope.get("exclusive", False)),
        }

    def scopes_conflict(left: dict[str, Any], right: dict[str, Any]) -> str | None:
        if left.get("repository") != right.get("repository"):
            return None
        if left.get("kind") == "repository" or right.get("kind") == "repository":
            return "repository-wide overlap"
        left_paths, right_paths = left.get("paths"), right.get("paths")
        if left.get("kind") == "paths" or right.get("kind") == "paths":
            if left_paths is None or right_paths is None or set(left_paths) & set(right_paths):
                return "repository-relative paths overlap"
            return None
        if left.get("checkout") == right.get("checkout"):
            if left_paths is None or right_paths is None or set(left_paths) & set(right_paths):
                return "same checkout overlaps"
            return None
        if left.get("branch") == right.get("branch"):
            if left_paths is None or right_paths is None or set(left_paths) & set(right_paths):
                return "same branch overlaps"
        return None

    requester_snapshot = {
        "session_id": "ses_requester",
        "authenticated_principal_id": principal,
        "campaign": {"identity": "cmp_path_claim_recovery"},
        "workspace": {"root": str(tmp_path)},
        "selected_checkouts": {},
    }
    owner_snapshot = {"authenticated_principal_id": principal}

    class Store:
        def load_snapshot(self, session_id: str) -> dict[str, Any]:
            return requester_snapshot if session_id == "ses_requester" else owner_snapshot

        def read_claims(self) -> list[dict[str, Any]]:
            return list(live_claims.values())

        def close(self) -> None:
            pass

    claims_api = SimpleNamespace(
        normalize_scope=normalize_scope,
        active_claims=lambda _records: live_claims,
        scopes_conflict=scopes_conflict,
    )
    package = SimpleNamespace(
        claims=claims_api,
        workspace=SimpleNamespace(verify_registered_checkout=mock.Mock(return_value={
            "path": str(checkout), "branch": "campaign/fresh",
        })),
        sessions=SimpleNamespace(Session=lambda _store, _session: SimpleNamespace(
            effective_authority=lambda: {
                "writable": [repository], "protected_repositories": [],
            },
        )),
    )
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=tmp_path,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(
            state_dir=tmp_path / "state",
            _pkg=lambda: package,
            _store=lambda _pkg: Store(),
        ),
        policy=object(),
    )
    record = _GrantRecord(
        grant_id="same-principal-auto-recovery",
        principal_id=principal,
        host_root=project,
        sandbox_root=f"/workspace/{repository}",
        scope="project",
        uid=os.getuid(),
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_requester",
    )
    server._perform_claim_recovery = mock.Mock(return_value={
        "status": "recovered", "claim": {"claim_id": first_claim["claim_id"]},
    })
    paths = ["docs/PROJECTIONS.md", target_file, "tests/test_capability_intelligence.py"]

    recovered = server._auto_recover_same_operator_claim(
        ["claims", "ses_requester", "--acquire", repository,
         "--worktree", str(checkout), "--branch", "campaign/fresh",
         "--paths", *paths],
        record=record,
        request_id="req_path_scoped_recovery",
    )

    assert recovered["status"] == "recovered"
    request = server._perform_claim_recovery.call_args.args[0]
    assert request["claim_id"] == first_claim["claim_id"]
    assert request["expected_version"] == first_claim["version"]
    assert request["target_scope"] == {
        "kind": "worktree", "repository": repository,
        "checkout": str(checkout), "branch": "campaign/fresh",
        "paths": sorted(paths), "exclusive": False,
    }

    path_only_recovery = server._auto_recover_same_operator_claim(
        ["claims", "ses_requester", "--acquire", repository,
         "--paths", *paths],
        record=record,
        request_id="req_repository_path_recovery",
    )
    assert path_only_recovery["status"] == "recovered"
    assert server._perform_claim_recovery.call_args.args[0]["target_scope"] == {
        "kind": "paths", "repository": repository,
        "checkout": None, "branch": None,
        "paths": sorted(paths), "exclusive": False,
    }

    # A whole-worktree request still overlaps both held path claims, so it
    # remains blocked instead of silently recovering either broader scope.
    broad_request = server._auto_recover_same_operator_claim(
        ["claims", "ses_requester", "--acquire", repository,
         "--worktree", str(checkout), "--branch", "campaign/fresh"],
        record=record,
        request_id="req_broad_recovery",
    )
    assert broad_request is None
    assert server._perform_claim_recovery.call_count == 2


def test_same_operator_recovery_uses_host_liveness_and_narrows_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = "mncs-compiler"
    checkout = tmp_path / "mncs-compiler" / ".worktrees" / "recovered"
    checkout.mkdir(parents=True)
    owner_scope = {
        "kind": "repository", "repository": repository, "checkout": None,
        "branch": None, "paths": None, "exclusive": True,
    }
    target_scope = {
        "kind": "worktree", "repository": repository,
        "checkout": str(checkout), "branch": "campaign/recovered",
        "paths": None, "exclusive": False,
    }
    claim = {
        "claim_id": "claim:mncs-compiler", "version": 7, "status": "held",
        "repository": repository, "session_id": "ses_old_owner",
        "consumer_id": "old-agent", "scope": owner_scope,
    }

    class Store:
        def load_snapshot(self, session_id: str) -> dict:
            if session_id == "ses_new_owner":
                return {
                    "authenticated_principal_id": "same-operator",
                    "campaign": {"identity": "cmp_new_compiler"},
                }
            return {"authenticated_principal_id": "same-operator"}

        def read_claims(self) -> list[dict]:
            return [claim]

        def close(self) -> None:
            pass

    claims_api = SimpleNamespace(
        active_claims=lambda _records: {claim["claim_id"]: claim},
        scopes_conflict=lambda left, right: (
            "repository-wide scope overlaps every checkout"
            if left.get("kind") == "repository" or right.get("kind") == "repository"
            else "same checkout" if left.get("checkout") == right.get("checkout") else None
        ),
        _alive=lambda _claim: True,
    )
    service = SimpleNamespace(
        state_dir=tmp_path / "state",
        _pkg=lambda: SimpleNamespace(claims=claims_api),
        _store=lambda _pkg: Store(),
        recover_claim=mock.Mock(return_value={
            "status": "recovered", "claim": {"claim_id": "claim:scoped"},
        }),
    )
    process_manager = SimpleNamespace(
        begin_claim_recovery=mock.Mock(),
        end_claim_recovery=mock.Mock(),
    )
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=tmp_path,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=service,
        policy=object(),
        process_manager=process_manager,
    )
    record = _GrantRecord(
        grant_id="fresh-session-grant", principal_id="same-operator",
        host_root=tmp_path / "mncs-compiler",
        sandbox_root="/workspace/mncs-compiler", scope="project",
        uid=os.getuid(), expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    observation = {
        "jobs": [], "grants": [], "active_requests": 0,
        "current_request_processes_excluded": [],
        "processes": [], "processes_examined": 12,
        "same_uid_processes_examined": 4,
        "host_boot_id": "00000000-0000-0000-0000-000000000000",
        "process_complete": True, "services": [], "user_units_examined": 3,
        "services_complete": True, "resident_services": [],
        "process_diagnostics": {
            "operator_approved_resident_agent_hosts": [],
        },
    }
    liveness_calls: list[dict[str, object]] = []

    def observe_liveness(**kwargs: object) -> dict[str, object]:
        liveness_calls.append(kwargs)
        return observation

    monkeypatch.setattr(server, "_recovery_liveness_snapshot", observe_liveness)
    monkeypatch.setattr(server, "_proc_start_ticks", lambda _pid: "1200")
    monkeypatch.setattr(server, "_revoke_owner_session_grants", lambda _owner: 0)

    result = server._perform_claim_recovery(
        {
            "session_id": "ses_new_owner", "campaign_id": "cmp_new_compiler",
            "claim_id": claim["claim_id"], "repository": repository,
            "owner_session_id": claim["session_id"],
            "owner_consumer_id": claim["consumer_id"],
            "expected_version": claim["version"],
            "owner_scope": owner_scope, "target_scope": target_scope,
            "recovery_basis": "same-principal-host-liveness",
            "approval_reference": None, "reason": "resume abandoned work",
        },
        record=record,
        request_id="req_auto_recover_scope",
        current_request_id="req_outer_environment_rpc",
    )

    assert result["status"] == "recovered"
    assert len(liveness_calls) == 2
    assert all(
        call["current_request_id"] == "req_outer_environment_rpc"
        for call in liveness_calls
    )
    assert all(call["allow_persistent_codex_daemon"] is False for call in liveness_calls)
    assert service.recover_claim.call_args.kwargs["request_id"] == "req_auto_recover_scope"
    authorization = service.recover_claim.call_args.kwargs["authorization"]
    assert authorization["schema_version"] == "mncs.environment.control-owner-claim-recovery/3"
    assert authorization["recovery_basis"] == "same-principal-host-liveness"
    assert authorization["operator_approval_reference"] is None
    assert authorization["owner_scope"] == owner_scope
    assert authorization["target_scope"] == target_scope
    assert authorization["host_observation"]["complete"] is True
    process_manager.begin_claim_recovery.assert_called_once_with(repository)
    process_manager.end_claim_recovery.assert_called_once_with(repository)

    server._perform_claim_recovery(
        {
            "session_id": "ses_new_owner", "campaign_id": "cmp_new_compiler",
            "claim_id": claim["claim_id"], "repository": repository,
            "owner_session_id": claim["session_id"],
            "owner_consumer_id": claim["consumer_id"],
            "expected_version": claim["version"],
            "owner_scope": owner_scope, "target_scope": target_scope,
            "recovery_basis": "operator-approved-config",
            "approval_reference": "user-approval:exact-fixture-recovery",
            "reason": "operator approved this exact claim transition",
        },
        record=record,
        request_id="req_operator_recover_scope",
        current_request_id="req_outer_environment_rpc",
    )
    assert all(
        call["allow_persistent_codex_daemon"] is True
        for call in liveness_calls[2:]
    )
    operator_authorization = service.recover_claim.call_args.kwargs["authorization"]
    assert operator_authorization["recovery_basis"] == "operator-approved-config"
    assert process_manager.begin_claim_recovery.call_count == 2
    assert process_manager.end_claim_recovery.call_count == 2

    observation["processes"] = [{
        "pid": 77103,
        "ppid": 1466,
        "start_ticks": "25112",
        "comm": "codex",
        "reason": "former-session-authenticated-client",
    }]
    observation["process_diagnostics"][
        "operator_approved_resident_agent_hosts"
    ] = [{"pid": 77103, "start_ticks": "25112"}]
    with pytest.raises(ControlError) as active_error:
        server._perform_claim_recovery(
            {
                "session_id": "ses_new_owner",
                "campaign_id": "cmp_new_compiler",
                "claim_id": claim["claim_id"],
                "repository": repository,
                "owner_session_id": claim["session_id"],
                "owner_consumer_id": claim["consumer_id"],
                "expected_version": claim["version"],
                "owner_scope": owner_scope,
                "target_scope": target_scope,
                "recovery_basis": "operator-approved-config",
                "approval_reference": "user-approval:exact-fixture-recovery",
                "reason": "operator approved this exact claim transition",
            },
            record=record,
            request_id="req_operator_recover_active_scope",
            current_request_id="req_outer_environment_rpc",
        )
    assert active_error.value.code == "ENVIRONMENT_OWNER_EXECUTION_ACTIVE"
    assert active_error.value.details["recovery_basis"] == "operator-approved-config"
    assert active_error.value.details["persistent_agent_exemption_enabled"] is True
    assert active_error.value.details["approved_persistent_agent_hosts"] == 1


def test_rpc_accepts_bounded_campaign_metadata_and_rejects_oversized_arguments(
    tmp_path: Path,
) -> None:
    root = tmp_path / "project"
    root.mkdir()
    server = EnvironmentRPCServer(
        ControlConfig(
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="campaign-metadata-bound",
        principal_id="principal-test",
        host_root=root,
        sandbox_root="/workspace/project",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    evidence = json.dumps(
        [
            {
                "identity": f"ev_rpc_{index:02d}",
                "repository": "mncs-environment",
                "commit": f"{index + 1:040x}",
                "path": f"tests/{'x' * 120}_evidence_{index:03d}.json",
                "sha256": f"{index + 1:064x}",
            }
            for index in range(100)
        ],
        separators=(",", ":"),
    )
    assert 32 * 1024 < len(evidence.encode("utf-8")) <= MAX_ARGUMENT_BYTES

    translated = server._translate_argv(
        ["checkpoint", "ses_test", "--campaign-evidence-json", evidence],
        root,
        grant,
    )

    assert translated[-1] == evidence
    with pytest.raises(ControlError, match="Environment argv is invalid"):
        server._translate_argv(
            [
                "checkpoint",
                "ses_test",
                "--campaign-evidence-json",
                "x" * (MAX_ARGUMENT_BYTES + 1),
            ],
            root,
            grant,
        )


def test_project_campaign_entry_maps_only_the_granted_repository_workspace(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    definition_path = project / "tests" / "fixtures" / "entry.json"
    definition_path.parent.mkdir(parents=True)
    definition_path.write_text(json.dumps({
        "workspace_scope": {"repositories": ["mncs-environment"]},
    }), encoding="utf-8")
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="project-campaign-entry-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    translated = server._translate_argv(
        ["enter", "--definition", "tests/fixtures/entry.json",
         "--campaign-id", "cmp_test"],
        project,
        grant,
    )

    assert translated == [
        "enter", "--definition", str(definition_path), "--campaign-id", "cmp_test",
        "--workspace", str(workspace),
    ]


def test_project_entry_selects_project_default_definition(tmp_path: Path) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    config = project / ".mncs"
    config.mkdir(parents=True)
    (config / "environment.json").write_text(json.dumps({
        "workspace_root": "../..",
        "workspace_scope": {
            "kind": "workspace",
            "repositories": ["mncs-environment", "mncs-language"],
        },
    }), encoding="utf-8")
    project_definition = config / "project-environment.json"
    project_definition.write_text(json.dumps({
        "workspace_scope": {"repositories": ["mncs-environment"]},
    }), encoding="utf-8")
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="project-default-entry-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    translated = server._translate_argv(
        ["enter", "--campaign-id", "cmp_test"], project, grant,
    )

    assert translated == [
        "enter", "--campaign-id", "cmp_test",
        "--definition", str(project_definition),
        "--workspace", str(workspace),
    ]


def test_project_entry_passes_the_definition_from_the_selected_worktree(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-compiler"
    checkout = project / ".worktrees" / "selected"
    config = checkout / ".mncs"
    config.mkdir(parents=True)
    definition = config / "environment.json"
    definition.write_text(json.dumps({
        "name": "mncs-compiler-local-development",
        "working_checkout": "current",
        "workspace_scope": {
            "kind": "workspace",
            "repositories": ["mncs-compiler"],
        },
    }), encoding="utf-8")
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="project-selected-worktree-entry",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-compiler",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    translated = server._translate_argv(
        ["enter", "--campaign-id", "cmp_test"], checkout, grant,
    )

    assert translated == [
        "enter", "--campaign-id", "cmp_test",
        "--definition", str(definition),
        "--workspace", str(workspace),
    ]


def test_project_entry_rejects_a_symlinked_local_environment_definition(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-compiler"
    config = project / ".mncs"
    config.mkdir(parents=True)
    outside_definition = tmp_path / "outside.json"
    outside_definition.write_text(json.dumps({
        "workspace_scope": {"repositories": ["mncs-compiler"]},
    }), encoding="utf-8")
    (config / "environment.json").symlink_to(outside_definition)
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="project-local-entry-symlink",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-compiler",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    with pytest.raises(ControlError, match="regular file") as raised:
        server._translate_argv(["enter"], project, grant)

    assert raised.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"


def test_project_default_environment_definition_rejects_symlink(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    config = project / ".mncs"
    config.mkdir(parents=True)
    outside_definition = tmp_path / "outside.json"
    outside_definition.write_text(json.dumps({
        "workspace_scope": {"repositories": ["mncs-environment"]},
    }), encoding="utf-8")
    (config / "project-environment.json").symlink_to(outside_definition)
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="project-default-entry-symlink-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    with pytest.raises(ControlError, match="must be a regular file") as raised:
        server._translate_argv(["enter"], project, grant)

    assert raised.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"


def test_project_campaign_entry_rejects_definition_scope_widening(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    definition_path = project / "entry.json"
    project.mkdir(parents=True)
    definition_path.write_text(json.dumps({
        "workspace_scope": {"repositories": ["mncs-environment", "mncs-language"]},
    }), encoding="utf-8")
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="project-campaign-entry-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    with pytest.raises(ControlError, match="declared protected toolchains") as raised:
        server._translate_argv(
            ["enter", "--definition", "entry.json", "--campaign-id", "cmp_test"],
            project,
            grant,
        )

    assert raised.value.code == "ENVIRONMENT_AUTHORITY_DENIED"


def test_project_campaign_entry_maps_single_checkout_inside_grant(
    tmp_path: Path,
) -> None:
    projects = tmp_path / "projects"
    project = projects / "mncs-compiler"
    campaign_root = project / ".worktrees" / "native-app-readiness"
    checkout = campaign_root / "mncs-compiler"
    checkout.mkdir(parents=True)
    (checkout / ".git").write_text("gitdir: /sandbox/admin\n", encoding="utf-8")
    definition = campaign_root / "environment.json"
    definition.write_text(json.dumps({
        "name": "mncs-compiler-campaign",
        "forbidden_actions": ["delete"],
        "workspace_scope": {
            "kind": "campaign",
            "selection": "explicit",
            "max_directories": 4,
        },
        "intent": {
            "repositories": ["mncs-compiler"],
            "protected_repositories": ["mncs-memory"],
        },
    }), encoding="utf-8")
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=projects,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="project-campaign-root-entry",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-compiler",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    translated = server._translate_argv(
        ["enter", "--definition",
         "/workspace/mncs-compiler/.worktrees/native-app-readiness/environment.json",
         "--campaign-id", "cmp_test"],
        project,
        grant,
    )

    assert translated == [
        "enter", "--definition", str(definition), "--campaign-id", "cmp_test",
        "--workspace", str(campaign_root),
    ]

    # Any second repository checkout would widen discovery beyond the grant.
    sibling = campaign_root / "mncs-language"
    sibling.mkdir()
    (sibling / ".git").write_text("gitdir: /sandbox/language\n", encoding="utf-8")
    with pytest.raises(ControlError, match="may select only its granted repository") as raised:
        server._translate_argv(
            ["enter", "--definition",
             "/workspace/mncs-compiler/.worktrees/native-app-readiness/environment.json",
             "--campaign-id", "cmp_test"],
            project,
            grant,
        )
    assert raised.value.code == "ENVIRONMENT_AUTHORITY_DENIED"


def test_project_grant_returns_authenticated_campaign_capsule(tmp_path: Path) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    (project / ".worktrees" / "gatec").mkdir(parents=True)
    calls: list[tuple[str, str | None, str | None, str | None]] = []

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        authenticated_principal_id = "principal-test"

        def campaign_continuation(
            self, repository: str, campaign_id: str | None = None,
            task_identity: str | None = None,
            *, session_id: str | None = None,
        ):
            calls.append((repository, campaign_id, task_identity, session_id))
            if session_id is not None:
                return {
                    "schema_version": "mncs.control.campaign-continuation/1",
                    "repository": repository,
                    "campaign_id": "cmp_test",
                    "status": "ready",
                    "selected_session_id": session_id,
                    "selection_basis": "authenticated-exact-session-link",
                    "continuations": [{
                        "session_id": session_id,
                        "campaign_id": "cmp_test",
                        "campaign_session_ids": [session_id],
                        "lifecycle": "active",
                        "project_reference": {
                            "status": "linked",
                            "basis": ["campaign.work_intent.repositories"],
                        },
                    }],
                    "continuations_count": 1,
                    "continuations_truncated": False,
                }
            return {
                "schema_version": "mncs.control.campaign-continuation/1",
                "repository": repository,
                "campaign_id": campaign_id,
                "status": "ready" if task_identity is not None else "ambiguous",
                **({"task_selector": {"status": "resolved",
                                      "campaign_id": "cmp_test",
                                      "session_id": "ses_one"},
                    "selected_session_id": "ses_two",
                    "selection_basis": "authenticated-project-environment-definition"}
                   if task_identity is not None else {}),
                "continuations": [
                    {"session_id": "ses_one", "campaign_id": "cmp_test"},
                    {"session_id": "ses_two", "campaign_id": "cmp_test"},
                ],
            }

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    token = "project-continuation-capability"
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = _GrantRecord(
        grant_id="project-continuation-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    request = {
        "grant": token,
        "request_id": "req_project_campaign_capsule",
        "argv": ["continuation"],
        "cwd": "/workspace/mncs-environment",
    }

    response = server.dispatch(request, peer_uid=0)
    replay = server.dispatch(request, peer_uid=0)

    assert response["ok"] is True
    assert response == replay
    assert response["result"]["exit_code"] == 0
    capsule = json.loads(response["result"]["stdout"])
    assert capsule["status"] == "ambiguous"
    assert [item["session_id"] for item in capsule["continuations"]] == [
        "ses_one", "ses_two",
    ]
    assert calls == [("mncs-environment", None, None, None)]

    selected = server.dispatch({
        **request,
        "request_id": "req_project_campaign_selected",
        "argv": ["continuation", "--campaign-id=cmp_test"],
    }, peer_uid=0)
    assert json.loads(selected["result"]["stdout"])["campaign_id"] == "cmp_test"
    assert calls == [
        ("mncs-environment", None, None, None),
        ("mncs-environment", "cmp_test", None, None),
    ]

    selected_by_task = server.dispatch({
        **request,
        "request_id": "req_project_campaign_task_selector",
        "argv": ["continuation", "--task-identity=durable-task-key"],
    }, peer_uid=0)
    assert selected_by_task["ok"] is True
    task_capsule = json.loads(selected_by_task["result"]["stdout"])
    assert task_capsule["status"] == "task-selector-session-mismatch"
    assert "selected_session_id" not in task_capsule
    assert task_capsule["task_selector"] == {
        "status": "resolved",
        "campaign_id": "cmp_test",
        "session_id": "ses_one",
    }
    assert calls[-1] == ("mncs-environment", None, "durable-task-key", None)

    selected_by_session = server.dispatch({
        **request,
        "request_id": "req_project_campaign_exact_session",
        "argv": ["continuation", "--session-id=ses_one"],
    }, peer_uid=0)
    assert selected_by_session["ok"] is True
    exact_capsule = json.loads(selected_by_session["result"]["stdout"])
    assert exact_capsule["status"] == "ready"
    assert exact_capsule["selected_session_id"] == "ses_one"
    assert exact_capsule["selection_basis"] == "authenticated-exact-session-link"
    assert calls[-1] == ("mncs-environment", None, None, "ses_one")


def test_exact_session_continuation_survives_removed_project_environment_definition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-control-mcp"
    checkout_path = project / ".worktrees" / "campaign"
    checkout_path.mkdir(parents=True)
    checkout = {
        "repository": "mncs-control-mcp",
        "path": str(checkout_path),
        "repository_root": str(project),
        "workspace_root": str(workspace),
        "git_common_directory": str(project / ".git"),
        "checkout_identity": "checkout-current-campaign",
        "git_common_directory_identity": "git-common-control",
        "branch": "campaign/resumable-session",
        "head": "a" * 40,
    }
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    record = _GrantRecord(
        grant_id="exact-session-continuation-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-control-mcp",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    monkeypatch.setattr(
        server, "_project_repository", lambda *_args, **_kwargs: "mncs-control-mcp",
    )
    monkeypatch.setattr(
        server, "_registered_project_checkout", lambda *_args, **_kwargs: checkout,
    )
    monkeypatch.setattr(
        server,
        "_project_environment_identity",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("exact session continuation must not need the removed definition")
        ),
    )

    class Environment:
        authenticated_principal_id = "principal-test"

        @staticmethod
        def _pkg():
            return SimpleNamespace(entry=SimpleNamespace(
                _working_checkout_matches_snapshot=lambda snapshot, requested: (
                    snapshot.get("selected_checkouts", {})
                    .get("mncs-control-mcp", {})
                    .get("checkout_identity") == requested.get("checkout_identity")
                ),
            ))

        @staticmethod
        def campaign_continuation(
            repository, campaign_id=None, task_identity=None, *, session_id=None,
            working_checkout=None, definition_id=None, workspace_root=None,
        ):
            assert repository == "mncs-control-mcp"
            assert session_id == "ses_previous_campaign"
            assert working_checkout == checkout
            assert definition_id is None
            assert workspace_root is None
            return {
                "schema_version": "mncs.control.campaign-continuation/1",
                "repository": repository,
                "campaign_id": "cmp_previous_campaign",
                "status": "ready",
                "continuations_count": 1,
                "continuations_truncated": False,
                "continuations": [{
                    "session_id": session_id,
                    "definition_id": "env_removed_task_definition",
                    "workspace_root": str(workspace),
                    "selected_checkout": checkout,
                    "lifecycle": "active",
                    "project_reference": {
                        "status": "linked",
                        "basis": ["campaign.work_intent.repositories"],
                    },
                    "claim_ids": [],
                    "claims": [],
                    "claims_truncated": False,
                }],
            }

    server.environment_service = Environment()
    response = server._campaign_continuation(
        record,
        ["continuation", "--session-id=ses_previous_campaign"],
        "req_exact_session_survives_removed_definition",
        cwd=checkout_path,
    )

    assert response["ok"] is True
    projected = json.loads(response["result"]["stdout"])
    assert projected["status"] == "ready"
    assert projected["selected_session_id"] == "ses_previous_campaign"
    assert projected["selection_basis"] == "authenticated-exact-session-link"
    assert record.bound_session_id == "ses_previous_campaign"


def test_exact_non_git_session_continuation_ignores_current_definition_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-alpine"
    (project / ".mncs").mkdir(parents=True)
    (project / ".mncs" / "project.json").write_text(json.dumps({
        "schema_version": "mncs-family.repository-manifest/v0alpha1",
        "repository": "mncs-alpine",
        "environment_registration": {
            "kind": "non-git-project",
            "identity": "mncs.local-project:mncs-alpine",
        },
        "contracts": {
            "consumes": [{"contract": "mncs-doctor.projection-health"}],
        },
    }), encoding="utf-8")
    (project / ".mncs" / "project-environment.json").write_text(json.dumps({
        "workspace_scope": {
            "kind": "workspace",
            "repositories": ["mncs-alpine", "mncs-doctor"],
        },
        "intent": {
            "repositories": ["mncs-alpine"],
            "protected_repositories": ["mncs-doctor"],
        },
    }), encoding="utf-8")
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    record = _GrantRecord(
        grant_id="non-git-exact-session-continuation-grant",
        principal_id="principal-test",
        host_root=workspace,
        sandbox_root="/workspace",
        scope="workspace",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    monkeypatch.setattr(
        server, "_registered_project_checkout", lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr(
        server,
        "_project_environment_identity",
        lambda *_args, **_kwargs: ("env_current_definition", str(project)),
    )

    class Environment:
        authenticated_principal_id = "principal-test"

        @staticmethod
        def campaign_continuation(
            repository, campaign_id=None, task_identity=None, *, session_id=None,
        ):
            assert repository == "mncs-alpine"
            assert campaign_id == "cmp_local_project"
            assert session_id in {"ses_previous_local", "ses_unlinked_local"}
            linked = session_id == "ses_previous_local"
            return {
                "schema_version": "mncs.control.campaign-continuation/1",
                "repository": repository,
                "campaign_id": campaign_id,
                "status": "ready",
                "continuations_count": 1,
                "continuations_truncated": False,
                "continuations": [{
                    "session_id": session_id,
                    "definition_id": "env_previous_definition",
                    "workspace_root": str(workspace),
                    "lifecycle": "active",
                    "project_reference": {
                        "status": "linked" if linked else "unlinked",
                        "basis": ["campaign.work_intent.repositories"],
                    },
                    "claim_ids": [],
                    "claims": [],
                    "claims_truncated": False,
                }],
            }

    server.environment_service = Environment()
    response = server._campaign_continuation(
        record,
        ["continuation", "--campaign-id=cmp_local_project",
         "--session-id=ses_previous_local"],
        "req_exact_non_git_session_survives_definition_change",
        cwd=project,
    )

    assert response["ok"] is True
    projected = json.loads(response["result"]["stdout"])
    assert projected["status"] == "ready"
    assert projected["selected_session_id"] == "ses_previous_local"
    assert projected["selection_basis"] == "authenticated-exact-session-link"
    assert record.bound_session_id == "ses_previous_local"

    unlinked_response = server._campaign_continuation(
        record,
        ["continuation", "--campaign-id=cmp_local_project",
         "--session-id=ses_unlinked_local"],
        "req_exact_non_git_unlinked_session_rejected",
        cwd=project,
    )
    assert unlinked_response["ok"] is True
    unlinked = json.loads(unlinked_response["result"]["stdout"])
    assert unlinked["status"] == "ready"
    assert "selected_session_id" not in unlinked
    assert unlinked["project_selection"]["reason"] == "project-context-not-linked"


def test_artifact_read_is_bound_to_environment_selected_project_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    project.mkdir(parents=True)
    compiler_project = workspace / "mncs-compiler"
    compiler_project.mkdir(parents=True)
    authorized_sessions: list[tuple[str, str]] = []

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        authenticated_principal_id = "principal-agent"

        def campaign_continuation(self, repository: str, campaign_id: str | None = None):
            assert repository == "mncs-environment"
            assert campaign_id == "cmp_test"
            return {"status": "ready", "campaign_id": campaign_id}

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            repositories={
                "environment": "mncs-environment",
                "compiler": "mncs-compiler",
            },
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    token = "artifact-read-session-bound-grant"
    record = _GrantRecord(
        grant_id="artifact-read-session-bound-grant",
        principal_id="principal-agent",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = record
    compiler_token = "artifact-read-compiler-native-application-grant"
    compiler_record = _GrantRecord(
        grant_id="artifact-read-compiler-native-application-grant",
        principal_id="principal-agent",
        host_root=compiler_project,
        sandbox_root="/workspace/mncs-compiler",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "compiler-grant",
        bound_session_id="ses_compiler",
    )
    server._grants[hashlib.sha256(compiler_token.encode()).hexdigest()] = compiler_record
    selected_session = ["ses_selected"]
    monkeypatch.setattr(
        server, "_select_project_campaign_context",
        lambda _capsule, _record, _project: {
            "status": "ready",
            "campaign_id": "cmp_test",
            "selected_session_id": selected_session[0],
            "selection_basis": "authenticated-project-environment-definition",
        },
    )
    monkeypatch.setattr(
        server, "_authorize_session",
        lambda session_id, principal_id: authorized_sessions.append(
            (session_id, principal_id)
        ),
    )
    calls = []
    monkeypatch.setattr(
        "mncs_control_mcp.environment_rpc.subprocess.run",
        lambda argv, **kwargs: calls.append((argv, kwargs)) or SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"content_base64": "A" * 1_398_104}) + "\n",
            stderr="",
        ),
    )
    base = {
        "grant": token,
        "cwd": "/workspace/mncs-environment",
    }
    capability = "mncs-system-monitor:system-resource-sample"
    binding_id = "cap_" + "a" * 16
    before_selection = server.dispatch({
        **base,
        "request_id": "req_artifact_read_before_selection",
        "argv": ["artifact-read", "ses_selected", capability, binding_id,
                 "system-resource-sample.json"],
    }, peer_uid=0)
    assert before_selection["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert not calls

    continuation = server.dispatch({
        **base,
        "request_id": "req_artifact_read_select_session",
        "argv": ["continuation", "--campaign-id=cmp_test"],
    }, peer_uid=0)
    assert continuation["ok"] is True
    assert record.bound_session_id == "ses_selected"
    assert authorized_sessions == []

    wrong_session = server.dispatch({
        **base,
        "request_id": "req_artifact_read_wrong_session",
        "argv": ["artifact-read", "ses_other", capability, binding_id,
                 "system-resource-sample.json"],
    }, peer_uid=0)
    assert wrong_session["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert not calls

    read_result = server.dispatch({
        **base,
        "request_id": "req_artifact_read_selected_session",
        "argv": ["artifact-read", "ses_selected", capability, binding_id,
                 "system-resource-sample.json"],
    }, peer_uid=0)
    assert read_result["ok"] is True
    assert read_result["result"]["exit_code"] == 0
    assert len(read_result["result"]["stdout"].encode()) > MAX_RESPONSE_BYTES // 2
    assert len(json.dumps(read_result, separators=(",", ":")).encode()) < MAX_RESPONSE_BYTES
    assert calls[0][0][-5:] == [
        "artifact-read", "ses_selected", capability, binding_id,
        "system-resource-sample.json",
    ]
    assert authorized_sessions[-1] == ("ses_selected", "principal-agent")

    decision_capability = (
        "mncs-automation:automation-resource-headroom-evaluation"
    )
    decision_binding_id = "cap_" + "b" * 16
    decision_read = server.dispatch({
        **base,
        "request_id": "req_artifact_read_automation_decision",
        "argv": ["artifact-read", "ses_selected", decision_capability,
                 decision_binding_id, "resource-headroom-decision.json"],
    }, peer_uid=0)
    assert decision_read["ok"] is True
    assert calls[1][0][-5:] == [
        "artifact-read", "ses_selected", decision_capability,
        decision_binding_id, "resource-headroom-decision.json",
    ]
    assert authorized_sessions[-1] == ("ses_selected", "principal-agent")

    forge_capability = "mncs-forge:provider-artifact-execution"
    forge_binding_id = "cap_" + "d" * 16
    forge_read = server.dispatch({
        **base,
        "request_id": "req_artifact_read_forge_receipt",
        "argv": ["artifact-read", "ses_selected", forge_capability,
                 forge_binding_id, "forge-execution-receipt.json"],
    }, peer_uid=0)
    assert forge_read["ok"] is True
    assert calls[2][0][-5:] == [
        "artifact-read", "ses_selected", forge_capability,
        forge_binding_id, "forge-execution-receipt.json",
    ]
    assert authorized_sessions[-1] == ("ses_selected", "principal-agent")

    summary_capability = "mncs-system-monitor:system-observability"
    summary_binding_id = "cap_" + "c" * 16
    summary_path = "system-observability-summary.json"
    wrong_summary_session = server.dispatch({
        **base,
        "request_id": "req_artifact_read_summary_wrong_session",
        "argv": ["artifact-read", "ses_other", summary_capability,
                 summary_binding_id, summary_path],
    }, peer_uid=0)
    assert wrong_summary_session["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 3

    extra_summary_argument = server.dispatch({
        **base,
        "request_id": "req_artifact_read_summary_extra_argument",
        "argv": ["artifact-read", "ses_selected", summary_capability,
                 summary_binding_id, summary_path, "unexpected"],
    }, peer_uid=0)
    assert extra_summary_argument["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 3

    summary_read = server.dispatch({
        **base,
        "request_id": "req_artifact_read_summary_selected_session",
        "argv": ["artifact-read", "ses_selected", summary_capability,
                 summary_binding_id, summary_path],
    }, peer_uid=0)
    assert summary_read["ok"] is True
    assert summary_read["result"]["exit_code"] == 0
    assert calls[3][0][-5:] == [
        "artifact-read", "ses_selected", summary_capability,
        summary_binding_id, summary_path,
    ]
    assert authorized_sessions[-1] == ("ses_selected", "principal-agent")

    scheduled_forge_capability = "mncs-forge:compiler-vm-scheduled-work"
    scheduled_forge_binding_id = "cap_" + "e" * 16
    scheduled_forge_read = server.dispatch({
        **base,
        "request_id": "req_artifact_read_scheduled_forge_receipt",
        "argv": ["artifact-read", "ses_selected", scheduled_forge_capability,
                 scheduled_forge_binding_id, "forge-execution-receipt.json"],
    }, peer_uid=0)
    assert scheduled_forge_read["ok"] is True
    assert calls[4][0][-5:] == [
        "artifact-read", "ses_selected", scheduled_forge_capability,
        scheduled_forge_binding_id, "forge-execution-receipt.json",
    ]
    assert authorized_sessions[-1] == ("ses_selected", "principal-agent")

    task_witness_reads = (
        (forge_capability, forge_binding_id, 5),
        (scheduled_forge_capability, scheduled_forge_binding_id, 6),
    )
    for index, (task_capability, task_binding_id, call_index) in enumerate(
        task_witness_reads
    ):
        task_read = server.dispatch({
            **base,
            "request_id": f"req_artifact_read_compiler_task_{index}",
            "argv": ["artifact-read", "ses_selected", task_capability,
                     task_binding_id, "compiler-vm-task.json"],
        }, peer_uid=0)
        assert task_read["ok"] is True
        assert calls[call_index][0][-5:] == [
            "artifact-read", "ses_selected", task_capability,
            task_binding_id, "compiler-vm-task.json",
        ]
        assert authorized_sessions[-1] == ("ses_selected", "principal-agent")

    native_build_capability = "mncs-compiler:native-application-build"
    native_build_binding_id = "cap_" + "f" * 16
    native_build_read = server.dispatch({
        **base,
        "request_id": "req_artifact_read_native_application_build",
        "argv": ["artifact-read", "ses_selected", native_build_capability,
                 native_build_binding_id, "native-application-build.json"],
    }, peer_uid=0)
    assert native_build_read["ok"] is True
    assert calls[7][0][-5:] == [
        "artifact-read", "ses_selected", native_build_capability,
        native_build_binding_id, "native-application-build.json",
    ]

    native_execution_capability = "mncs-forge:native-application-execution"
    native_execution_binding_id = "cap_" + "1" * 16
    native_execution_read = server.dispatch({
        **base,
        "request_id": "req_artifact_read_native_application_execution",
        "argv": ["artifact-read", "ses_selected", native_execution_capability,
                 native_execution_binding_id, "native-application-execution.json"],
    }, peer_uid=0)
    assert native_execution_read["ok"] is True
    assert calls[8][0][-5:] == [
        "artifact-read", "ses_selected", native_execution_capability,
        native_execution_binding_id, "native-application-execution.json",
    ]
    native_execution_receipt_read = server.dispatch({
        **base,
        "request_id": "req_artifact_read_native_application_receipt",
        "argv": ["artifact-read", "ses_selected", native_execution_capability,
                 native_execution_binding_id, "forge-execution-receipt.json"],
    }, peer_uid=0)
    assert native_execution_receipt_read["ok"] is True
    assert calls[9][0][-5:] == [
        "artifact-read", "ses_selected", native_execution_capability,
        native_execution_binding_id, "forge-execution-receipt.json",
    ]

    compiler_execution_base = {
        "grant": compiler_token,
        "cwd": "/workspace/mncs-compiler",
    }
    compiler_execution_read = server.dispatch({
        **compiler_execution_base,
        "request_id": "req_artifact_read_compiler_native_application_execution",
        "argv": ["artifact-read", "ses_compiler", native_execution_capability,
                 native_execution_binding_id, "native-application-execution.json"],
    }, peer_uid=0)
    assert compiler_execution_read["ok"] is True
    assert calls[10][0][-5:] == [
        "artifact-read", "ses_compiler", native_execution_capability,
        native_execution_binding_id, "native-application-execution.json",
    ]
    compiler_receipt_read = server.dispatch({
        **compiler_execution_base,
        "request_id": "req_artifact_read_compiler_native_application_receipt",
        "argv": ["artifact-read", "ses_compiler", native_execution_capability,
                 native_execution_binding_id, "forge-execution-receipt.json"],
    }, peer_uid=0)
    assert compiler_receipt_read["ok"] is True
    assert calls[11][0][-5:] == [
        "artifact-read", "ses_compiler", native_execution_capability,
        native_execution_binding_id, "forge-execution-receipt.json",
    ]
    unrelated_compiler_artifact_read = server.dispatch({
        **compiler_execution_base,
        "request_id": "req_artifact_read_compiler_unrelated_resource_sample",
        "argv": ["artifact-read", "ses_compiler",
                 "mncs-system-monitor:system-resource-sample",
                 "cap_" + "2" * 16, "system-resource-sample.json"],
    }, peer_uid=0)
    assert unrelated_compiler_artifact_read["ok"] is False
    assert unrelated_compiler_artifact_read["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 12

    selected_session[0] = "ses_other"
    server.dispatch({
        **base,
        "request_id": "req_artifact_read_reselect_session",
        "argv": ["continuation", "--campaign-id=cmp_test"],
    }, peer_uid=0)
    assert record.bound_session_id == "ses_other"
    stale_replay = server.dispatch({
        **base,
        "request_id": "req_artifact_read_selected_session",
        "argv": ["artifact-read", "ses_selected", capability, binding_id,
                 "system-resource-sample.json"],
    }, peer_uid=0)
    assert stale_replay["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"

    for index, argv in enumerate((
        ["artifact-read", "ses_selected", capability, binding_id, "../secret"],
        ["artifact-read", "ses_selected", "mncs-language:compile", binding_id,
         "system-resource-sample.json"],
        ["artifact-read", "ses_selected", capability, "not-a-binding",
         "system-resource-sample.json"],
        ["artifact-read", "ses_selected", decision_capability, decision_binding_id,
         "system-resource-sample.json"],
        ["artifact-read", "ses_selected", forge_capability, forge_binding_id,
         "forge-failure.json"],
        ["artifact-read", "ses_selected", scheduled_forge_capability,
         scheduled_forge_binding_id, "forge-failure.json"],
        ["artifact-read", "ses_selected", forge_capability, forge_binding_id,
         "compiler-vm-task-private.json"],
    )):
        rejected = server.dispatch({
            **base,
            "request_id": f"req_artifact_read_invalid_{index}",
            "argv": argv,
        }, peer_uid=0)
        assert rejected["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 12


def test_project_grant_can_read_only_its_own_bounded_artifact_namespace(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-test"
    project.mkdir(parents=True)

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            repositories={"environment": "mncs-environment"},
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    record = _GrantRecord(
        grant_id="test-artifact-read-grant",
        principal_id="principal-agent",
        host_root=project,
        sandbox_root="/workspace/mncs-test",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_selected",
    )
    capability = "mncs-test:verification-executor/mncs-test.native-application-build-vm"
    binding_id = "cap_0123456789abcdef"
    path = "native-application-build-vm/native-application-build-vm-result.json"
    translated = server._translate_argv(
        ["artifact-read", "ses_selected", capability, binding_id, path],
        project,
        record,
    )
    assert translated[-5:] == [
        "artifact-read", "ses_selected", capability, binding_id, path,
    ]

    for invalid in (
        ["artifact-read", "ses_selected", capability, binding_id, "../secret"],
        ["artifact-read", "ses_selected", "mncs-language:compile", binding_id, path],
        ["artifact-read", "ses_other", capability, binding_id, path],
    ):
        with pytest.raises(ControlError):
            server._translate_argv(invalid, project, record)


def test_project_session_mutations_require_exact_continuation_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    project.mkdir(parents=True)
    capsule = {
        "schema_version": "mncs.control.campaign-continuation/1",
        "campaign_id": "cmp_mutation_binding",
        "repository": "mncs-environment",
        "status": "context-conflict",
        "contexts_count": 2,
        "continuations_count": 2,
        "contexts_truncated": False,
        "continuations_truncated": False,
        "continuations": [
            {
                "session_id": "ses_selected",
                "definition_id": "env_selected",
                "workspace_root": str(workspace),
                "lifecycle": "active",
                "project_reference": {"status": "linked"},
                "claim_ids": [],
                "claims": [],
            },
            {
                "session_id": "ses_other_context",
                "definition_id": "env_other",
                "workspace_root": str(workspace),
                "lifecycle": "active",
                "project_reference": {"status": "same_campaign_only"},
                "claim_ids": [],
                "claims": [],
            },
        ],
    }

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        authenticated_principal_id = "principal-test"

        def campaign_continuation(self, repository: str, campaign_id: str | None = None):
            assert repository == "mncs-environment"
            assert campaign_id == "cmp_mutation_binding"
            return capsule

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    token = "project-session-mutation-grant"
    record = _GrantRecord(
        grant_id="project-session-mutation-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = record
    monkeypatch.setattr(
        server, "_project_environment_identity",
        lambda _record, _repository, **_kwargs: ("env_selected", str(workspace)),
    )
    authorized_sessions: list[str] = []
    monkeypatch.setattr(
        server, "_authorize_session",
        lambda session_id, _principal: authorized_sessions.append(session_id),
    )
    calls: list[tuple[list[str], dict[str, object]]] = []
    monkeypatch.setattr(
        "mncs_control_mcp.environment_rpc.subprocess.run",
        lambda argv, **kwargs: calls.append((argv, kwargs)) or SimpleNamespace(
            returncode=0, stdout='{"identity":"chk_selected"}\n', stderr="",
        ),
    )

    def request(request_id: str, argv: list[str]) -> dict[str, object]:
        return server.dispatch({
            "grant": token,
            "request_id": request_id,
            "argv": argv,
            "cwd": "/workspace/mncs-environment",
        }, peer_uid=0)

    unselected = request(
        "req_mutation_binding_before_selection",
        ["checkpoint", "ses_selected", "--progress=before-selection"],
    )
    assert unselected["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert calls == []

    selected = request(
        "req_mutation_binding_select",
        ["continuation", "--campaign-id", "cmp_mutation_binding"],
    )
    assert selected["ok"] is True
    assert record.bound_session_id == "ses_selected"

    allowed = request(
        "req_mutation_binding_allowed",
        ["checkpoint", "ses_selected", "--progress=selected"],
    )
    assert allowed["ok"] is True

    acquired = request(
        "req_mutation_binding_claim_acquire",
        ["claims", "ses_selected", "--acquire=mncs-environment"],
    )
    assert acquired["ok"] is True
    released = request(
        "req_mutation_binding_claim_release",
        ["claims", "ses_selected", "--release=mncs-environment"],
    )
    assert released["ok"] is True
    assert len(calls) == 3
    assert authorized_sessions == ["ses_selected"] * 4
    transferred = request(
        "req_mutation_binding_claim_transfer_equals",
        ["claims", "ses_selected", "--claim-id=claim-test",
         "--transfer-to=ses_transfer_recipient"],
    )
    assert transferred["ok"] is True
    assert authorized_sessions[-2:] == ["ses_selected", "ses_transfer_recipient"]
    assert len(calls) == 4

    for index, argv in enumerate((
        ["checkpoint", "ses_other_context", "--progress=unselected"],
        ["resume", "ses_other_context"],
        ["claims", "ses_other_context", "--acquire=mncs-other-project"],
    )):
        rejected = request(f"req_mutation_binding_wrong_{index}", argv)
        assert rejected["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
        assert rejected["error"]["details"]["selected_session_id"] == "ses_selected"
        assert rejected["error"]["details"]["session_id"] == "ses_other_context"

    assert len(calls) == 4


def test_project_entry_returns_campaign_capsule_without_changing_entry_authority(
    tmp_path: Path, monkeypatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    project.mkdir(parents=True)
    (project / "entry.json").write_text(json.dumps({
        "workspace_scope": {"repositories": ["mncs-environment"]},
    }), encoding="utf-8")
    entry_result = {
        "session_id": "ses_selected",
        "lifecycle": "active",
        "configuration": {"definition_id": "env_3333333333333333"},
        "workspace_root": str(workspace),
        "continuation": {"identity": "cmp_test"},
        "readiness": {"status": "ready"},
    }
    capsule = {
        "schema_version": "mncs.control.campaign-continuation/1",
        "campaign_id": "cmp_test",
        "repository": "mncs-environment",
        "status": "context-conflict",
        "continuations": [
            {
                "session_id": "ses_selected",
                "lifecycle": "active",
                "definition_id": "env_3333333333333333",
                "workspace_root": str(workspace),
                "project_reference": {"status": "linked"},
                "claim_ids": [],
                "claims": [],
            },
            {
                "session_id": "ses_other_context",
                "lifecycle": "active",
                "definition_id": "env_4444444444444444",
                "workspace_root": str(workspace),
                "project_reference": {"status": "same_campaign_only"},
                "claim_ids": [],
                "claims": [],
            },
        ],
        "next": "select the exact recorded Environment context",
    }
    calls: list[tuple[str, str | None]] = []

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        authenticated_principal_id = "principal-test"

        def campaign_continuation(self, repository: str, campaign_id: str | None = None):
            calls.append((repository, campaign_id))
            return capsule

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    token = "project-entry-continuation"
    record = _GrantRecord(
        grant_id="project-entry-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = record

    def run(argv, **_kwargs):
        assert argv[-2:] == ["--workspace", str(workspace)]
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps(entry_result) + "\n",
            stderr="",
        )

    monkeypatch.setattr("mncs_control_mcp.environment_rpc.subprocess.run", run)
    request = {
        "grant": token,
        "request_id": "req_project_entry_continuation",
        "argv": ["enter", "--definition", "entry.json", "--campaign-id", "cmp_test"],
        "cwd": "/workspace/mncs-environment",
    }

    response = server.dispatch(request, peer_uid=0)
    replay = server.dispatch(request, peer_uid=0)

    assert response["ok"] is True
    assert response == replay
    assert response["result"]["exit_code"] == 0
    result = json.loads(response["result"]["stdout"])
    assert result["session_id"] == "ses_selected"
    assert result["continuation"] == {"identity": "cmp_test"}
    assert result["control_project_continuation"]["status"] == "ready"
    assert result["control_project_continuation"]["selected_session_id"] == "ses_selected"
    assert result["control_project_continuation"]["selection_basis"] == (
        "authenticated-project-environment-definition"
    )
    assert record.bound_session_id == "ses_selected"
    assert result["control_project_continuation"] == capsule
    assert [item["session_id"] for item in
            result["control_project_continuation"]["continuations"]] == [
                "ses_selected", "ses_other_context",
            ]
    assert calls == [("mncs-environment", "cmp_test")]


def test_nested_single_repository_campaign_entry_binds_only_revalidated_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-control-mcp"
    campaign_root = project / ".worktrees" / "campaign-context"
    checkout = campaign_root / "mncs-control-mcp"
    checkout.mkdir(parents=True)
    (checkout / ".git").write_text("gitdir: /sandbox/control\n", encoding="utf-8")
    definition_path = campaign_root / "environment.json"
    definition = {
        "workspace_scope": {
            "kind": "campaign",
            "selection": "explicit",
            "max_directories": 4,
        },
        "intent": {
            "repositories": ["mncs-control-mcp"],
            "protected_repositories": [],
        },
    }
    definition_path.write_text(json.dumps(definition), encoding="utf-8")
    definition_id = "env_5555555555555555"
    session_id = "ses_nested_campaign"
    capsule = {
        "schema_version": "mncs.control.campaign-continuation/1",
        "campaign_id": "cmp_nested_campaign",
        "repository": "mncs-control-mcp",
        "status": "ready",
        "continuations_count": 1,
        "continuations_truncated": False,
        "continuations": [{
            "session_id": session_id,
            "lifecycle": "active",
            "definition_id": definition_id,
            "workspace_root": str(campaign_root),
            "project_reference": {"status": "linked"},
            "claim_ids": [],
            "claims": [],
        }],
        "next": "continue the selected session",
    }
    entry_result = {
        "session_id": session_id,
        "lifecycle": "active",
        "configuration": {
            "definition_id": definition_id,
            "source": str(definition_path),
        },
        "workspace_root": str(campaign_root),
        "continuation": {"identity": "cmp_nested_campaign"},
    }

    class Identity:
        @staticmethod
        def environment_id(_definition: dict[str, Any]) -> str:
            return definition_id

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        authenticated_principal_id = "principal-test"

        @staticmethod
        def _pkg():
            return SimpleNamespace(identity=Identity)

        @staticmethod
        def campaign_continuation(repository: str, campaign_id: str | None = None):
            assert repository == "mncs-control-mcp"
            assert campaign_id == "cmp_nested_campaign"
            return json.loads(json.dumps(capsule))

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    token = "nested-campaign-entry-grant"
    record = _GrantRecord(
        grant_id="nested-campaign-entry-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-control-mcp",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = record
    add_second_checkout = False
    second_checkout = campaign_root / "mncs-language"

    def run(argv, **_kwargs):
        assert argv[-2:] == ["--workspace", str(campaign_root)]
        if add_second_checkout:
            second_checkout.mkdir()
            (second_checkout / ".git").write_text(
                "gitdir: /sandbox/language\n", encoding="utf-8",
            )
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps(entry_result) + "\n",
            stderr="",
        )

    monkeypatch.setattr("mncs_control_mcp.environment_rpc.subprocess.run", run)
    request = {
        "grant": token,
        "request_id": "req_nested_campaign_entry",
        "argv": [
            "enter", "--definition",
            "/workspace/mncs-control-mcp/.worktrees/campaign-context/environment.json",
            "--campaign-id", "cmp_nested_campaign",
        ],
        "cwd": "/workspace/mncs-control-mcp",
    }

    response = server.dispatch(request, peer_uid=0)
    assert response["ok"] is True
    result = json.loads(response["result"]["stdout"])
    assert result["control_project_continuation"]["selected_session_id"] == session_id
    assert result["control_project_continuation"]["selection_basis"] == (
        "authenticated-project-environment-definition"
    )
    assert record.bound_session_id == session_id

    # A checkout added after entry validation invalidates binding before the
    # caller can mutate the newly selected campaign in this execution.
    add_second_checkout = True
    raced_request = {**request, "request_id": "req_nested_campaign_entry_race"}
    raced = server.dispatch(raced_request, peer_uid=0)
    assert raced["ok"] is True
    assert second_checkout.is_dir()
    raced_result = json.loads(raced["result"]["stdout"])
    assert raced_result["control_project_continuation"].get("selected_session_id") is None
    assert record.bound_session_id is None


def test_ambiguous_project_entry_returns_bounded_campaign_choices(
    tmp_path: Path, monkeypatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    project.mkdir(parents=True)
    (project / "entry.json").write_text(json.dumps({
        "workspace_scope": {"repositories": ["mncs-environment"]},
    }), encoding="utf-8")
    calls: list[tuple[str, str | None]] = []

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        authenticated_principal_id = "principal-test"

        def campaign_continuation(self, repository: str, campaign_id: str | None = None):
            calls.append((repository, campaign_id))
            return {
                "schema_version": "mncs.control.campaign-continuation/1",
                "repository": repository,
                "status": "ambiguous-campaigns",
                "campaigns_count": 2,
                "campaigns": [
                    {
                        "campaign_id": "cmp_alpha",
                        "status": "ready",
                        "continuations": [{
                            "session_id": "ses_alpha",
                            "lifecycle": "active",
                            "definition_id": "env_alpha",
                            "workspace_root": "/projects",
                            "project_reference": {"status": "linked"},
                            "claim_ids": ["claim-alpha"],
                            "checkpoint_ids": ["chk-alpha"],
                            "repositories": [{
                                "repository": repository,
                                "branch": "campaign/alpha",
                                "head": "a" * 40,
                            }],
                        }],
                    },
                    {
                        "campaign_id": "cmp_beta",
                        "status": "context-conflict",
                        "continuations": [{
                            "session_id": "ses_beta",
                            "lifecycle": "active",
                            "definition_id": "env_beta",
                            "workspace_root": "/projects",
                            "project_reference": {"status": "linked"},
                            "claim_ids": [],
                            "checkpoint_ids": [],
                            "repositories": [],
                        }],
                    },
                ],
                "next": "select a campaign identity",
            }

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    token = "project-entry-ambiguity"
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = _GrantRecord(
        grant_id="project-entry-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    def run(_argv, **_kwargs):
        return SimpleNamespace(
            returncode=2,
            stdout=json.dumps({
                "error": "multiple durable campaigns match this environment",
                "diagnostics": {
                    "code": "campaign-continuation-ambiguous",
                    "campaigns": ["cmp_alpha", "cmp_beta"],
                    "sessions": ["ses_alpha", "ses_beta"],
                    "next": "select the intended campaign identity",
                },
            }) + "\n",
            stderr="",
        )

    monkeypatch.setattr("mncs_control_mcp.environment_rpc.subprocess.run", run)
    request = {
        "grant": token,
        "request_id": "req_entry_ambiguity_capsule",
        "argv": ["enter", "--definition", "entry.json"],
        "cwd": "/workspace/mncs-environment",
    }

    response = server.dispatch(request, peer_uid=0)
    retry = server.dispatch(request, peer_uid=0)

    assert response == retry
    assert response["ok"] is True
    result = response["result"]
    assert result["exit_code"] == 2
    diagnostic = json.loads(result["stdout"])["diagnostics"]
    assert diagnostic["code"] == "campaign-continuation-ambiguous"
    assert diagnostic["campaigns"] == ["cmp_alpha", "cmp_beta"]
    capsule = diagnostic["continuation"]
    assert capsule["schema_version"] == "mncs.control.project-entry-continuation/1"
    assert capsule["status"] == "ambiguous-campaigns"
    assert capsule["campaigns_count"] == 2
    assert [item["campaign_id"] for item in capsule["campaign_statuses"]] == [
        "cmp_alpha", "cmp_beta",
    ]
    assert [item["session_id"] for item in capsule["continuations"]] == [
        "ses_alpha", "ses_beta",
    ]
    assert capsule["continuations"][0]["project_reference"] == {"status": "linked"}
    assert calls == [("mncs-environment", None)]


def test_campaign_capsule_rejects_wider_or_unbound_requests(tmp_path: Path) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    project.mkdir(parents=True)

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        authenticated_principal_id = "principal-test"

        def __init__(self) -> None:
            self.calls = 0

        def campaign_continuation(self, _repository: str, _campaign_id: str | None = None):
            self.calls += 1
            return {"status": "not-found", "continuations": []}

    environment = Environment()
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=environment,
        policy=object(),
    )
    token = "project-continuation-boundary"
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = _GrantRecord(
        grant_id="project-continuation-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    def request(
        identity: str, argv: list[str], *, cwd: str = "/workspace/mncs-environment",
    ):
        return server.dispatch({
            "grant": token,
            "request_id": identity,
            "argv": argv,
            "cwd": cwd,
        }, peer_uid=0)

    wider = request("req_continuation_wider", ["continuation", "--repository", "another-project"])
    assert wider["error"]["code"] == "ENVIRONMENT_RPC_INVALID_REQUEST"
    assert environment.calls == 0

    environment.authenticated_principal_id = "different-principal"
    unbound = request("req_continuation_unbound", ["continuation"])
    assert unbound["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert environment.calls == 0

    environment.authenticated_principal_id = "principal-test"
    subprocess.run(["git", "init", "--quiet", str(project)], check=True)
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = _GrantRecord(
        grant_id="workspace-continuation-grant",
        principal_id="principal-test",
        host_root=workspace,
        sandbox_root="/workspace",
        scope="workspace",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    broad_scope = request("req_continuation_workspace_scope", ["continuation"])
    assert broad_scope["ok"] is True
    assert environment.calls == 1
    assert request(
        "req_continuation_workspace_root_only", ["continuation"], cwd="/workspace",
    )["error"]["code"] == "ENVIRONMENT_PROJECT_UNKNOWN"
    assert environment.calls == 1


def test_workspace_continuation_binds_one_repository_session_for_mutations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    definition_dir = project / ".mncs"
    definition_dir.mkdir(parents=True)
    (definition_dir / "project-environment.json").write_text(json.dumps({
        "workspace_scope": {"repositories": ["mncs-environment"]},
    }), encoding="utf-8")
    subprocess.run(["git", "init", "--quiet", str(project)], check=True)
    workspace_root = str(workspace.resolve())
    capsule = {
        "schema_version": "mncs.control.campaign-continuation/1",
        "campaign_id": "cmp_workspace_binding",
        "repository": "mncs-environment",
        "status": "context-conflict",
        "continuations_count": 1,
        "continuations_truncated": False,
        "contexts_truncated": False,
        "continuations": [{
            "session_id": "ses_workspace_selected",
            "definition_id": "env_workspace_definition",
            "workspace_root": workspace_root,
            "lifecycle": "active",
            "project_reference": {"status": "linked"},
            "claim_ids": [],
            "claims": [],
        }],
    }

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        authenticated_principal_id = "principal-workspace"

        @staticmethod
        def _pkg():
            return SimpleNamespace(identity=SimpleNamespace(
                environment_id=lambda definition: (
                    "env_workspace_definition"
                    if definition["workspace_scope"]["repositories"]
                    == ["mncs-environment"] else "env_unexpected"
                ),
            ))

        def campaign_continuation(self, repository: str, campaign_id: str | None = None):
            assert repository == "mncs-environment"
            assert campaign_id == "cmp_workspace_binding"
            return json.loads(json.dumps(capsule))

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    token = "workspace-session-mutation-grant"
    record = _GrantRecord(
        grant_id="workspace-session-mutation-grant",
        principal_id="principal-workspace",
        host_root=workspace,
        sandbox_root="/workspace",
        scope="workspace",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = record
    authorized_sessions: list[str] = []
    monkeypatch.setattr(
        server, "_authorize_session",
        lambda session_id, _principal: authorized_sessions.append(session_id),
    )
    real_run = subprocess.run
    cli_calls: list[list[str]] = []

    def run(argv: list[str], *args: object, **kwargs: object):
        if argv and argv[0] == "git":
            return real_run(argv, *args, **kwargs)
        cli_calls.append(argv)
        return subprocess.CompletedProcess(
            argv, 0, stdout='{"identity":"chk_workspace_selected"}\n', stderr="",
        )

    monkeypatch.setattr(environment_rpc_module.subprocess, "run", run)

    def request(request_id: str, argv: list[str]) -> dict[str, object]:
        return server.dispatch({
            "grant": token,
            "request_id": request_id,
            "argv": argv,
            "cwd": "/workspace/mncs-environment",
        }, peer_uid=0)

    selected = request(
        "req_workspace_mutation_select",
        ["continuation", "--campaign-id", "cmp_workspace_binding"],
    )
    assert selected["ok"] is True
    assert json.loads(selected["result"]["stdout"])["selected_session_id"] == (
        "ses_workspace_selected"
    )
    assert record.bound_session_id == "ses_workspace_selected"

    authorized = request(
        "req_workspace_mutation_allowed",
        ["checkpoint", "ses_workspace_selected", "--progress=selected"],
    )
    assert authorized["ok"] is True
    assert authorized_sessions == ["ses_workspace_selected"]
    assert len(cli_calls) == 1

    rejected = request(
        "req_workspace_mutation_cross_session",
        ["checkpoint", "ses_other_workspace_context", "--progress=wrong-session"],
    )
    assert rejected["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert rejected["error"]["details"]["selected_session_id"] == (
        "ses_workspace_selected"
    )
    assert len(cli_calls) == 1


def test_project_continuation_cli_returns_compact_duplicate_session_capsule(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    definition_dir = project / ".mncs"
    definition_dir.mkdir(parents=True)
    (definition_dir / "project-environment.json").write_text(json.dumps({
        "workspace_scope": {"repositories": ["mncs-environment"]},
    }), encoding="utf-8")
    evidence = [
        {
            "identity": f"ev_{index:02d}",
            "repository": "mncs-environment",
            "commit": f"{index + 1:040x}",
            "path": f"evidence/{index:02d}.json",
            "sha256": f"{index + 1:064x}",
        }
        for index in range(64)
    ]
    observation = {
        "status": "current",
        "observed_at": "2026-10-11T14:00:00Z",
        "source": "mncs-environment.workspace.discover_workspace",
        "workspace_root": str(workspace),
        "repository": "mncs-environment",
        "scan_status": "complete",
        "checkout": {
            "path": str(project),
            "branch": "main",
            "head": "a" * 40,
            "clean": True,
        },
        "worktree_registrations": [{
            "registered_path": str(project),
            "branch": "main",
            "head": "a" * 40,
            "detached": False,
            "physical_checkout_status": "not_checked; Git registration only",
        }],
        "worktree_registrations_count": 1,
        "worktree_registrations_truncated": False,
    }
    capsule = {
        "schema_version": "mncs.control.campaign-continuation/1",
        "campaign_id": "cmp_continuation_fixture",
        "repository": "mncs-environment",
        "status": "context-conflict",
        "contexts_count": 2,
        "continuations_count": 2,
        "continuations": [
            {
                "session_id": "ses_linked",
                "lifecycle": "active",
                "consumer_id": "consumer-a",
                    "definition_id": "env_1111111111111111",
                "workspace_root": str(workspace),
                "project_reference": {"status": "linked", "basis": ["active_claim.repository"]},
                "claim_ids": ["claim:mncs-environment"],
                "claims": [{"claim_id": "claim:mncs-environment", "version": 4}],
                "checkpoint_ids": ["chk_1", "chk_2"],
                "campaign_state_checkpoint_id": "chk_campaign_state",
                "latest_checkpoint": {"identity": "chk_2", "sequence": 2},
                "evidence": evidence,
                "evidence_count": 64,
                "evidence_truncated": False,
                "delivery": {"status": "partial"},
                "unresolved_pressures": [{"identity": "CP-0011"}],
                "repositories": [{"repository": "mncs-environment", "head": "a" * 40}],
                "live_repository_observation": observation,
                "recorded_checkout_comparisons": [{"status": "checkout_head_changed"}],
            },
            {
                "session_id": "ses_other_context",
                "lifecycle": "active",
                "consumer_id": "consumer-b",
                "definition_id": "env-other",
                "workspace_root": str(workspace),
                "project_reference": {"status": "same_campaign_only", "basis": []},
                "claim_ids": [],
                "claims": [],
                "checkpoint_ids": [],
                "evidence": [],
                "evidence_count": 0,
                "evidence_truncated": False,
            },
        ],
        "next": "review the project-linked session and select its exact Environment context",
    }

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        authenticated_principal_id = "principal-test"

        def __init__(self) -> None:
            self.calls: list[tuple[str, str | None]] = []

        @staticmethod
        def _pkg():
            return SimpleNamespace(identity=SimpleNamespace(
                environment_id=lambda _definition: "env_1111111111111111",
            ))

        def campaign_continuation(self, repository: str, campaign_id: str | None = None):
            self.calls.append((repository, campaign_id))
            return capsule

    environment = Environment()
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=environment,
        policy=object(),
    )
    token = "compact-project-continuation"
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = _GrantRecord(
        grant_id="compact-project-continuation-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    response = server.dispatch({
        "grant": token,
        "request_id": "req_compact_project_continuation",
        "argv": ["continuation", "--campaign-id", "cmp_continuation_fixture"],
        "cwd": "/workspace/mncs-environment",
    }, peer_uid=0)

    assert response["ok"] is True
    result = json.loads(response["result"]["stdout"])
    assert result["schema_version"] == "mncs.control.campaign-continuation/2"
    assert result["status"] == "ready"
    assert result["context_conflict_status"] == "context-conflict"
    assert result["campaign_id"] == "cmp_continuation_fixture"
    assert result["selected_session_id"] == "ses_linked"
    assert result["selected_context"] == {
        "definition_id": "env_1111111111111111",
        "workspace_root": str(workspace),
    }
    assert result["selection_basis"] == "authenticated-project-environment-definition"
    assert result["unselected_contexts_count"] == 1
    assert result["unselected_sessions_count"] == 1
    assert [item["session_id"] for item in result["continuations"]] == [
        "ses_linked", "ses_other_context",
    ]
    linked, other = result["continuations"]
    assert linked["project_reference"]["basis"] == ["active_claim.repository"]
    assert linked["claim_ids"] == ["claim:mncs-environment"]
    assert linked["campaign_state_checkpoint_id"] == "chk_campaign_state"
    assert linked["latest_checkpoint"]["identity"] == "chk_2"
    assert linked["evidence_count"] == 64
    assert [item["identity"] for item in linked["evidence_refs"]] == [
        f"ev_{index:02d}" for index in range(58, 64)
    ]
    assert linked["evidence_refs_truncated"] is True
    assert "evidence" not in linked
    assert other["project_reference"]["status"] == "same_campaign_only"
    assert linked["live_repository_observation"]["checkout"]["path"] == str(project)
    assert linked["live_repository_observation"]["workspace_root"] == str(workspace)
    assert linked["recorded_checkout_comparisons"] == [
        {"status": "checkout_head_changed"},
    ]
    assert len(response["result"]["stdout"].encode()) < len(
        json.dumps(capsule).encode()
    )
    assert environment.calls == [("mncs-environment", "cmp_continuation_fixture")]


def test_explicit_linked_campaign_selection_binds_fresh_project_grant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    project.mkdir(parents=True)
    campaign_id = "cmp_explicit_campaign_binding"
    session_id = "ses_explicit_campaign_binding"
    capsule = {
        "schema_version": "mncs.control.campaign-continuation/1",
        "campaign_id": campaign_id,
        "repository": "mncs-environment",
        "status": "ready",
        "continuations_count": 1,
        "continuations_truncated": False,
        "continuations": [{
            "session_id": session_id,
            "campaign_session_ids": [session_id],
            "definition_id": "env_explicit_campaign",
            "workspace_root": str(workspace),
            "lifecycle": "active",
            "project_reference": {
                "status": "linked",
                "basis": ["active_claim.repository"],
            },
        }],
    }

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        authenticated_principal_id = "principal-test"

        @staticmethod
        def campaign_continuation(_repository: str, _campaign_id: str | None = None):
            return json.loads(json.dumps(capsule))

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    token = "explicit-campaign-binding-grant"
    record = _GrantRecord(
        grant_id="explicit-campaign-binding-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = record
    monkeypatch.setattr(server, "_authorize_session", lambda _session_id, _principal: None)
    calls: list[list[str]] = []
    monkeypatch.setattr(
        "mncs_control_mcp.environment_rpc.subprocess.run",
        lambda argv, **_kwargs: calls.append(argv) or SimpleNamespace(
            returncode=0, stdout='{"evidence_count":1}\n', stderr="",
        ),
    )

    def request(request_id: str, argv: list[str]) -> dict[str, object]:
        return server.dispatch({
            "grant": token,
            "request_id": request_id,
            "argv": argv,
            "cwd": "/workspace/mncs-environment",
        }, peer_uid=0)

    denied = request("req_explicit_campaign_unselected", [
        "campaign-state", session_id,
    ])
    assert denied["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert calls == []

    selected = request("req_explicit_campaign_select", [
        "continuation", "--campaign-id", campaign_id,
    ])
    assert selected["ok"] is True
    projected = json.loads(selected["result"]["stdout"])
    assert projected["selected_session_id"] == session_id
    assert projected["selection_basis"] == "authenticated-explicit-linked-campaign"
    assert record.bound_session_id == session_id

    state = request("req_explicit_campaign_state", [
        "campaign-state", session_id, "--evidence-offset", "0", "--evidence-limit", "4",
    ])
    assert state["ok"] is True
    assert json.loads(state["result"]["stdout"]) == {"evidence_count": 1}
    assert calls[0][-6:] == [
        "campaign-state", session_id, "--evidence-offset", "0", "--evidence-limit", "4",
    ]


@pytest.mark.parametrize(
    ("continuation_count", "reference_status", "capsule_campaign_id"),
    [
        (2, "linked", "cmp_explicit_campaign_binding"),
        (1, "same_campaign_only", "cmp_explicit_campaign_binding"),
        (1, "linked", "cmp_other_campaign"),
    ],
)
def test_explicit_campaign_selection_does_not_bind_ambiguous_or_unlinked_rows(
    continuation_count: int,
    reference_status: str,
    capsule_campaign_id: str,
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    project.mkdir(parents=True)
    campaign_id = "cmp_explicit_campaign_binding"
    row = {
        "session_id": "ses_explicit_campaign_binding",
        "campaign_session_ids": ["ses_explicit_campaign_binding"],
        "lifecycle": "active",
        "project_reference": {
            "status": reference_status,
            "basis": ["active_claim.repository"] if reference_status == "linked" else [],
        },
    }
    capsule = {
        "campaign_id": capsule_campaign_id,
        "repository": "mncs-environment",
        "status": "ready",
        "continuations_count": continuation_count,
        "continuations_truncated": False,
        "continuations": [row],
    }

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        authenticated_principal_id = "principal-test"

        @staticmethod
        def campaign_continuation(_repository: str, _campaign_id: str | None = None):
            return capsule

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    token = "explicit-campaign-no-bind-grant"
    record = _GrantRecord(
        grant_id="explicit-campaign-no-bind-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = record

    response = server.dispatch({
        "grant": token,
        "request_id": "req_explicit_campaign_no_bind",
        "argv": ["continuation", "--campaign-id", campaign_id],
        "cwd": "/workspace/mncs-environment",
    }, peer_uid=0)

    assert response["ok"] is True
    assert record.bound_session_id is None
    assert "selected_session_id" not in json.loads(response["result"]["stdout"])


def test_project_continuation_selects_unique_context_and_preserves_claim_uncertainty(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    definition_dir = project / ".mncs"
    definition_dir.mkdir(parents=True)
    (definition_dir / "project-environment.json").write_text(json.dumps({
        "workspace_scope": {"repositories": ["mncs-environment"]},
    }), encoding="utf-8")

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        authenticated_principal_id = "principal-test"

        @staticmethod
        def _pkg():
            return SimpleNamespace(identity=SimpleNamespace(
                environment_id=lambda _definition: "env_2222222222222222",
            ))

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    record = _GrantRecord(
        grant_id="project-claim-selection-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    capsule = {
        "campaign_id": "cmp_test",
        "repository": "mncs-environment",
        "status": "context-conflict",
        "continuations_count": 2,
        "continuations": [
            {
                "session_id": "ses_project",
                    "definition_id": "env_2222222222222222",
                "workspace_root": str(workspace),
                "lifecycle": "active",
                "project_reference": {"status": "linked"},
                "claim_ids": [],
                "claims": [],
            },
            {
                "session_id": "ses_other",
                "definition_id": "env-workspace",
                "workspace_root": str(workspace),
                "lifecycle": "active",
                "project_reference": {"status": "linked"},
                "claim_ids": ["claim:mncs-environment"],
                "claims": [{
                    "claim_id": "claim:mncs-environment",
                    "repository": "mncs-environment",
                    "status": "held",
                }],
            },
        ],
    }

    result = server._select_project_campaign_context(
        capsule, record, "mncs-environment",
    )

    assert result["status"] == "ready"
    assert result["selected_session_id"] == "ses_project"
    assert result["coordination"]["claim_observation_status"] == "incomplete"
    assert result["coordination"]["unresolved_claim_sessions"] == ["ses_other"]
    assert "handoff" not in result["next"]


def test_project_continuation_does_not_select_from_truncated_inventory(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    definition_dir = project / ".mncs"
    definition_dir.mkdir(parents=True)
    (definition_dir / "project-environment.json").write_text(json.dumps({
        "workspace_scope": {"repositories": ["mncs-environment"]},
    }), encoding="utf-8")

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"

        @staticmethod
        def _pkg():
            return SimpleNamespace(identity=SimpleNamespace(
                environment_id=lambda _definition: "env_2222222222222222",
            ))

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    record = _GrantRecord(
        grant_id="project-truncated-selection-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    capsule = {
        "campaign_id": "cmp_test",
        "repository": "mncs-environment",
        "status": "context-conflict",
        "continuations_count": 3,
        "continuations_truncated": True,
        "continuations": [{
            "session_id": "ses_project",
            "definition_id": "env_2222222222222222",
            "workspace_root": str(workspace),
            "lifecycle": "active",
            "project_reference": {"status": "linked"},
            "claim_ids": [],
            "claims": [],
        }],
    }

    result = server._select_project_campaign_context(
        capsule, record, "mncs-environment",
    )

    assert result["status"] == "context-conflict"
    assert "selected_session_id" not in result
    assert result["project_selection"]["status"] == "unknown"
    assert result["project_selection"]["reason"] == "continuation-inventory-truncated"


def test_project_rpc_exposes_session_authorized_read_operations_and_reports_unknown_operations(
    tmp_path: Path, monkeypatch,
) -> None:
    token = "project-health-capability"
    root = tmp_path / "project"
    root.mkdir()
    snapshot = {"authenticated_principal_id": "principal-agent"}

    class Store:
        def load_snapshot(self, session_id):
            assert session_id == "ses_health"
            return snapshot

        def close(self):
            pass

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"

        def _pkg(self):
            return object()

        def _store(self, _pkg):
            return Store()

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=tmp_path,
            repositories={"environment": "project"},
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    project_grant = _GrantRecord(
        grant_id="project-health-grant",
        principal_id="principal-agent",
        host_root=root,
        sandbox_root="/workspace/project",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_health",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = project_grant
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        stdout = (
            '{"providers":[{"provider_id":"forge","status":"unknown"}]}\n'
            if "capabilities" in argv else
            '{"evidence_count":129,"evidence_offset":64,"evidence_limit":32}\n'
            if "campaign-state" in argv else
            '{"evidence_count":3,"delivery":{"status":"delivered"}}\n'
            if any("campaign-state-inspection" in arg for arg in argv) else
            '{"schema":"mncs.system-monitor.resource-sample.v1",'
            '"execution_records":{"schema":"mncs.system-monitor.execution-records.v1",'
            '"records":[]}}\n'
            if any("mncs-system-monitor:system-resource-sample" in arg for arg in argv) else
            '{"capability":"mncs-environment:ambient-projection-coherence",'
            '"status":"ok","returncode":0}\n'
            if "invoke" in argv else
            '{"outcome":"done","claims_released":[]}\n'
            if "complete" in argv else
            '{"overall":"unknown","providers":{"forge":"unknown"}}\n'
        )
        return SimpleNamespace(
            returncode=0,
            stdout=stdout,
            stderr="",
        )

    monkeypatch.setattr("mncs_control_mcp.environment_rpc.subprocess.run", run)
    request = {
        "grant": token,
        "request_id": "req_project_health",
        "argv": ["health", "ses_health", "--consumer", "agent", "--live"],
        "cwd": "/workspace/project",
    }
    response = server.dispatch(request, peer_uid=0)

    assert response["ok"] is True
    assert response["result"]["exit_code"] == 0
    assert json.loads(response["result"]["stdout"])["overall"] == "unknown"
    assert len(calls) == 1
    assert calls[0][0][-5:] == [
        "health", "ses_health", "--consumer", "agent", "--live",
    ]
    assert calls[0][1]["env"]["MNCS_ENV_AUTH_PRINCIPAL_ID"] == "principal-agent"
    assert calls[0][1]["env"]["MNCS_ENV_RPC_REQUEST_ID"] == "req_project_health"

    capabilities = server.dispatch({
        **request,
        "request_id": "req_project_capabilities",
        "argv": ["capabilities", "ses_health"],
    }, peer_uid=0)
    assert capabilities["ok"] is True
    assert json.loads(capabilities["result"]["stdout"])["providers"][0]["status"] == "unknown"
    assert calls[1][0][-2:] == ["capabilities", "ses_health"]
    assert calls[1][1]["env"]["MNCS_ENV_AUTH_PRINCIPAL_ID"] == "principal-agent"
    assert calls[1][1]["env"]["MNCS_ENV_RPC_REQUEST_ID"] == "req_project_capabilities"

    completion = server.dispatch({
        **request,
        "request_id": "req_project_complete",
        "argv": ["complete", "ses_health", "--outcome", "done",
                 "--summary", "campaign closed"],
    }, peer_uid=0)
    assert completion["ok"] is True
    assert json.loads(completion["result"]["stdout"])["outcome"] == "done"
    assert calls[2][0][-6:] == [
        "complete", "ses_health", "--outcome", "done", "--summary", "campaign closed",
    ]
    assert calls[2][1]["env"]["MNCS_ENV_AUTH_PRINCIPAL_ID"] == "principal-agent"
    assert calls[2][1]["env"]["MNCS_ENV_RPC_REQUEST_ID"] == "req_project_complete"

    invocation_request = {
        **request,
        "request_id": "req_project_projection_invoke",
        "argv": ["invoke", "ses_health",
                 "mncs-environment:ambient-projection-coherence"],
    }
    invocation = server.dispatch(invocation_request, peer_uid=0)
    assert invocation["ok"] is True
    assert json.loads(invocation["result"]["stdout"])["status"] == "ok"
    assert calls[3][0][-3:] == [
        "invoke", "ses_health", "mncs-environment:ambient-projection-coherence",
    ]
    assert calls[3][1]["env"]["MNCS_ENV_AUTH_PRINCIPAL_ID"] == "principal-agent"
    assert calls[3][1]["env"]["MNCS_ENV_RPC_REQUEST_ID"] == "req_project_projection_invoke"

    evidence_read = server.dispatch({
        **request,
        "request_id": "req_project_projection_evidence_read",
        "argv": ["invoke", "ses_health",
                 "mncs-environment:projection-evidence-inspection"],
    }, peer_uid=0)
    assert evidence_read["ok"] is True
    assert json.loads(evidence_read["result"]["stdout"])["status"] == "ok"
    assert calls[4][0][-3:] == [
        "invoke", "ses_health", "mncs-environment:projection-evidence-inspection",
    ]
    assert calls[4][1]["env"]["MNCS_ENV_AUTH_PRINCIPAL_ID"] == "principal-agent"
    assert calls[4][1]["env"]["MNCS_ENV_RPC_REQUEST_ID"] == "req_project_projection_evidence_read"

    campaign_state_read = server.dispatch({
        **request,
        "request_id": "req_project_campaign_state_read",
        "argv": ["invoke", "ses_health",
                 "mncs-environment:campaign-state-inspection"],
    }, peer_uid=0)
    assert campaign_state_read["ok"] is True
    assert json.loads(campaign_state_read["result"]["stdout"])["evidence_count"] == 3
    assert calls[5][0][-3:] == [
        "invoke", "ses_health", "mncs-environment:campaign-state-inspection",
    ]
    assert calls[5][1]["env"]["MNCS_ENV_AUTH_PRINCIPAL_ID"] == "principal-agent"
    assert calls[5][1]["env"]["MNCS_ENV_RPC_REQUEST_ID"] == "req_project_campaign_state_read"

    resource_sample_request = {
        **request,
        "request_id": "req_project_system_resource_sample",
        "argv": ["invoke", "ses_health",
                 "mncs-system-monitor:system-resource-sample"],
    }
    resource_sample = server.dispatch(resource_sample_request, peer_uid=0)
    assert resource_sample["ok"] is True
    sample_output = json.loads(resource_sample["result"]["stdout"])
    assert sample_output["schema"] == "mncs.system-monitor.resource-sample.v1"
    assert sample_output["execution_records"]["records"] == []
    assert calls[6][0][-3:] == [
        "invoke", "ses_health", "mncs-system-monitor:system-resource-sample",
    ]
    assert calls[6][1]["env"]["MNCS_ENV_AUTH_PRINCIPAL_ID"] == "principal-agent"
    assert calls[6][1]["env"]["MNCS_ENV_RPC_REQUEST_ID"] == (
        "req_project_system_resource_sample"
    )
    assert server.dispatch(resource_sample_request, peer_uid=0) == resource_sample
    assert len(calls) == 7

    campaign_state_page = server.dispatch({
        **request,
        "request_id": "req_project_campaign_state_page",
        "argv": ["campaign-state", "ses_health", "--evidence-offset", "64",
                 "--evidence-limit", "32"],
    }, peer_uid=0)
    assert campaign_state_page["ok"] is True
    assert json.loads(campaign_state_page["result"]["stdout"]) == {
        "evidence_count": 129, "evidence_offset": 64, "evidence_limit": 32,
    }
    assert calls[7][0][-6:] == [
        "campaign-state", "ses_health", "--evidence-offset", "64",
        "--evidence-limit", "32",
    ]
    assert calls[7][1]["env"]["MNCS_ENV_AUTH_PRINCIPAL_ID"] == "principal-agent"
    assert calls[7][1]["env"]["MNCS_ENV_RPC_REQUEST_ID"] == "req_project_campaign_state_page"

    for selected_session in (None, "ses_other"):
        project_grant.bound_session_id = selected_session
        with pytest.raises(ControlError) as denied_campaign_state:
            server._authorize_campaign_state_argv(
                ["campaign-state", "ses_health"], project_grant,
            )
        assert denied_campaign_state.value.code == "ENVIRONMENT_AUTHORITY_DENIED"
    project_grant.bound_session_id = "ses_health"

    for invalid_argv in (
        ["campaign-state", "ses_health", "--evidence-limit", "129"],
        ["campaign-state", "ses_health", "--evidence-offset", "0",
         "--evidence-offset", "1"],
        ["campaign-state", "ses_health", "--workspace", "/workspace"],
    ):
        with pytest.raises(ControlError):
            server._translate_argv(invalid_argv, root, project_grant)
    workspace_grant = _GrantRecord(
        grant_id="workspace-health-grant",
        principal_id="principal-agent",
        host_root=tmp_path,
        sandbox_root="/workspace",
        scope="workspace",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "workspace-grant",
    )
    with pytest.raises(ControlError):
        server._authorize_campaign_state_argv(
            ["campaign-state", "ses_health"], workspace_grant,
        )

    # A retry with the same stable identity returns the admitted result and
    # does not invoke the capability twice within one Control process.
    replay = server.dispatch(invocation_request, peer_uid=0)
    assert replay == invocation
    assert len(calls) == 8

    unsupported = server.dispatch({
        **request,
        "request_id": "req_project_unknown_capability",
        "argv": ["invoke", "ses_health", "mncs-language:compile"],
    }, peer_uid=0)
    assert unsupported["error"]["code"] == "ENVIRONMENT_OPERATION_UNAVAILABLE"
    assert unsupported["error"]["details"]["status"] == "unknown"
    assert len(calls) == 8

    unbounded_invocation = server.dispatch({
        **request,
        "request_id": "req_project_projection_invoke_args",
        "argv": ["invoke", "ses_health",
                 "mncs-environment:ambient-projection-coherence",
                 "--cwd", "/workspace/project"],
    }, peer_uid=0)
    assert unbounded_invocation["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 8

    unbounded_resource_sample = server.dispatch({
        **request,
        "request_id": "req_project_resource_sample_args",
        "argv": ["invoke", "ses_health",
                 "mncs-system-monitor:system-resource-sample", "--executions",
                 "/workspace/project/receipt.json"],
    }, peer_uid=0)
    assert unbounded_resource_sample["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 8

    other_root = tmp_path / "other"
    other_root.mkdir()
    other_token = "other-project-invocation"
    server._grants[hashlib.sha256(other_token.encode()).hexdigest()] = _GrantRecord(
        grant_id="other-project-grant",
        principal_id="principal-agent",
        host_root=other_root,
        sandbox_root="/workspace/other",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "other-grant",
    )
    other_project_invocation = server.dispatch({
        **resource_sample_request,
        "grant": other_token,
        "request_id": "req_other_project_invoke",
        "cwd": "/workspace/other",
    }, peer_uid=0)
    assert other_project_invocation["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 8

    snapshot["authenticated_principal_id"] = "different-principal"
    foreign_invocation = server.dispatch({
        **request,
        "request_id": "req_project_invoke_foreign",
        "argv": ["invoke", "ses_health",
                 "mncs-environment:ambient-projection-coherence"],
    }, peer_uid=0)
    assert foreign_invocation["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 8

    foreign = server.dispatch({
        **request,
        "request_id": "req_project_health_foreign",
        "argv": ["complete", "ses_health", "--outcome", "done"],
    }, peer_uid=0)
    assert foreign["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 8

    unsupported = server.dispatch({
        **request,
        "request_id": "req_project_doctor_unavailable",
        "argv": ["doctor", "ses_health"],
    }, peer_uid=0)
    assert unsupported["error"]["code"] == "ENVIRONMENT_OPERATION_UNAVAILABLE"
    assert unsupported["error"]["details"]["status"] == "unknown"
    assert unsupported["error"]["details"]["operation"] == "doctor"
    assert len(calls) == 8


def test_campaign_state_read_uses_the_bound_compiler_project_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-compiler"
    project.mkdir(parents=True)
    token = "compiler-campaign-state-grant"

    class Store:
        def load_snapshot(self, session_id: str) -> dict[str, str]:
            assert session_id == "ses_compiler"
            return {"authenticated_principal_id": "principal-agent"}

        def close(self) -> None:
            pass

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        rights_provenance_path = tmp_path / "rights-provenance"

        def _pkg(self) -> object:
            return object()

        def _store(self, _pkg: object) -> Store:
            return Store()

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            repositories={"environment": "mncs-environment"},
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    project_grant = _GrantRecord(
        grant_id="compiler-campaign-state-grant",
        principal_id="principal-agent",
        host_root=project,
        sandbox_root="/workspace/mncs-compiler",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_compiler",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = project_grant
    calls: list[list[str]] = []

    def run(argv: list[str], **_kwargs: object) -> SimpleNamespace:
        calls.append(argv)
        return SimpleNamespace(
            returncode=0,
            stdout='{"evidence_count":1,"evidence_offset":0,"evidence_limit":1}\n',
            stderr="",
        )

    monkeypatch.setattr("mncs_control_mcp.environment_rpc.subprocess.run", run)
    request = {
        "grant": token,
        "request_id": "req_compiler_campaign_state",
        "argv": [
            "campaign-state", "ses_compiler", "--evidence-offset", "0",
            "--evidence-limit", "1",
        ],
        "cwd": "/workspace/mncs-compiler",
    }
    response = server.dispatch(request, peer_uid=0)
    assert response["ok"] is True
    assert json.loads(response["result"]["stdout"]) == {
        "evidence_count": 1, "evidence_offset": 0, "evidence_limit": 1,
    }
    assert calls[0][-6:] == [
        "campaign-state", "ses_compiler", "--evidence-offset", "0",
        "--evidence-limit", "1",
    ]

    project_grant.bound_session_id = "ses_other"
    denied = server.dispatch({
        **request,
        "request_id": "req_compiler_campaign_state_wrong_session",
    }, peer_uid=0)
    assert denied["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 1

    project_grant.bound_session_id = None
    unbound = server.dispatch({
        **request,
        "request_id": "req_compiler_campaign_state_unbound",
    }, peer_uid=0)
    assert unbound["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 1


def test_session_updates_is_a_selected_session_read_and_records_its_use(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    project.mkdir(parents=True)
    token = "session-updates-grant"
    observations: list[dict[str, object]] = []

    class Store:
        def load_snapshot(self, session_id: str) -> dict[str, str]:
            assert session_id == "ses_environment"
            return {"authenticated_principal_id": "principal-agent"}

        def close(self) -> None:
            pass

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        rights_provenance_path = tmp_path / "rights-provenance"

        def _pkg(self) -> object:
            return object()

        def _store(self, _pkg: object) -> Store:
            return Store()

        def record_read_operation_activity(self, **values: object) -> None:
            observations.append(values)

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            repositories={"environment": "mncs-environment"},
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="session-updates-grant",
        principal_id="principal-agent",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_environment",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = grant
    calls: list[list[str]] = []

    def run(argv: list[str], **_kwargs: object) -> SimpleNamespace:
        calls.append(argv)
        return SimpleNamespace(
            returncode=0,
            stdout='{"session_id":"ses_environment","index":119,"total":121,'
                   '"items":[{"kind":"authority.denied"}],"truncated":false}\n',
            stderr="",
        )

    monkeypatch.setattr("mncs_control_mcp.environment_rpc.subprocess.run", run)
    request = {
        "grant": token,
        "request_id": "req_session_updates_read",
        "argv": ["updates", "ses_environment", "--since", "119"],
        "cwd": "/workspace/mncs-environment",
    }

    response = server.dispatch(request, peer_uid=0)

    assert response["ok"] is True
    assert json.loads(response["result"]["stdout"])["items"] == [
        {"kind": "authority.denied"},
    ]
    assert calls[0][-4:] == ["updates", "ses_environment", "--since", "119"]
    assert EnvironmentRPCServer._request_session(request["argv"]) == "ses_environment"
    assert EnvironmentRPCServer._read_only_operation_identity(request["argv"]) == (
        "session.updates"
    )
    assert observations[0]["session_id"] == "ses_environment"
    assert observations[0]["repository"] == "mncs-environment"
    assert observations[0]["operation"] == "session.updates"
    assert observations[0]["outcome_status"] == "succeeded"

    grant.bound_session_id = "ses_other"
    denied = server.dispatch({
        **request, "request_id": "req_session_updates_other_session",
    }, peer_uid=0)
    assert denied["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 1

    grant.bound_session_id = "ses_environment"
    for invalid_argv in (
        ["updates", "ses_environment", "--since", "-1"],
        ["updates", "ses_environment", "--since", "2147483648"],
        ["updates", "ses_environment", "--since", "0", "--since", "1"],
        ["updates", "ses_environment", "--ack", "1"],
    ):
        with pytest.raises(ControlError):
            server._translate_argv(invalid_argv, project, grant)


def test_environmental_capability_projection_is_bounded_session_read_and_observed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    project.mkdir(parents=True)
    token = "environmental-capability-projection-grant"
    observations: list[dict[str, object]] = []

    class Store:
        def load_snapshot(self, session_id: str) -> dict[str, str]:
            assert session_id == "ses_environment"
            return {"authenticated_principal_id": "principal-agent"}

        def close(self) -> None:
            pass

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        rights_provenance_path = tmp_path / "rights-provenance"

        def _pkg(self) -> object:
            return object()

        def _store(self, _pkg: object) -> Store:
            return Store()

        def record_read_operation_activity(self, **values: object) -> None:
            observations.append(values)

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            repositories={"environment": "mncs-environment"},
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="environmental-capability-projection-grant",
        principal_id="principal-agent",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_environment",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = grant
    calls: list[list[str]] = []

    def run(argv: list[str], **_kwargs: object) -> SimpleNamespace:
        calls.append(argv)
        return SimpleNamespace(
            returncode=0,
            stdout='{"status":"ready","observation_count":1}\n',
            stderr="",
        )

    monkeypatch.setattr("mncs_control_mcp.environment_rpc.subprocess.run", run)
    argv = [
        "projections", "ses_environment", "--interpret", "environmental-capability",
        "--history-pages", "4", "--evidence-limit", "8",
        "--evidence-offset", "16", "--session-event-limit", "32",
        "--session-event-before-sequence", "128",
    ]
    request = {
        "grant": token,
        "request_id": "req_environmental_capability_projection",
        "argv": argv,
        "cwd": "/workspace/mncs-environment",
    }

    response = server.dispatch(request, peer_uid=0)

    assert response["ok"] is True
    assert json.loads(response["result"]["stdout"]) == {
        "status": "ready", "observation_count": 1,
    }
    assert calls[0][-len(argv):] == argv
    assert EnvironmentRPCServer._request_session(argv) == "ses_environment"
    assert EnvironmentRPCServer._read_only_operation_identity(argv) == (
        "environmental-capability.projection"
    )
    assert observations[0]["session_id"] == "ses_environment"
    assert observations[0]["repository"] == "mncs-environment"
    assert observations[0]["operation"] == "environmental-capability.projection"
    assert observations[0]["outcome_status"] == "succeeded"

    invalid_argvs = (
        ["projections", "ses_environment", "--interpret", "capabilities"],
        ["projections", "ses_environment", "--interpret", "environmental-capability",
         "--history-pages", "5"],
        ["projections", "ses_environment", "--interpret", "environmental-capability",
         "--evidence-limit", "33"],
        ["projections", "ses_environment", "--interpret", "environmental-capability",
         "--session-event-limit", "257"],
        ["projections", "ses_environment", "--interpret", "environmental-capability",
         "--session-event-limit", "0"],
        ["projections", "ses_environment", "--interpret", "environmental-capability",
         "--session-event-before-sequence", "0"],
        ["projections", "ses_environment", "--interpret", "environmental-capability",
         "--session-event-before-sequence", "2147483648"],
        ["projections", "ses_environment", "--interpret", "environmental-capability",
         "--apply", "write-projection"],
        ["projections", "ses_other", "--interpret", "environmental-capability"],
    )
    for invalid_argv in invalid_argvs:
        with pytest.raises(ControlError):
            server._translate_argv(invalid_argv, project, grant)

    workspace_grant = _GrantRecord(
        grant_id="workspace-projection-grant",
        principal_id="principal-agent",
        host_root=workspace,
        sandbox_root="/workspace",
        scope="workspace",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "workspace-grant",
        bound_session_id="ses_environment",
    )
    with pytest.raises(ControlError):
        server._translate_argv(argv, project, workspace_grant)
    assert len(calls) == 1
    assert len(observations) == 1


def test_project_projection_apply_is_one_selected_session_mutation(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-atlas"
    project.mkdir(parents=True)
    server = object.__new__(EnvironmentRPCServer)
    server.config = ControlConfig(
        workspace_root=workspace,
        repositories={"atlas": "mncs-atlas"},
        sandbox_home=tmp_path / "home",
        environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
    )
    grant = _GrantRecord(
        grant_id="project-projection-apply-grant",
        principal_id="principal-agent",
        host_root=project,
        sandbox_root="/workspace/mncs-atlas",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_atlas",
    )
    argv = ["projections", "ses_atlas", "--apply", "mncs-atlas:registry"]

    assert environment_rpc_module._requires_selected_session_for_mutation(
        "projections", argv,
    )
    assert EnvironmentRPCServer._read_only_operation_identity(argv) is None
    translated = server._translate_argv(argv, project, grant)
    assert translated[-len(argv):] == argv

    invalid_argvs = (
        ["projections", "ses_atlas", "--apply", "../README.md"],
        ["projections", "ses_atlas", "--apply", "mncs-atlas:registry", "--watch", "1"],
        ["projections", "ses_atlas", "--apply", "mncs-atlas:registry",
         "--interpret", "capabilities"],
        ["projections", "ses_other", "--apply", "mncs-atlas:registry"],
    )
    for invalid_argv in invalid_argvs:
        with pytest.raises(ControlError):
            server._translate_argv(invalid_argv, project, grant)

    workspace_grant = _GrantRecord(
        grant_id="workspace-projection-apply-grant",
        principal_id="principal-agent",
        host_root=workspace,
        sandbox_root="/workspace",
        scope="workspace",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "workspace-grant",
        bound_session_id="ses_atlas",
    )
    with pytest.raises(ControlError):
        server._translate_argv(argv, project, workspace_grant)


def test_project_rpc_invokes_only_its_fixed_verification_capabilities(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-compiler"
    project.mkdir(parents=True)
    token = "compiler-project-verification-grant"

    class Store:
        def load_snapshot(self, _session_id: str) -> dict[str, str]:
            return {"authenticated_principal_id": "principal-agent"}

        def close(self) -> None:
            pass

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        rights_provenance_path = tmp_path / "rights-provenance"

        def _pkg(self) -> object:
            return object()

        def _store(self, _pkg: object) -> Store:
            return Store()

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            repositories={"environment": "mncs-environment"},
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    project_grant = _GrantRecord(
        grant_id="compiler-project-verification-grant",
        principal_id="principal-agent",
        host_root=project,
        sandbox_root="/workspace/mncs-compiler",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_compiler",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = project_grant
    calls: list[tuple[list[str], dict[str, object]]] = []

    def run(argv: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append((argv, kwargs))
        return SimpleNamespace(returncode=0, stdout='{"status":"pass"}\n', stderr="")

    monkeypatch.setattr("mncs_control_mcp.environment_rpc.subprocess.run", run)
    request = {
        "grant": token,
        "request_id": "req_compiler_project_verification",
        "argv": [
            "invoke", "ses_compiler",
            "mncs-compiler:verification-executor/mncs-compiler.native-application-incremental-cache",
        ],
        "cwd": "/workspace/mncs-compiler",
    }

    accepted = server.dispatch(request, peer_uid=0)
    assert accepted["ok"] is True
    assert json.loads(accepted["result"]["stdout"]) == {"status": "pass"}
    assert calls[0][0][-3:] == request["argv"]
    assert calls[0][1]["env"]["MNCS_ENV_AUTH_PRINCIPAL_ID"] == "principal-agent"

    test_capability = "mncs-compiler:test/compiler-incremental"
    test_invocation = {
        **request,
        "request_id": "req_compiler_project_test",
        "argv": ["invoke", "ses_compiler", test_capability],
    }
    test_result = server.dispatch(test_invocation, peer_uid=0)
    assert test_result["ok"] is True
    assert calls[1][0][-3:] == test_invocation["argv"]
    assert calls[1][1]["env"]["MNCS_ENV_AUTH_PRINCIPAL_ID"] == "principal-agent"

    rejected_argv = [
        ["invoke", "ses_compiler", "mncs-test:verification-executor/native-test-provider"],
        ["invoke", "ses_compiler", request["argv"][2], "--unbounded-argument"],
        ["invoke", "ses_other", request["argv"][2]],
        ["invoke", "ses_compiler", "mncs-language:compile"],
        ["invoke", "ses_compiler", "mncs-test:test/native-test"],
        ["invoke", "ses_compiler", test_capability, "--unbounded-argument"],
        ["invoke", "ses_other", test_capability],
    ]
    for index, argv in enumerate(rejected_argv):
        rejected = server.dispatch({
            **request,
            "request_id": f"req_compiler_project_verification_rejected_{index}",
            "argv": argv,
        }, peer_uid=0)
        assert rejected["ok"] is False
    assert len(calls) == 2


def test_environment_project_rpc_admits_typed_native_application_flow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    (project / ".worktrees" / "gatec").mkdir(parents=True)
    compiler_project = workspace / "mncs-compiler"
    (compiler_project / ".worktrees" / "gatec").mkdir(parents=True)
    unrelated_project = workspace / "mncs-test"
    (unrelated_project / ".worktrees" / "gatec").mkdir(parents=True)
    token = "environment-native-application-gatec-grant"
    compiler_token = "compiler-native-application-gatec-grant"
    unrelated_token = "unrelated-native-application-gatec-grant"

    class Store:
        def load_snapshot(self, _session_id: str) -> dict[str, str]:
            return {"authenticated_principal_id": "principal-agent"}

        def close(self) -> None:
            pass

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        rights_provenance_path = tmp_path / "rights-provenance"

        def _pkg(self) -> object:
            return object()

        def _store(self, _pkg: object) -> Store:
            return Store()

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            repositories={"environment": "mncs-environment"},
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = _GrantRecord(
        grant_id="environment-native-application-gatec-grant",
        principal_id="principal-agent",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_gatec",
    )
    server._grants[hashlib.sha256(compiler_token.encode()).hexdigest()] = _GrantRecord(
        grant_id="compiler-native-application-gatec-grant",
        principal_id="principal-agent",
        host_root=compiler_project,
        sandbox_root="/workspace/mncs-compiler",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "compiler-grant",
        bound_session_id="ses_compiler",
    )
    server._grants[hashlib.sha256(unrelated_token.encode()).hexdigest()] = _GrantRecord(
        grant_id="unrelated-native-application-gatec-grant",
        principal_id="principal-agent",
        host_root=unrelated_project,
        sandbox_root="/workspace/mncs-test",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "unrelated-grant",
        bound_session_id="ses_gatec",
    )
    calls: list[tuple[list[str], dict[str, object]]] = []

    def run(argv: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append((argv, kwargs))
        return SimpleNamespace(returncode=0, stdout='{"status":"stored"}\n', stderr="")

    monkeypatch.setattr("mncs_control_mcp.environment_rpc.subprocess.run", run)
    base = {
        "grant": token,
        "cwd": "/workspace/mncs-environment/.worktrees/gatec",
    }
    build_argv = [
        "invoke", "ses_gatec", "mncs-compiler:native-application-build",
        "--", "--request-file", "build/gatec/request.json",
    ]
    built = server.dispatch({
        **base, "request_id": "req_gatec_application_build", "argv": build_argv,
    }, peer_uid=0)
    assert built["ok"] is True
    assert calls[0][0][-len(build_argv):] == build_argv

    typed_call = json.dumps({"arguments": [{"record": {
        "type_identity": (
            "mncs:0.2:record-type:tests.native_readiness::ReadinessRequest::"
            "case_index%3Au64%3Bexpected_tests%3Au64%3Bseed%3Au64%3B"
        ),
        "name": "ReadinessRequest",
        "fields": [
            ["case_index", {"integer": {"type": {"bits": 64, "signed": False}, "value": 7}}],
            ["expected_tests", {"integer": {"type": {"bits": 64, "signed": False}, "value": 4}}],
            ["seed", {"integer": {"type": {"bits": 64, "signed": False}, "value": 42}}],
        ],
    }}]}, sort_keys=True, separators=(",", ":"))
    execution_argv = [
        "invoke", "ses_gatec", "mncs-forge:native-application-execution",
        "--effect-repository", "mncs-compiler",
        "--input-artifact", "native-application-build",
        "mncs-compiler:native-application-build", "cap_0123456789abcdef",
        "native-application-build.json", "--", "--call-json",
        typed_call,
    ]
    executed = server.dispatch({
        **base, "request_id": "req_gatec_application_execution", "argv": execution_argv,
    }, peer_uid=0)
    assert executed["ok"] is True
    assert calls[1][0][-len(execution_argv):] == execution_argv

    structured_provider = {
        "schema_version": "mncs.forge.structured-file-capability/1",
        "capability_identity": (
            "mncs:0.2:capability:mncs.test.digest::digest_app::test_artifact"
        ),
        "input_schema": "mncs.test.digest-request/1",
        "input_value": {"schema_version": "mncs.test.digest-request/1", "artifact": "request"},
        "output_schema": "mncs.test.digest/1",
    }
    call_with_provider = {
        "arguments": json.loads(typed_call)["arguments"],
        "capability_providers": [structured_provider],
    }
    execution_with_provider_argv = [
        *execution_argv[:-1],
        json.dumps(call_with_provider, sort_keys=True, separators=(",", ":")),
    ]
    executed_with_provider = server.dispatch({
        **base,
        "request_id": "req_gatec_application_execution_with_capability",
        "argv": execution_with_provider_argv,
    }, peer_uid=0)
    assert executed_with_provider["ok"] is True
    assert calls[2][0][-len(execution_with_provider_argv):] == execution_with_provider_argv

    compiler_execution_argv = [
        "invoke", "ses_compiler", *execution_with_provider_argv[2:],
    ]
    compiler_execution = server.dispatch({
        "grant": compiler_token,
        "cwd": "/workspace/mncs-compiler/.worktrees/gatec",
        "request_id": "req_compiler_application_execution_with_capability",
        "argv": compiler_execution_argv,
    }, peer_uid=0)
    assert compiler_execution["ok"] is True, compiler_execution
    assert calls[3][0][-len(compiler_execution_argv):] == compiler_execution_argv

    compiler_wrong_session = server.dispatch({
        "grant": compiler_token,
        "cwd": "/workspace/mncs-compiler/.worktrees/gatec",
        "request_id": "req_compiler_application_execution_wrong_session",
        "argv": ["invoke", "ses_other", *compiler_execution_argv[2:]],
    }, peer_uid=0)
    assert compiler_wrong_session["ok"] is False
    assert compiler_wrong_session["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"

    unrelated_execution = server.dispatch({
        "grant": unrelated_token,
        "cwd": "/workspace/mncs-test/.worktrees/gatec",
        "request_id": "req_unrelated_application_execution",
        "argv": execution_argv,
    }, peer_uid=0)
    assert unrelated_execution["ok"] is False
    assert unrelated_execution["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"

    for index, invalid_argv in enumerate((
        [*build_argv, "--timeout-seconds", "900"],
        [*execution_argv[:-2], "--call-json", '{"callable":"arbitrary"}'],
        ["invoke", "ses_other", *build_argv[2:]],
        [
            "invoke", "ses_gatec", "mncs-forge:native-application-execution",
            "--effect-repository", "mncs-forge",
            *execution_argv[5:],
        ],
        [
            "invoke", "ses_gatec", "mncs-forge:native-application-execution",
            *execution_argv[5:],
        ],
        ["invoke", "ses_gatec", "mncs-forge:native-application-execution",
         "--input-artifact", "other", "mncs-compiler:native-application-build",
         "cap_0123456789abcdef", "native-application-build.json", "--",
         "--call-json", '{"arguments":{}}'],
        [
            *execution_argv[:-1],
            json.dumps({**call_with_provider,
                        "capability_providers": [structured_provider, structured_provider]},
                       sort_keys=True, separators=(",", ":")),
        ],
        [
            *execution_argv[:-1],
            json.dumps({
                **call_with_provider,
                "capability_providers": [{
                    **structured_provider,
                    "schema_version": "mncs.forge.structured-file-capability/0",
                }],
            }, sort_keys=True, separators=(",", ":")),
        ],
    )):
        rejected = server.dispatch({
            **base,
            "request_id": f"req_gatec_application_rejected_{index}",
            "argv": invalid_argv,
        }, peer_uid=0)
        assert rejected["ok"] is False
    assert len(calls) == 4


def test_compiler_project_rpc_admits_only_its_typed_native_application_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-compiler"
    checkout = project / ".worktrees" / "rights-handoff"
    checkout.mkdir(parents=True)
    token = "compiler-native-application-build-grant"

    class Store:
        def load_snapshot(self, _session_id: str) -> dict[str, str]:
            return {"authenticated_principal_id": "principal-agent", "bindings": [{"capability": "mncs-compiler:native-application-build", "timeout_seconds": 600}]}

        def close(self) -> None:
            pass

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        rights_provenance_path = tmp_path / "rights-provenance"

        def _pkg(self) -> object:
            return object()

        def _store(self, _pkg: object) -> Store:
            return Store()

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            repositories={
                "environment": "mncs-environment",
                "compiler": "mncs-compiler",
            },
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = _GrantRecord(
        grant_id="compiler-native-application-build-grant",
        principal_id="principal-agent",
        host_root=project,
        sandbox_root="/workspace/mncs-compiler",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_compiler",
    )
    calls: list[tuple[list[str], dict[str, object]]] = []

    def run(argv: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append((argv, kwargs))
        return SimpleNamespace(returncode=0, stdout='{"status":"stored"}\n', stderr="")

    monkeypatch.setattr("mncs_control_mcp.environment_rpc.subprocess.run", run)
    build_argv = [
        "invoke", "ses_compiler", "mncs-compiler:native-application-build",
        "--", "--request-file", ".build/rights-handoff/request.json",
    ]
    request = {
        "grant": token,
        "request_id": "req_compiler_native_application_build",
        "cwd": "/workspace/mncs-compiler/.worktrees/rights-handoff",
        "argv": build_argv,
    }

    built = server.dispatch(request, peer_uid=0)
    assert built["ok"] is True
    assert json.loads(built["result"]["stdout"]) == {"status": "stored"}
    assert calls[0][0][-len(build_argv):] == build_argv
    # Fixed file/argv requests never consume the live MCP transport's stdin.
    assert calls[0][1]["stdin"] == subprocess.DEVNULL
    assert calls[0][1]["timeout"] == 660
    assert calls[0][1]["env"]["MNCS_ENV_AUTH_PRINCIPAL_ID"] == "principal-agent"

    rejected_argv = (
        (["invoke", "ses_other", *build_argv[2:]], "ENVIRONMENT_AUTHORITY_DENIED"),
        ([*build_argv[:-1], "../outside.json"], "ENVIRONMENT_AUTHORITY_DENIED"),
        ([*build_argv[:-1], ".build/../outside.json"], "ENVIRONMENT_AUTHORITY_DENIED"),
        ([*build_argv[:-1], "/tmp/request.json"], "ENVIRONMENT_AUTHORITY_DENIED"),
        ([*build_argv, "--timeout-seconds", "900"], "ENVIRONMENT_AUTHORITY_DENIED"),
        (["invoke", "ses_compiler", "mncs-forge:native-application-execution"],
         "ENVIRONMENT_AUTHORITY_DENIED"),
        (["invoke", "ses_compiler", "mncs-language:compile"],
         "ENVIRONMENT_OPERATION_UNAVAILABLE"),
    )
    for index, (argv, expected_code) in enumerate(rejected_argv):
        rejected = server.dispatch({
            **request,
            "request_id": f"req_compiler_native_application_build_rejected_{index}",
            "argv": argv,
        }, peer_uid=0)
        assert rejected["ok"] is False
        assert rejected["error"]["code"] == expected_code
    assert len(calls) == 1


def test_project_rpc_invokes_the_declared_canonical_test_vm_capability(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-test"
    project.mkdir(parents=True)
    token = "test-project-canonical-vm-grant"

    class Store:
        def load_snapshot(self, _session_id: str) -> dict[str, str]:
            return {"authenticated_principal_id": "principal-agent"}

        def close(self) -> None:
            pass

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"

        def _pkg(self) -> object:
            return object()

        def _store(self, _pkg: object) -> Store:
            return Store()

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            repositories={"environment": "mncs-environment"},
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = _GrantRecord(
        grant_id="test-project-canonical-vm-grant",
        principal_id="principal-agent",
        host_root=project,
        sandbox_root="/workspace/mncs-test",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_test",
    )
    calls: list[list[str]] = []

    def run(argv: list[str], **_kwargs: object) -> SimpleNamespace:
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout='{"status":"pass"}\n', stderr="")

    monkeypatch.setattr("mncs_control_mcp.environment_rpc.subprocess.run", run)
    request = {
        "grant": token,
        "request_id": "req_test_canonical_vm",
        "argv": ["invoke", "ses_test", "mncs-test:canonical-vm-tests"],
        "cwd": "/workspace/mncs-test",
    }

    accepted = server.dispatch(request, peer_uid=0)
    assert accepted["ok"] is True
    assert calls[0][-3:] == request["argv"]

    for index, argv in enumerate((
        ["invoke", "ses_other", "mncs-test:canonical-vm-tests"],
        ["invoke", "ses_test", "mncs-test:canonical-vm-tests", "--arbitrary"],
        ["invoke", "ses_test", "mncs-language:compile"],
    )):
        rejected = server.dispatch({
            **request,
            "request_id": f"req_test_canonical_vm_rejected_{index}",
            "argv": argv,
        }, peer_uid=0)
        assert rejected["ok"] is False
    assert len(calls) == 1


def test_project_rpc_exposes_session_bound_system_observability(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    project.mkdir(parents=True)
    token = "test-environment-grant"
    calls: list[tuple[list[str], dict[str, object]]] = []
    loaded_sessions: list[str] = []

    class Store:
        def load_snapshot(self, session_id: str) -> dict[str, str]:
            loaded_sessions.append(session_id)
            return {"authenticated_principal_id": "principal-agent"}

        def close(self) -> None:
            pass

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"

        def _pkg(self) -> object:
            return object()

        def _store(self, _pkg: object) -> Store:
            return Store()

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            repositories={"environment": "mncs-environment"},
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="project-observability-grant",
        principal_id="principal-agent",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_selected",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = grant

    def run(argv: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append((argv, kwargs))
        return SimpleNamespace(
            returncode=0,
            stdout='{"schema":"mncs.system-monitor.observability.v1","status":"ok"}\n',
            stderr="",
        )

    monkeypatch.setattr("mncs_control_mcp.environment_rpc.subprocess.run", run)
    request = {
        "grant": token,
        "request_id": "req_project_system_observability",
        "argv": [
            "invoke", "ses_selected", "mncs-system-monitor:system-observability",
        ],
        "cwd": "/workspace/mncs-environment",
    }
    admitted = server.dispatch(request, peer_uid=0)
    assert admitted["ok"] is True
    assert json.loads(admitted["result"]["stdout"])["status"] == "ok"
    assert calls[0][0][-3:] == request["argv"]
    assert calls[0][1]["env"]["MNCS_ENV_AUTH_PRINCIPAL_ID"] == "principal-agent"
    assert calls[0][1]["env"]["MNCS_ENV_RPC_REQUEST_ID"] == request["request_id"]
    assert loaded_sessions == ["ses_selected"]

    wrong_session = server.dispatch({
        **request,
        "request_id": "req_project_system_observability_wrong_session",
        "argv": [
            "invoke", "ses_other", "mncs-system-monitor:system-observability",
        ],
    }, peer_uid=0)
    assert wrong_session["ok"] is False
    assert wrong_session["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 1
    assert loaded_sessions == ["ses_selected"]

    extra_arguments = server.dispatch({
        **request,
        "request_id": "req_project_system_observability_extra_arguments",
        "argv": [
            "invoke", "ses_selected", "mncs-system-monitor:system-observability",
            "--include-process-details",
        ],
    }, peer_uid=0)
    assert extra_arguments["ok"] is False
    assert extra_arguments["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 1
    assert loaded_sessions == ["ses_selected"]


def test_project_rpc_exposes_only_typed_resource_headroom_evaluation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    project.mkdir(parents=True)
    token = "project-resource-headroom"
    calls: list[tuple[list[str], dict[str, object]]] = []

    class Store:
        def load_snapshot(self, session_id: str) -> dict[str, str]:
            assert session_id == "ses_resource"
            return {"authenticated_principal_id": "principal-agent"}

        def close(self) -> None:
            pass

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"

        def _pkg(self) -> object:
            return object()

        def _store(self, _pkg: object) -> Store:
            return Store()

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            repositories={"environment": "mncs-environment"},
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="project-resource-grant",
        principal_id="principal-agent",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_resource",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = grant

    def run(argv: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append((argv, kwargs))
        return SimpleNamespace(
            returncode=0,
            stdout=(
                '{"schema_version":"mncs.automation.resource-headroom-evaluation/1",'
                '"condition":"unknown"}\n'
            ),
            stderr="",
        )

    monkeypatch.setattr("mncs_control_mcp.environment_rpc.subprocess.run", run)
    invocation_argv = [
        "invoke", "ses_resource",
        "mncs-automation:automation-resource-headroom-evaluation",
        "--input-artifact", "monitor-sample",
        "mncs-system-monitor:system-resource-sample",
        "cap_0123456789abcdef", "system-resource-sample.json", "--",
        "--input-name", "monitor-sample",
        "--measurement-execution", "pending-forge-execution",
        "--measurement-subject-identity", "pending-forge-subject",
        "--intent-identity", "compiler-resource-loop-next",
        "--requested-memory-bytes", "1073741824",
        "--measurement-scale-percent", "125",
        "--minimum-host-headroom-bytes", "268435456",
        "--max-age-ms", "60000",
    ]
    request = {
        "grant": token,
        "request_id": "req_resource_headroom_invoke",
        "argv": invocation_argv,
        "cwd": "/workspace/mncs-environment",
    }
    response = server.dispatch(request, peer_uid=0)

    assert response["ok"] is True
    assert json.loads(response["result"]["stdout"])["condition"] == "unknown"
    assert calls[0][0][-len(invocation_argv):] == invocation_argv
    assert calls[0][1]["env"]["MNCS_ENV_AUTH_PRINCIPAL_ID"] == "principal-agent"
    assert calls[0][1]["env"]["MNCS_ENV_RPC_REQUEST_ID"] == "req_resource_headroom_invoke"
    assert server.dispatch(request, peer_uid=0) == response
    assert len(calls) == 1

    compiler_loop_invocations = [
        ["invoke", "ses_resource", "mncs-forge:provider-artifact-execution"],
        ["invoke", "ses_resource", "mncs-system-monitor:system-resource-sample",
         "--input-artifact", "forge-receipt",
         "mncs-forge:provider-artifact-execution", "cap_0123456789abcdef",
         "forge-execution-receipt.json"],
        ["invoke", "ses_resource", "mncs-forge:compiler-vm-scheduled-work",
         "--input-artifact", "automation-decision",
         "mncs-automation:automation-resource-headroom-evaluation",
         "cap_0123456789abcdef", "resource-headroom-decision.json",
         "--input-artifact", "forge-receipt",
         "mncs-forge:provider-artifact-execution", "cap_0123456789abcdef",
         "forge-execution-receipt.json"],
    ]
    for index, argv in enumerate(compiler_loop_invocations):
        accepted = server.dispatch({
            **request,
            "request_id": f"req_compiler_loop_invoke_{index}",
            "argv": argv,
        }, peer_uid=0)
        assert accepted["ok"] is True
        assert calls[-1][0][-len(argv):] == argv

    rejected_compiler_loop_invocations = [
        compiler_loop_invocations[1][:-1] + ["../forge-execution-receipt.json"],
        compiler_loop_invocations[1][:6] + ["cap_invalid"] + compiler_loop_invocations[1][7:],
        compiler_loop_invocations[2][:5] + [
            "mncs-system-monitor:system-resource-sample",
        ] + compiler_loop_invocations[2][6:],
        compiler_loop_invocations[2][:-5],
        compiler_loop_invocations[2][:-1] + ["../forge-execution-receipt.json"],
        ["invoke", "ses_other", "mncs-forge:provider-artifact-execution"],
        compiler_loop_invocations[2] + ["--unbounded"],
    ]
    for index, argv in enumerate(rejected_compiler_loop_invocations):
        rejected = server.dispatch({
            **request,
            "request_id": f"req_compiler_loop_rejected_{index}",
            "argv": argv,
        }, peer_uid=0)
        assert rejected["ok"] is False
    assert len(calls) == 4

    bad_requests = [
        invocation_argv[:6] + ["cap_invalid"] + invocation_argv[7:],
        invocation_argv[:5] + ["mncs-forge:execution-receipts"] + invocation_argv[6:],
        invocation_argv[:7] + ["../system-resource-sample.json"] + invocation_argv[8:],
        invocation_argv[:-2] + ["--max-age-ms", "86400001"],
        invocation_argv + ["--mncs", "/bin/false"],
    ]
    for index, argv in enumerate(bad_requests):
        rejected = server.dispatch({
            **request,
            "request_id": f"req_resource_headroom_rejected_{index}",
            "argv": argv,
        }, peer_uid=0)
        assert rejected["ok"] is False
    assert len(calls) == 4

    grant.bound_session_id = "ses_other"
    wrong_session = server.dispatch({
        **request,
        "request_id": "req_resource_headroom_wrong_session",
    }, peer_uid=0)
    assert wrong_session["ok"] is False
    assert wrong_session["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 4


def test_store_verify_rpc_is_session_bound_and_read_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = "store-verify-capability"
    root = tmp_path / "project"
    root.mkdir()
    snapshot = {"authenticated_principal_id": "principal-agent"}

    class Store:
        def load_snapshot(self, session_id: str):
            assert session_id in {"ses_store_verify", "ses_foreign"}
            return snapshot

        def close(self) -> None:
            pass

    class Environment:
        state_dir = tmp_path / "canonical-environment-state"
        environment_path = tmp_path / "environment-source"

        def _pkg(self):
            return object()

        def _store(self, _pkg):
            return Store()

    server = EnvironmentRPCServer(
        ControlConfig(
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = _GrantRecord(
        grant_id="grant-store-verify-test",
        principal_id="principal-agent",
        host_root=root,
        sandbox_root="/workspace/project",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        stdout = (
            '{"generation":7}\n'
            if argv[-1] == "--generation"
            else '{"generation":7,"objects_verified":43000}\n'
        )
        return SimpleNamespace(
            returncode=0,
            stdout=stdout,
            stderr="",
        )

    monkeypatch.setattr("mncs_control_mcp.environment_rpc.subprocess.run", run)

    request = {
        "grant": token,
        "request_id": "req_store_verify_authorized",
        "argv": ["store", "--session", "ses_store_verify", "--verify"],
        "cwd": "/workspace/project",
    }
    response = server.dispatch(request, peer_uid=0)

    assert response["ok"] is True
    assert response["result"]["exit_code"] == 0
    assert json.loads(response["result"]["stdout"]) == {
        "generation": 7, "objects_verified": 43000,
    }
    assert len(calls) == 1
    assert calls[0][0][4:8] == [
        "--state-dir", str(Environment.state_dir), "--persistence", "store",
    ]
    assert calls[0][0][-4:] == [
        "store", "--session", "ses_store_verify", "--verify",
    ]
    assert calls[0][1]["cwd"] == root
    assert calls[0][1]["env"]["MNCS_ENV_AUTH_PRINCIPAL_ID"] == "principal-agent"
    assert calls[0][1]["env"]["MNCS_ENV_RPC_REQUEST_ID"] == "req_store_verify_authorized"

    generation_query = server.dispatch({
        **request,
        "request_id": "req_store_generation_authorized",
        "argv": ["store", "--session", "ses_store_verify", "--generation"],
    }, peer_uid=0)
    assert generation_query["ok"] is True
    assert generation_query["result"]["exit_code"] == 0
    assert json.loads(generation_query["result"]["stdout"]) == {
        "generation": 7,
    }
    assert len(calls) == 2
    assert calls[1][0][-4:] == [
        "store", "--session", "ses_store_verify", "--generation",
    ]
    assert calls[1][1]["env"]["MNCS_ENV_RPC_REQUEST_ID"] == (
        "req_store_generation_authorized"
    )

    for index, argv in enumerate((
        ["store"],
        ["store", "--verify"],
        ["store", "--session=ses_store_verify", "--verify"],
        ["store", "--session", "not-a-session", "--verify"],
        ["store", "--session", "ses_store_verify", "--verify", "--write"],
        ["store", "--session", "ses_store_verify", "--generation", "--write"],
        ["store", "--session", "ses_store_verify", "--generation", "--verify"],
        ["store", "--session", "ses_store_verify", "--verify",
         "--state-dir", str(tmp_path / "other-store")],
    )):
        rejected = server.dispatch({
            **request,
            "request_id": f"req_store_verify_rejected_{index}",
            "argv": argv,
        }, peer_uid=0)
        assert rejected["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 2

    snapshot["authenticated_principal_id"] = "different-principal"
    foreign = server.dispatch({
        **request,
        "request_id": "req_store_verify_foreign_session",
        "argv": ["store", "--session", "ses_foreign", "--verify"],
    }, peer_uid=0)
    assert foreign["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 2

    foreign_generation = server.dispatch({
        **request,
        "request_id": "req_store_generation_foreign_session",
        "argv": ["store", "--session", "ses_foreign", "--generation"],
    }, peer_uid=0)
    assert foreign_generation["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(calls) == 2


def test_retire_rpc_scopes_inventory_and_project_mutation(tmp_path: Path) -> None:
    projects = tmp_path / "projects"
    projects.mkdir()
    host_root = projects / "mncs-environment"
    host_root.mkdir()
    (host_root / ".git").mkdir()
    compiler_root = projects / "mncs-compiler"
    compiler_root.mkdir()
    (compiler_root / ".git").mkdir()
    non_repository = projects / "not-a-repository"
    non_repository.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / ".git").mkdir()
    (projects / "linked-repository").symlink_to(outside, target_is_directory=True)
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=projects,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="grant-retire-test",
        principal_id="principal-test",
        host_root=host_root,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    translated = server._translate_argv(
        ["retire", "ses_test", "--repository", "/workspace/mncs-environment",
         "--inventory", "--dry-run"],
        host_root,
        grant,
    )
    assert translated == ["retire", "ses_test", "--repository", str(host_root),
                          "--inventory", "--dry-run"]

    cross_project = server._translate_argv(
        ["retire", "ses_test", "--repository", "mncs-compiler",
         "--inventory", "--dry-run"],
        host_root,
        grant,
    )
    assert cross_project == [
        "retire", "ses_test", "--repository", str(compiler_root),
        "--inventory", "--dry-run",
    ]
    equals = server._translate_argv(
        ["retire", "ses_test", "--repository=/workspace/mncs-compiler",
         "--inventory", "--dry-run"],
        host_root,
        grant,
    )
    assert equals == [
        "retire", "ses_test", "--repository=" + str(compiler_root),
        "--inventory", "--dry-run",
    ]

    scoped_worktree = server._translate_argv(
        ["retire", "ses_test", "--repository", "/workspace/mncs-environment",
         "--worktree", "/workspace/mncs-environment/.worktrees/reviewed",
         "--canonical", "origin/main"],
        host_root,
        grant,
    )
    assert scoped_worktree == [
        "retire", "ses_test", "--repository", str(host_root),
        "--worktree", str(host_root / ".worktrees" / "reviewed"),
        "--canonical", "origin/main",
    ]
    scoped_branch = server._translate_argv(
        ["retire", "ses_test", "--repository=mncs-environment",
         "--branch=campaign/finished", "--dry-run"],
        host_root,
        grant,
    )
    assert scoped_branch == [
        "retire", "ses_test", "--repository=" + str(host_root),
        "--branch=campaign/finished", "--dry-run",
    ]

    for argv in (
        ["retire", "ses_test", "--repository", "mncs-compiler",
         "--branch", "campaign/foreign"],
        ["retire", "ses_test", "--repository", "mncs-environment", "--prune"],
        ["retire", "ses_test", "--repository", "mncs-environment",
         "--worktree", "/tmp/foreign-worktree"],
        ["retire", "ses_test", "--repository", "mncs-environment",
         "--worktree", "../outside"],
        ["retire", "ses_test", "--repository", "mncs-environment",
         "--branch", "campaign/finished", "--dry-run=false"],
    ):
        with pytest.raises(ControlError):
            server._translate_argv(argv, host_root, grant)

    workspace_grant = _GrantRecord(
        grant_id="workspace-retire-test", principal_id="principal-test",
        host_root=projects, sandbox_root="/workspace", scope="workspace", uid=0,
        expires_at=time.monotonic() + 60, token_file=tmp_path / "workspace-grant",
    )
    with pytest.raises(ControlError):
        server._translate_argv(
            ["retire", "ses_test", "--repository", "mncs-environment",
             "--branch", "campaign/finished"],
            host_root,
            workspace_grant,
        )

    for argv in (
        ["retire", "ses_test", "--repository", "/workspace/mncs-environment", "--inventory"],
        ["retire", "ses_test", "--repository", "/workspace/mncs-environment",
         "--inventory", "--dry-run", "--execution-root", "/"],
        ["retire", "ses_test", "--repository", "/workspace/mncs-environment",
         "--inventory", "--dry-run", "--sandbox-root", "/workspace"],
        ["retire", "ses_test", "--repository", "/workspace/mncs-environment",
         "--inventory", "--dry-run", "--canonical=refs/heads/private"],
    ):
        with pytest.raises(ControlError):
            server._translate_argv(argv, host_root, grant)

    for repository in (
        "../outside",
        "nested/repository",
        "/home/agent/mncs-compiler",
        "/workspace/../outside",
        "linked-repository",
        "not-a-repository",
        "missing-repository",
    ):
        with pytest.raises(ControlError):
            server._translate_argv(
                ["retire", "ses_test", "--repository", repository,
                 "--inventory", "--dry-run"],
                host_root,
                grant,
            )


def test_retire_rpc_maps_sibling_inventory_to_project_sandbox_alias(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    projects = tmp_path / "projects"
    host_root = projects / "mncs-control-mcp"
    compiler_root = projects / "mncs-compiler"
    for checkout in (host_root, compiler_root):
        (checkout / ".git").mkdir(parents=True)
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=projects,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(
            state_dir=tmp_path / "state", environment_path=tmp_path / "environment-source",
        ),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="grant-retire-inventory-dispatch-test",
        principal_id="principal-test",
        host_root=host_root,
        sandbox_root="/workspace/mncs-control-mcp",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    monkeypatch.setattr(server, "_grant", lambda _request, _peer: grant)
    monkeypatch.setattr(server, "_authorize_session", lambda *_args: None)
    invocations: list[tuple[list[str], dict[str, object]]] = []

    def run(argv: list[str], **kwargs: object) -> SimpleNamespace:
        invocations.append((argv, kwargs))
        return SimpleNamespace(returncode=0, stdout="{}\n", stderr="")

    monkeypatch.setattr(environment_rpc_module.subprocess, "run", run)
    response = server._dispatch_once(
        {
            "cwd": "/workspace/mncs-control-mcp",
            "argv": [
                "retire", "ses_test", "--repository", "mncs-compiler",
                "--inventory", "--dry-run",
            ],
            "request_id": "req_retire_sibling_inventory_dispatch_test",
        },
        peer_uid=grant.uid,
    )

    assert response["ok"] is True
    assert len(invocations) == 1
    argv, kwargs = invocations[0]
    assert kwargs["cwd"] == host_root
    assert argv[argv.index("--repository") + 1] == str(compiler_root)
    assert argv[argv.index("--execution-root") + 1] == str(compiler_root)
    assert argv[argv.index("--sandbox-root") + 1] == "/workspace/mncs-compiler"


def test_retire_rpc_requires_continuation_selected_session_before_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    projects = tmp_path / "projects"
    projects.mkdir()
    host_root = projects / "mncs-environment"
    host_root.mkdir()
    (host_root / ".git").mkdir()
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=projects,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(
            state_dir=tmp_path / "state", environment_path=tmp_path / "environment-source",
        ),
        policy=object(),
    )
    token = "retire-selection-fence"
    grant = _GrantRecord(
        grant_id="retire-selection-grant", principal_id="principal-test",
        host_root=host_root, sandbox_root="/workspace/mncs-environment",
        scope="project", uid=0, expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = grant
    monkeypatch.setattr(server, "_authorize_session", lambda *_args: None)
    run = mock.Mock(return_value=subprocess.CompletedProcess(
        args=[], returncode=0, stdout="{}\n", stderr="",
    ))
    monkeypatch.setattr(environment_rpc_module.subprocess, "run", run)

    def request(identity: str):
        return server.dispatch({
            "grant": token,
            "request_id": identity,
            "argv": ["retire", "ses_test", "--repository", "mncs-environment",
                     "--branch", "campaign/finished"],
            "cwd": "/workspace/mncs-environment",
        }, peer_uid=0)

    unselected = request("req_retire_unselected")
    assert unselected["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert run.call_count == 0

    grant.bound_session_id = "ses_test"
    selected = request("req_retire_selected")
    assert selected["ok"] is True
    assert selected["result"]["exit_code"] == 0
    assert run.call_count == 1
    forwarded = run.call_args.args[0]
    assert "--execution-root" in forwarded
    assert str(host_root) in forwarded
    assert "--sandbox-root" in forwarded
    assert "/workspace/mncs-environment" in forwarded


def test_entry_preserves_and_bounds_configured_workspace_root(tmp_path: Path) -> None:
    projects = tmp_path / "projects"
    project = projects / "mncs-environment"
    definition_dir = project / ".mncs"
    definition_dir.mkdir(parents=True)
    definition = definition_dir / "environment.json"
    definition.write_text(
        json.dumps({"workspace_root": "../..", "workspace_scope": {"kind": "workspace"}}),
        encoding="utf-8",
    )
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=projects,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    workspace_grant = _GrantRecord(
        grant_id="workspace-grant",
        principal_id="principal-test",
        host_root=projects,
        sandbox_root="/workspace",
        scope="workspace",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    translated = server._translate_argv(
        ["enter"], project, workspace_grant
    )

    assert translated == ["enter"]

    project_grant = _GrantRecord(
        grant_id="project-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "project-grant",
    )
    with pytest.raises(ControlError, match="exceeds the execution grant") as raised:
        server._translate_argv(["enter"], project, project_grant)
    assert raised.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"

    outside_definition = tmp_path / "outside-environment.json"
    outside_definition.write_text(json.dumps({"workspace_root": "."}), encoding="utf-8")
    definition.unlink()
    definition.symlink_to(outside_definition)
    with pytest.raises(ControlError, match="discovered Environment definition") as raised:
        server._translate_argv(["enter"], project, workspace_grant)
    assert raised.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"


def test_project_entry_maps_workspace_without_campaign_id(tmp_path: Path) -> None:
    projects = tmp_path / "projects"
    project = projects / "mncs-environment"
    (project / ".mncs").mkdir(parents=True)
    definition = project / ".mncs" / "environment.json"
    definition.write_text(
        json.dumps({"workspace_scope": {"repositories": ["mncs-environment"]}}),
        encoding="utf-8",
    )
    (project / ".mncs" / "project.json").write_text(json.dumps({
        "contracts": {"provides": [{"invocation": {"toolchains": {
            "MNCS_COMPILER_CHECKOUT": {"repository": "mncs-compiler", "path": "."},
            "MNCS_LANGUAGE": {"repository": "mncs-language", "path": "target/release/mncs"},
            "MNCS_VM_CHECKOUT": {"repository": "mncs-vm", "path": "."},
        }}}]},
    }), encoding="utf-8")
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=projects,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="project-entry-no-campaign",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    translated = server._translate_argv(
        ["enter", "--definition", "/workspace/mncs-environment/.mncs/environment.json"],
        project,
        grant,
    )

    assert translated == [
        "enter", "--definition", str(definition), "--workspace", str(projects),
    ]

    definition.write_text(
        json.dumps({
            "workspace_scope": {"kind": "workspace", "repositories": [
                "mncs-environment", "mncs-compiler", "mncs-language", "mncs-vm",
            ]},
            "intent": {
                "repositories": ["mncs-environment"],
                "protected_repositories": ["mncs-compiler", "mncs-language", "mncs-vm"],
            },
        }),
        encoding="utf-8",
    )
    translated = server._translate_argv(
        ["enter", "--definition", "/workspace/mncs-environment/.mncs/environment.json"],
        project,
        grant,
    )
    assert translated == [
        "enter", "--definition", str(definition), "--workspace", str(projects),
    ]

    # A protected but undeclared checkout is not a toolchain input and must
    # remain outside the selected closure.
    definition.write_text(json.dumps({
        "workspace_scope": {"kind": "workspace", "repositories": [
            "mncs-environment", "mncs-compiler", "mncs-language", "mncs-vm",
            "mncs-store",
        ]},
        "intent": {
            "repositories": ["mncs-environment"],
            "protected_repositories": [
                "mncs-compiler", "mncs-language", "mncs-vm", "mncs-store",
            ],
        },
    }), encoding="utf-8")
    with pytest.raises(ControlError, match="declared protected toolchains") as raised:
        server._translate_argv(
            ["enter", "--definition", "/workspace/mncs-environment/.mncs/environment.json"],
            project,
            grant,
        )
    assert raised.value.code == "ENVIRONMENT_AUTHORITY_DENIED"


def test_workspace_project_resolution_uses_git_common_directory(tmp_path: Path) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    project.mkdir(parents=True)
    subprocess.run(["git", "init", "--quiet", str(project)], check=True)
    (project / "README.md").write_text("fixture\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(project), "add", "README.md"], check=True)
    subprocess.run(
        ["git", "-C", str(project), "-c", "user.name=MNCS Test",
         "-c", "user.email=mncs-test@example.invalid", "commit", "--quiet", "-m", "fixture"],
        check=True,
    )
    worktree = project / ".worktrees" / "continuation"
    worktree.parent.mkdir()
    subprocess.run(
        ["git", "-C", str(project), "worktree", "add", "--quiet", "--detach",
         str(worktree), "HEAD"],
        check=True,
    )
    nested_cwd = worktree / "src"
    nested_cwd.mkdir()

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="workspace-project-resolution",
        principal_id="principal-test",
        host_root=workspace,
        sandbox_root="/workspace",
        scope="workspace",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    assert server._project_repository(grant, cwd=nested_cwd) == "mncs-environment"

    outside = tmp_path / "outside"
    outside.mkdir()
    subprocess.run(["git", "init", "--quiet", str(outside)], check=True)
    with pytest.raises(ControlError) as escaped:
        server._project_repository(grant, cwd=outside)
    assert escaped.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"

    nested_repo = project / "nested" / "independent"
    nested_repo.mkdir(parents=True)
    subprocess.run(["git", "init", "--quiet", str(nested_repo)], check=True)
    with pytest.raises(ControlError) as nested:
        server._project_repository(grant, cwd=nested_repo)
    assert nested.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"


def test_workspace_project_resolution_accepts_only_registered_non_git_project(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-alpine"
    (project / ".mncs").mkdir(parents=True)
    (project / ".mncs" / "project.json").write_text(json.dumps({
        "schema_version": "mncs-family.repository-manifest/v0alpha1",
        "repository": "mncs-alpine",
        "environment_registration": {
            "kind": "non-git-project",
            "identity": "mncs.local-project:mncs-alpine",
        },
    }), encoding="utf-8")
    nested_cwd = project / "docs" / "design"
    nested_cwd.mkdir(parents=True)

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="registered-non-git-workspace-resolution",
        principal_id="principal-test",
        host_root=workspace,
        sandbox_root="/workspace",
        scope="workspace",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    assert server._project_repository(grant, cwd=project) == "mncs-alpine"
    assert server._project_repository(grant, cwd=nested_cwd) == "mncs-alpine"

    unregistered = workspace / "unregistered-project"
    (unregistered / "nested").mkdir(parents=True)
    with pytest.raises(ControlError) as missing_registration:
        server._project_repository(grant, cwd=unregistered / "nested")
    assert missing_registration.value.code == "ENVIRONMENT_PROJECT_UNKNOWN"

    broken_nested_git = project / "nested-git"
    (broken_nested_git / ".git").mkdir(parents=True)
    with pytest.raises(ControlError) as nested_git:
        server._project_repository(grant, cwd=broken_nested_git)
    assert nested_git.value.code == "ENVIRONMENT_PROJECT_UNKNOWN"

    symlink_cwd = workspace / "mncs-alpine-alias"
    symlink_cwd.symlink_to(project, target_is_directory=True)
    with pytest.raises(ControlError) as symlink:
        server._project_repository(grant, cwd=symlink_cwd)
    assert symlink.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"


def test_project_resolution_uses_manifest_identity_for_case_variant_root(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "MNCS-Commons"
    metadata = project / ".mncs"
    metadata.mkdir(parents=True)
    manifest_path = metadata / "project.json"
    manifest_path.write_text(json.dumps({
        "schema_version": "mncs-family.repository-manifest/v0alpha1",
        "repository": "mncs-commons",
    }), encoding="utf-8")
    subprocess.run(["git", "init", "--quiet", str(project)], check=True)
    (project / "README.md").write_text("fixture\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(project), "add", "."], check=True)
    subprocess.run(
        ["git", "-C", str(project), "-c", "user.name=MNCS Test",
         "-c", "user.email=mncs-test@example.invalid", "commit", "--quiet", "-m", "fixture"],
        check=True,
    )

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    project_grant = _GrantRecord(
        grant_id="case-variant-project-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/MNCS-Commons",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "project-grant",
    )
    workspace_grant = _GrantRecord(
        grant_id="case-variant-workspace-grant",
        principal_id="principal-test",
        host_root=workspace,
        sandbox_root="/workspace",
        scope="workspace",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "workspace-grant",
    )

    assert server._project_repository(project_grant) == "mncs-commons"
    assert server._project_repository(workspace_grant, cwd=project) == "mncs-commons"

    manifest_path.write_text(json.dumps({"repository": "mncs-language"}), encoding="utf-8")
    with pytest.raises(ControlError) as mismatch:
        server._project_repository(project_grant)
    assert mismatch.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"


def test_configured_repository_directory_alias_resolves_by_manifest_identity(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "machine-native-complexity-development-specification"
    metadata = project / ".mncs"
    metadata.mkdir(parents=True)
    (metadata / "project.json").write_text(
        json.dumps({"repository": "mncds"}), encoding="utf-8",
    )
    (metadata / "project-environment.json").write_text(
        json.dumps({
            "name": "mncds",
            "workspace_scope": {"kind": "workspace", "repositories": ["mncds"]},
        }),
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "--quiet", str(project)], check=True)
    (project / "README.md").write_text("MNCDS fixture\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(project), "add", "."], check=True)
    subprocess.run(
        ["git", "-C", str(project), "-c", "user.name=MNCS Test",
         "-c", "user.email=mncs-test@example.invalid", "commit", "--quiet",
         "-m", "fixture"],
        check=True,
    )

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            repositories={
                "mncds": "machine-native-complexity-development-specification",
            },
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(
            state_dir=tmp_path / "state",
            _pkg=lambda: SimpleNamespace(
                identity=SimpleNamespace(environment_id=lambda _definition: "env_mncds"),
            ),
        ),
        policy=object(),
    )

    assert server._configured_project_root(workspace.resolve(), "mncds") == project.resolve()
    assert server._project_repository_identity(project) == "mncds"
    workspace_grant = _GrantRecord(
        grant_id="mncds-alias-workspace-grant",
        principal_id="principal-test",
        host_root=workspace,
        sandbox_root="/workspace",
        scope="workspace",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "workspace-grant",
    )
    assert server._project_environment_identity(
        workspace_grant, "mncds",
    ) == ("env_mncds", str(workspace.resolve()))

    missing_mapping = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            repositories={},
            sandbox_home=tmp_path / "home-2",
            environment_rpc_socket=tmp_path / "rpc-2" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state-2"),
        policy=object(),
    )
    with pytest.raises(ControlError) as unregistered_alias:
        missing_mapping._configured_project_root(workspace.resolve(), "mncds")
    assert unregistered_alias.value.code == "ENVIRONMENT_PROJECT_UNKNOWN"

    duplicate = workspace / "mncds"
    (duplicate / ".mncs").mkdir(parents=True)
    (duplicate / ".mncs" / "project.json").write_text(
        json.dumps({"repository": "mncds"}), encoding="utf-8",
    )
    subprocess.run(["git", "init", "--quiet", str(duplicate)], check=True)
    with pytest.raises(ControlError) as ambiguous:
        server._configured_project_root(workspace.resolve(), "mncds")
    assert ambiguous.value.code == "ENVIRONMENT_PROJECT_UNKNOWN"


@pytest.mark.parametrize(
    ("repository", "directory", "legacy_alias"),
    [
        ("mncs", "machine-native-complexity-standard", "standard"),
        ("mncs-commons", "MNCS-Commons", "commons"),
    ],
)
def test_canonical_identity_resolves_with_legacy_role_alias(
    tmp_path: Path, repository: str, directory: str, legacy_alias: str,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / directory
    metadata = project / ".mncs"
    metadata.mkdir(parents=True)
    (metadata / "project.json").write_text(
        json.dumps({"repository": repository}), encoding="utf-8",
    )
    repositories = {
        repository: directory,
        legacy_alias: directory,
    }

    identity, resolved = resolve_workspace_project_identity(
        workspace.resolve(), repository,
        repository_directories=repositories,
    )
    assert (identity, resolved) == (repository, project.resolve())

    identity, resolved = resolve_workspace_project_identity(
        workspace.resolve(), legacy_alias,
        repository_directories=repositories,
    )
    assert (identity, resolved) == (repository, project.resolve())

    identity, resolved = resolve_workspace_project_identity(
        workspace.resolve(), directory,
        repository_directories=repositories,
    )
    assert (identity, resolved) == (repository, project.resolve())


def test_default_control_registry_includes_canonical_and_role_aliases() -> None:
    assert DEFAULT_REPOSITORIES["mncs"] == "machine-native-complexity-standard"
    assert DEFAULT_REPOSITORIES["standard"] == "machine-native-complexity-standard"
    assert DEFAULT_REPOSITORIES["mncs-commons"] == "MNCS-Commons"
    assert DEFAULT_REPOSITORIES["commons"] == "MNCS-Commons"


def test_case_variant_project_grant_validates_native_worktree_with_manifest_identity(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "MNCS-Commons"
    metadata = project / ".mncs"
    metadata.mkdir(parents=True)
    (metadata / "project.json").write_text(json.dumps({
        "schema_version": "mncs-family.repository-manifest/v0alpha1",
        "repository": "mncs-commons",
    }), encoding="utf-8")
    (metadata / "environment.json").write_text(json.dumps({
        "name": "commons",
        "workspace_scope": {"kind": "workspace", "repositories": ["mncs-commons"]},
    }), encoding="utf-8")
    (project / "README.md").write_text("fixture\n", encoding="utf-8")
    subprocess.run(["git", "init", "--quiet", str(project)], check=True)
    subprocess.run(["git", "-C", str(project), "add", "."], check=True)
    subprocess.run(
        ["git", "-C", str(project), "-c", "user.name=MNCS Test",
         "-c", "user.email=mncs-test@example.invalid", "commit", "--quiet", "-m", "fixture"],
        check=True,
    )
    nested = project / ".worktrees" / "case-variant"
    nested.parent.mkdir(parents=True)
    subprocess.run(
        ["git", "-C", str(project), "worktree", "add", "--quiet", "--detach",
         str(nested), "HEAD"],
        check=True,
    )
    (nested / "src").mkdir()

    def verify_registered_checkout(
        checkout: Path, *, repository: str, workspace_root: Path,
        expected_repository_root: Path,
    ) -> dict[str, str]:
        assert repository == "mncs-commons"
        assert workspace_root == workspace
        assert expected_repository_root == project
        assert checkout.resolve() == nested.resolve()
        return {
            "repository": repository,
            "path": str(nested.resolve()),
            "workspace_root": str(workspace.resolve()),
            "repository_root": str(project.resolve()),
            "branch": "case-variant",
            "head": "fixture-head",
        }

    class Environment:
        state_dir = tmp_path / "state"

        @staticmethod
        def _pkg():
            return SimpleNamespace(
                workspace=SimpleNamespace(
                    verify_registered_checkout=verify_registered_checkout,
                ),
                identity=SimpleNamespace(
                    environment_id=lambda definition: f"env_{definition['name']}",
                ),
            )

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="case-variant-project-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/MNCS-Commons",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    checkout = server._registered_project_checkout(
        grant, "mncs-commons", nested / "src",
    )
    assert checkout is not None
    assert checkout["repository"] == "mncs-commons"
    assert server._configured_project_root(
        workspace.resolve(), "mncs-commons",
    ) == project.resolve()
    assert server._project_environment_identity(
        grant, "mncs-commons", working_checkout=checkout,
    ) == ("env_commons", str(workspace.resolve()))

    workspace_grant = _GrantRecord(
        grant_id="case-variant-workspace-grant",
        principal_id="principal-test",
        host_root=workspace,
        sandbox_root="/workspace",
        scope="workspace",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "workspace-grant",
    )
    workspace_checkout = server._registered_project_checkout(
        workspace_grant, "mncs-commons", nested / "src",
    )
    assert workspace_checkout is not None
    assert server._project_environment_identity(
        workspace_grant, "mncs-commons", working_checkout=workspace_checkout,
    ) == ("env_commons", str(workspace.resolve()))


def test_registered_non_git_project_checkout_is_verified_for_continuation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-alpine"
    metadata = project / ".mncs"
    metadata.mkdir(parents=True)
    (metadata / "project.json").write_text(json.dumps({
        "schema_version": "mncs-family.repository-manifest/v0alpha1",
        "repository": "mncs-alpine",
        "environment_registration": {
            "kind": "non-git-project",
            "identity": "mncs.local-project:mncs-alpine",
        },
    }), encoding="utf-8")
    (metadata / "project-environment.json").write_text(json.dumps({
        "name": "alpine",
        "workspace_scope": {"kind": "workspace", "repositories": ["mncs-alpine"]},
        "intent": {"repositories": ["mncs-alpine"]},
    }), encoding="utf-8")
    (project / "STATUS.md").write_text("registered local project\n", encoding="utf-8")
    assert not (project / ".git").exists()

    working_checkout = {
        "repository": "mncs-alpine",
        "path": str(project.resolve()),
        "workspace_root": str(workspace.resolve()),
        "repository_root": str(project.resolve()),
        "branch": None,
        "head": None,
        "manifest_identity": "manifest-local-alpine",
        "project_identity": "mncs.local-project:mncs-alpine",
        "checkout_identity": "local-checkout:alpine",
        "git_common_directory_identity": "local-project:alpine",
        "version_control": "none",
        "content_digest": "sha256:" + "a" * 64,
    }
    verifier_calls: list[tuple[Path, str, Path, Path]] = []

    def verify_registered_checkout(
        checkout: Path, *, repository: str, workspace_root: Path,
        expected_repository_root: Path,
    ) -> dict[str, str | None]:
        verifier_calls.append((checkout, repository, workspace_root, expected_repository_root))
        return working_checkout

    selected_checkouts: list[dict[str, str | None]] = []

    class Environment:
        state_dir = tmp_path / "state"
        authenticated_principal_id = "principal-test"

        @staticmethod
        def _pkg():
            return SimpleNamespace(
                workspace=SimpleNamespace(
                    verify_registered_checkout=verify_registered_checkout,
                ),
                identity=SimpleNamespace(
                    environment_id=lambda definition: f"env_{definition['name']}",
                ),
            )

        @staticmethod
        def campaign_continuation(
            repository: str, campaign_id: str | None = None,
            task_identity: str | None = None, *,
            working_checkout: dict[str, str | None] | None = None,
            definition_id: str | None = None, workspace_root: str | None = None,
        ) -> dict[str, object]:
            assert repository == "mncs-alpine"
            assert campaign_id is None and task_identity is None
            assert working_checkout is not None
            assert working_checkout["version_control"] == "none"
            assert definition_id == "env_alpine"
            assert workspace_root == str(workspace.resolve())
            selected_checkouts.append(working_checkout)
            return {
                "schema_version": "mncs.control.campaign-continuation/2",
                "status": "ready",
                "repository": repository,
                "campaign_id": "cmp_local_alpine",
                "campaigns_count": 1,
                "continuations_count": 1,
                "selected_session_id": "ses_local_alpine",
                "selection_basis": "authenticated-project-checkout-live-claim-owner",
                "continuations": [{
                    "session_id": "ses_local_alpine",
                    "campaign_session_ids": ["ses_local_alpine"],
                    "lifecycle": "active",
                    "claim_ids": ["claim:mncs-alpine:project:abc123abc123"],
                    "claims": [],
                    "claims_truncated": False,
                    "project_reference": {"status": "linked", "basis": ["active_claim.repository"]},
                }],
            }

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    record = _GrantRecord(
        grant_id="registered-local-alpine-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-alpine",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    monkeypatch.setattr(
        server, "_select_project_campaign_context",
        lambda capsule, _record, _repository, **_kwargs: capsule,
    )

    response = server._campaign_continuation(
        record, ["continuation"], "req_registered_local_alpine_continuation", cwd=project,
    )

    assert response["ok"] is True
    assert verifier_calls == [(project.resolve(), "mncs-alpine", workspace.resolve(), project.resolve())]
    assert selected_checkouts == [working_checkout]
    assert record.bound_session_id == "ses_local_alpine"
    projected = json.loads(response["result"]["stdout"])
    assert projected["selected_session_id"] == "ses_local_alpine"
    assert projected["selection_basis"] == "authenticated-project-checkout-live-claim-owner"


def test_workspace_entry_attaches_capsule_after_readiness_block(tmp_path: Path, monkeypatch) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    project.mkdir(parents=True)
    subprocess.run(["git", "init", "--quiet", str(project)], check=True)
    calls: list[tuple[str, str | None]] = []

    def campaign_continuation(repository: str, campaign_id: str | None = None):
        calls.append((repository, campaign_id))
        return {
            "schema_version": "mncs.control.campaign-continuation/1",
            "repository": repository,
            "campaign_id": campaign_id,
            "status": "context-conflict",
            "continuations": [
                {"session_id": "ses_project_context"},
                {"session_id": "ses_workspace_context"},
            ],
        }

    environment = SimpleNamespace(
        state_dir=tmp_path / "environment-state",
        environment_path=tmp_path / "environment-source",
        authenticated_principal_id="principal-test",
        campaign_continuation=campaign_continuation,
    )
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=environment,
        policy=object(),
    )
    token = "workspace-entry-capsule"
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = _GrantRecord(
        grant_id="workspace-entry-capsule-grant",
        principal_id="principal-test",
        host_root=workspace,
        sandbox_root="/workspace",
        scope="workspace",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    grant = server._grants[hashlib.sha256(token.encode()).hexdigest()]
    server._translate_argv = lambda argv, _cwd, _record: argv
    entry_result = {
        "session_id": "ses_project_context",
        "continuation": {"identity": "cmp_workspace_entry"},
        "entry": {"reused": True},
        "readiness": {"status": "blocked"},
    }
    real_run = subprocess.run

    def run_with_blocked_entry(command, *args, **kwargs):
        if isinstance(command, list) and len(command) > 2 and command[2] == "-c":
            return subprocess.CompletedProcess(
                command, 5, stdout=json.dumps(entry_result), stderr="",
            )
        return real_run(command, *args, **kwargs)

    monkeypatch.setattr(environment_rpc_module.subprocess, "run", run_with_blocked_entry)
    response = server.dispatch({
        "grant": token,
        "request_id": "req_workspace_entry_capsule",
        "argv": ["enter"],
        "cwd": "/workspace/mncs-environment",
    }, peer_uid=0)

    assert response["ok"] is True
    result = response["result"]
    assert result["exit_code"] == 5
    returned = json.loads(result["stdout"])
    assert returned["readiness"]["status"] == "blocked"
    assert returned["control_project_continuation"]["status"] == "context-conflict"
    assert [item["session_id"] for item in
            returned["control_project_continuation"]["continuations"]] == [
                "ses_project_context", "ses_workspace_context",
            ]
    assert grant.bound_session_id is None
    assert calls == [("mncs-environment", "cmp_workspace_entry")]


def test_retry_identity_replays_across_fresh_execution_grants(tmp_path: Path) -> None:
    server = EnvironmentRPCServer(
        ControlConfig(
            sandbox_home=tmp_path / "shared-sandbox-home",
            environment_rpc_socket=tmp_path / "private-control-state" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    root = tmp_path / "project"
    root.mkdir()
    token_one = "execution-one-capability"
    token_two = "execution-two-capability"
    for token, grant_id in ((token_one, "grant-one"), (token_two, "grant-two")):
        server._grants[hashlib.sha256(token.encode()).hexdigest()] = _GrantRecord(
            grant_id=grant_id,
            principal_id="same-control-principal",
            host_root=root,
            sandbox_root="/workspace/project",
            scope="project",
            uid=0,
            expires_at=time.monotonic() + 60,
            token_file=tmp_path / f"{grant_id}.grant",
        )
    calls = 0

    def dispatch_once(request, *, peer_uid):
        nonlocal calls
        calls += 1
        return {"ok": True, "result": {"checkpoint": "chk_retry"}}

    server._dispatch_once = dispatch_once
    request = {
        "request_id": "req_retry_new_execution_grant",
        "argv": ["checkpoint", "ses_test", "--progress", "retry"],
        "cwd": "/workspace/project",
    }
    assert server.dispatch({**request, "grant": token_one}, peer_uid=0)["ok"]
    assert server.dispatch({**request, "grant": token_two}, peer_uid=0)["ok"]
    assert calls == 1


def test_grant_files_live_outside_shared_sandbox_home(tmp_path: Path) -> None:
    sandbox_home = tmp_path / "shared-sandbox-home"
    private_root = Path(tempfile.mkdtemp(prefix="mncsr-", dir="/tmp"))
    server = EnvironmentRPCServer(
        ControlConfig(
            sandbox_home=sandbox_home,
            environment_rpc_socket=private_root / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    assert server.status()["available"] is False
    server.start()
    try:
        assert server.status() == {
            "residency": dict(environment_rpc_module.limits(), replay_bytes=0, replay_count=0, view={"resident": False}),
            "provider": "mncs-control-environment-rpc",
            "available": True,
            "state": "ready",
            "authorization": "per-execution-grant-and-peer-credentials",
            "principal_id": server.principal_id,
            "client_principals_enabled": True,
            "principal_scope": "shared-service",
            "structured_rpc_protocol": "mncs.environment.rpc/2",
            "supported_protocols": ["argv/1", "structured/2"],
            "store_mutation": {"state": "store-missing", "code": "store-missing"},
            "agent_mcp": {
                "state": "unobserved",
                "owner": "consumer-runtime",
                "backend_readiness_implies_client_readiness": False,
                "recovery": "fresh-canonical-mcp-connection",
                "command": shlex.join([
                    sys.executable, "-B", "-m", "mncs_control_mcp.environment_mcp_client",
                ]),
                "runtime_tool_rebind": "not-provided-by-control",
            },
        }
        resolution = SimpleNamespace(
            scope="project", project="alpha", host_root=tmp_path / "projects" / "alpha"
        )
        grant = server.issue_grant(resolution)
        assert not grant.token_file.is_relative_to(sandbox_home)
        assert grant.token_file.stat().st_mode & 0o777 == 0o600
        assert server.grant_mount_source(grant) == grant.token_file
    finally:
        server.close()
        assert server.status()["available"] is False
        shutil.rmtree(private_root)


def test_status_reports_store_mount_read_only_without_attempting_a_write(
    tmp_path: Path, monkeypatch,
) -> None:
    state_dir = tmp_path / "state"
    (state_dir / "store").mkdir(parents=True)
    server = EnvironmentRPCServer(
        ControlConfig(
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=state_dir),
        policy=object(),
    )
    monkeypatch.setattr(
        "mncs_control_mcp.environment_rpc.os.statvfs",
        lambda _path: SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1)),
    )
    monkeypatch.setattr("mncs_control_mcp.environment_rpc.os.access", lambda *_args: True)

    status = server.status()

    assert status["available"] is False
    assert status["store_mutation"] == {
        "state": "direct-filesystem-read-only",
        "code": "direct-filesystem-read-only",
    }
    assert str(state_dir / "store") not in json.dumps(status)


def test_same_request_is_serialized_and_replayed_once(tmp_path: Path) -> None:
    token = "one-time-test-capability"
    server = EnvironmentRPCServer(
        ControlConfig(
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = _GrantRecord(
        grant_id="grant-test",
        principal_id="principal-test",
        host_root=tmp_path.resolve(),
        sandbox_root="/workspace/test-project",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    calls = 0
    call_lock = threading.Lock()

    def dispatch_once(request, *, peer_uid):
        nonlocal calls
        with call_lock:
            calls += 1
        time.sleep(0.05)
        return {"ok": True, "result": {"checkpoint": "chk_test"}}

    server._dispatch_once = dispatch_once
    request = {
        "grant": token,
        "request_id": "req_same_request_test",
        "argv": ["checkpoint", "ses_test", "--progress", "reconcile"],
        "cwd": "/workspace/test-project",
    }
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(
            lambda _: server.dispatch(request, peer_uid=0), range(2)
        ))
    assert results[0] == results[1]
    assert calls == 1


def test_request_identity_cannot_be_reused_for_different_operation(tmp_path: Path) -> None:
    token = "one-time-test-capability"
    server = EnvironmentRPCServer(
        ControlConfig(
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = _GrantRecord(
        grant_id="grant-test",
        principal_id="principal-test",
        host_root=tmp_path.resolve(),
        sandbox_root="/workspace/test-project",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    server._dispatch_once = lambda request, *, peer_uid: {"ok": True, "result": {}}
    base = {
        "grant": token,
        "request_id": "req_operation_binding_test",
        "cwd": "/workspace/test-project",
    }
    assert server.dispatch(
        {**base, "argv": ["inspect", "ses_one"]}, peer_uid=0
    )["ok"]
    rejected = server.dispatch(
        {**base, "argv": ["checkpoint", "ses_one"]}, peer_uid=0
    )
    assert rejected["error"]["code"] == "ENVIRONMENT_RPC_REQUEST_CONFLICT"


def test_foreign_session_inspection_requires_authenticated_owner(tmp_path: Path) -> None:
    token = "read-only-session-capability"

    class Store:
        def load_snapshot(self, session_id: str):
            assert session_id == "ses_foreign"
            return {"authenticated_principal_id": "principal-owner"}

        def close(self) -> None:
            pass

    class Environment:
        state_dir = tmp_path / "state"

        def _pkg(self):
            return object()

        def _store(self, _pkg):
            return Store()

    root = tmp_path / "project"
    root.mkdir()
    server = EnvironmentRPCServer(
        ControlConfig(
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = _GrantRecord(
        grant_id="grant-read-only-test",
        principal_id="principal-agent",
        host_root=root,
        sandbox_root="/workspace/project",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    response = server.dispatch({
        "grant": token,
        "request_id": "req_foreign_read_is_denied",
        "argv": ["inspect", "ses_foreign"],
        "cwd": "/workspace/project",
    }, peer_uid=0)

    assert response["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"


def test_accept_requires_current_receiver_bound_owner_handoff(tmp_path: Path, monkeypatch) -> None:
    token = "receiver-handoff-capability"
    root = tmp_path / "project"
    root.mkdir()
    session_id = "ses_handoff"
    handoff_id = "hff_receiver"
    snapshot = {
        "authenticated_principal_id": "ctrl_source",
        "consumer_id": "owner-agent",
        "lifecycle": "handed_off",
        "pending_handoff_id": handoff_id,
        "handoffs": [handoff_id],
    }
    handoff = {
        "identity": handoff_id,
        "session_id": session_id,
        "from_consumer": "owner-agent",
        "from_authenticated_principal_id": "ctrl_source",
        "to_authenticated_principal_id": "ctrl_receiver",
        "to_consumer": "agent-receiver",
        "to_consumer_kind": "agent",
    }

    class Store:
        def load_snapshot(self, identity):
            assert identity == session_id
            return snapshot

        def load_handoff(self, identity, transfer_id):
            assert identity == session_id
            assert transfer_id == handoff_id
            return handoff

        def close(self):
            pass

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"

        def _pkg(self):
            return object()

        def _store(self, _pkg):
            return Store()

    server = EnvironmentRPCServer(
        ControlConfig(
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = _GrantRecord(
        grant_id="receiver-grant",
        principal_id="ctrl_receiver",
        host_root=root,
        sandbox_root="/workspace/project",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    called = []

    def run(*args, **kwargs):
        called.append((args, kwargs))
        return SimpleNamespace(returncode=0, stdout="{}\n", stderr="")

    monkeypatch.setattr("mncs_control_mcp.environment_rpc.subprocess.run", run)
    response = server.dispatch({
        "grant": token,
        "request_id": "req_accept_current_handoff",
        "argv": ["accept", "--consumer", "agent-receiver", session_id, handoff_id],
        "cwd": "/workspace/project",
    }, peer_uid=0)
    assert response["ok"] is True
    assert response["result"]["exit_code"] == 0
    assert len(called) == 1
    grant = server._grants[hashlib.sha256(token.encode()).hexdigest()]
    assert grant.bound_session_id == session_id

    handoff["to_authenticated_principal_id"] = "ctrl_someone_else"
    rejected = server.dispatch({
        "grant": token,
        "request_id": "req_reject_foreign_handoff",
        "argv": ["accept", "--consumer", "agent-receiver", session_id, handoff_id],
        "cwd": "/workspace/project",
    }, peer_uid=0)
    assert rejected["error"]["code"] == "ENVIRONMENT_AUTHORITY_DENIED"
    assert len(called) == 1


def test_store_corruption_during_authorization_is_structured(tmp_path: Path) -> None:
    token = "store-corruption-capability"

    class StoreIntegrityFailure(Exception):
        pass

    class Environment:
        state_dir = tmp_path / "state"

        def _pkg(self):
            return object()

        def _store(self, _pkg):
            raise StoreIntegrityFailure("canonical Store recovery is required")

    root = tmp_path / "project"
    root.mkdir()
    server = EnvironmentRPCServer(
        ControlConfig(
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = _GrantRecord(
        grant_id="grant-corruption-test",
        principal_id="principal-agent",
        host_root=root,
        sandbox_root="/workspace/project",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    response = server.dispatch({
        "grant": token,
        "request_id": "req_store_corruption_is_reported",
        "argv": ["inspect", "ses_test"],
        "cwd": "/workspace/project",
    }, peer_uid=0)

    assert response["error"]["code"] == "ENVIRONMENT_STORE_CORRUPTION"


def test_campaign_task_bind_rpc_selects_one_exact_project_session(tmp_path: Path) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-control-mcp"
    project.mkdir(parents=True)
    calls = []

    class Environment:
        authenticated_principal_id = "principal-test"
        state_dir = tmp_path / "state"

        def bind_task_identity(self, repository, campaign_id, session_id,
                               task_identity, request_id):
            calls.append((repository, campaign_id, session_id, task_identity, request_id))
            return {
                "status": "bound",
                "campaign_id": campaign_id,
                "session_id": session_id,
                "selector_identity": "tsel_fixture",
            }

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    token = "campaign-task-bind-grant"
    record = _GrantRecord(
        grant_id="campaign-task-bind-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-control-mcp",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = record
    response = server.dispatch({
        "grant": token,
        "request_id": "req_campaign_task_bind_rpc",
        "argv": [
            "campaign-bind",
            "--campaign-id=cmp_task_binding",
            "--session-id", "ses_task_binding",
            "--task-identity", "durable-task-binding-identity",
        ],
        "cwd": "/workspace/mncs-control-mcp",
    }, peer_uid=0)

    assert response["ok"] is True
    assert response["result"]["exit_code"] == 0
    payload = json.loads(response["result"]["stdout"])
    assert payload["status"] == "bound"
    assert record.bound_session_id == "ses_task_binding"
    assert calls == [(
        "mncs-control-mcp",
        "cmp_task_binding",
        "ses_task_binding",
        "durable-task-binding-identity",
        "req_campaign_task_bind_rpc",
    )]

    malformed = server.dispatch({
        "grant": token,
        "request_id": "req_campaign_task_bind_missing_session",
        "argv": [
            "campaign-bind",
            "--campaign-id", "cmp_task_binding",
            "--task-identity", "durable-task-binding-identity",
        ],
        "cwd": "/workspace/mncs-control-mcp",
    }, peer_uid=0)
    assert malformed["error"]["code"] == "ENVIRONMENT_RPC_INVALID_REQUEST"
    assert len(calls) == 1


def test_task_selector_selects_saved_project_context_over_current_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-control-mcp"
    project.mkdir(parents=True)
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    record = _GrantRecord(
        grant_id="task-selector-context-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-control-mcp",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    monkeypatch.setattr(
        server,
        "_project_environment_identity",
        lambda *_args: (_ for _ in ()).throw(
            AssertionError("resolved task selector must take precedence over the current default")
        ),
    )
    capsule = {
        "schema_version": "mncs.control.campaign-continuation/1",
        "repository": "mncs-control-mcp",
        "status": "context-conflict",
        "campaign_id": "cmp_context_precedence",
        "task_selector": {
            "status": "resolved",
            "campaign_id": "cmp_context_precedence",
            "session_id": "ses_saved_context",
            "definition_id": "env_saved_context",
            "workspace_root": str(workspace),
        },
        "continuations_count": 3,
        "continuations_truncated": False,
        "continuations": [
            {
                "session_id": "ses_saved_context",
                "definition_id": "env_saved_context",
                "workspace_root": str(workspace),
                "lifecycle": "active",
                "project_reference": {"status": "linked"},
                "claim_ids": [],
                "claims": [],
            },
            {
                "session_id": "ses_saved_context_duplicate",
                "definition_id": "env_saved_context",
                "workspace_root": str(workspace),
                "lifecycle": "active",
                "project_reference": {"status": "linked"},
                "claim_ids": [],
                "claims": [],
            },
            {
                "session_id": "ses_current_default",
                "definition_id": "env_current_default",
                "workspace_root": str(workspace),
                "lifecycle": "active",
                "project_reference": {"status": "linked"},
                "claim_ids": [],
                "claims": [],
            },
        ],
    }

    selected = server._select_project_campaign_context(
        capsule, record, "mncs-control-mcp",
    )
    assert selected["status"] == "ready"
    assert selected["selected_session_id"] == "ses_saved_context"
    assert selected["selection_basis"] == "authenticated-task-selector"
    assert selected["context_conflict_status"] == "context-conflict"
    assert selected["unselected_sessions_count"] == 2

    server.environment_service = SimpleNamespace(
        authenticated_principal_id="principal-test",
        campaign_continuation=lambda *_args: json.loads(json.dumps(capsule)),
    )
    response = server._campaign_continuation(
        record,
        ["continuation", "--task-identity", "stable-task-selector"],
        "req_task_selector_context_route",
        cwd=project,
    )
    assert response["ok"] is True
    projected = json.loads(response["result"]["stdout"])
    assert projected["status"] == "ready"
    assert projected["selected_session_id"] == "ses_saved_context"
    assert projected["selection_basis"] == "authenticated-task-selector"
    assert record.bound_session_id == "ses_saved_context"


def test_registered_checkout_continuation_binds_mutations_in_same_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    repository_root = workspace / "mncs-compiler"
    repository_root.mkdir(parents=True)
    (repository_root / ".mncs").mkdir()
    (repository_root / ".mncs" / "environment.json").write_text(
        json.dumps({
            "name": "legacy_campaign",
            "workspace_scope": {"repositories": ["mncs-compiler"]},
        }),
        encoding="utf-8",
    )
    checkout = {
        "repository": "mncs-compiler",
        "path": str(repository_root),
        "workspace_root": str(workspace),
        "repository_root": str(repository_root),
        "git_common_directory": str(repository_root / ".git"),
        "checkout_identity": "checkout-compiler",
        "git_common_directory_identity": "git-common-compiler",
        "branch": "campaign/compiler",
        "head": "a" * 40,
    }
    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state"),
        policy=object(),
    )
    record = _GrantRecord(
        grant_id="registered-checkout-continuation-grant",
        principal_id="principal-test",
        host_root=repository_root,
        sandbox_root="/workspace/mncs-compiler",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    monkeypatch.setattr(
        server, "_project_repository", lambda *_args, **_kwargs: "mncs-compiler",
    )
    monkeypatch.setattr(
        server, "_registered_project_checkout", lambda *_args, **_kwargs: checkout,
    )
    continuation_context: dict[str, object] = {}

    class Environment:
        authenticated_principal_id = "principal-test"

        @staticmethod
        def _pkg():
            return SimpleNamespace(
                entry=SimpleNamespace(
                    _working_checkout_matches_snapshot=lambda snapshot, requested: (
                        snapshot.get("selected_checkouts", {})
                        .get("mncs-compiler", {})
                        .get("checkout_identity") == requested.get("checkout_identity")
                    ),
                ),
                claims=SimpleNamespace(scopes_conflict=lambda *_args: None),
                identity=SimpleNamespace(
                    environment_id=lambda definition: f"env_{definition['name']}",
                ),
            )

        @staticmethod
        def campaign_continuation(repository, campaign_id=None, **_kwargs):
            assert repository == "mncs-compiler"
            assert campaign_id == "cmp_registered_checkout"
            continuation_context.update(_kwargs)
            return {
                "campaign_id": campaign_id,
                "repository": repository,
                "status": "ready",
                "continuations_count": 1,
                "continuations_truncated": False,
                "continuations": [{
                    "session_id": "ses_registered_checkout",
                    "definition_id": "env_external_campaign",
                    "workspace_root": str(workspace),
                    "selected_checkout": checkout,
                    "lifecycle": "active",
                    "project_reference": {"status": "linked", "basis": ["repository_refs"]},
                    "claim_ids": [],
                    "claims": [],
                    "claims_truncated": False,
                }],
            }

    server.environment_service = Environment()
    response = server._campaign_continuation(
        record,
        ["continuation", "--campaign-id", "cmp_registered_checkout"],
        "req_registered_checkout_continuation",
        cwd=repository_root,
    )

    assert response["ok"] is True
    projected = json.loads(response["result"]["stdout"])
    assert projected["status"] == "ready"
    assert projected["selection_basis"] == "authenticated-registered-checkout"
    assert projected["selected_session_id"] == "ses_registered_checkout"
    assert record.bound_session_id == "ses_registered_checkout"
    assert continuation_context == {
        "working_checkout": checkout,
        "definition_id": "env_legacy_campaign",
        "workspace_root": str(workspace),
    }


@pytest.mark.parametrize(
    "capability",
    [
        "mncs-compiler:compiler-producer",
        "mncs-compiler:compiler-build",
        "mncs-forge:canonical-vm-work",
    ],
)
def test_project_rpc_exposes_recovered_compiler_and_forge_capabilities(
    capability: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    project.mkdir(parents=True)
    token = "recovered-compiler-forge-capability"

    class Store:
        def load_snapshot(self, session_id: str) -> dict[str, str]:
            assert session_id == "ses_recovered"
            return {"authenticated_principal_id": "principal-agent"}

        def close(self) -> None:
            pass

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"

        def _pkg(self) -> object:
            return object()

        def _store(self, _pkg: object) -> Store:
            return Store()

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            repositories={"environment": "mncs-environment"},
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    project_grant = _GrantRecord(
        grant_id="recovered-project-grant",
        principal_id="principal-agent",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
        bound_session_id="ses_recovered",
    )
    server._grants[hashlib.sha256(token.encode()).hexdigest()] = project_grant
    calls: list[tuple[list[str], dict[str, object]]] = []

    def run(argv: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append((argv, kwargs))
        return SimpleNamespace(returncode=0, stdout='{"status":"ok"}\n', stderr="")

    monkeypatch.setattr("mncs_control_mcp.environment_rpc.subprocess.run", run)
    request = {
        "grant": token,
        "request_id": "req_recovered_capability_" + capability.split(":", 1)[0],
        "argv": ["invoke", "ses_recovered", capability],
        "cwd": "/workspace/mncs-environment",
    }

    response = server.dispatch(request, peer_uid=0)

    assert response["ok"] is True
    assert json.loads(response["result"]["stdout"]) == {"status": "ok"}
    assert calls[0][0][-3:] == ["invoke", "ses_recovered", capability]
    assert calls[0][1]["env"]["MNCS_ENV_AUTH_PRINCIPAL_ID"] == "principal-agent"

    unsupported = server.dispatch({
        **request,
        "request_id": "req_unapproved_language_compile",
        "argv": ["invoke", "ses_recovered", "mncs-language:compile"],
    }, peer_uid=0)
    assert unsupported["ok"] is False
    assert unsupported["error"]["code"] == "ENVIRONMENT_OPERATION_UNAVAILABLE"
    assert len(calls) == 1


def test_registered_nested_worktree_drives_project_profile_selection(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    project.mkdir(parents=True)
    (project / ".mncs").mkdir()
    (project / ".mncs" / "environment.json").write_text(
        json.dumps({"name": "root", "workspace_scope": {"repositories": ["mncs-environment"]}}),
        encoding="utf-8",
    )
    (project / "README.md").write_text("fixture\n", encoding="utf-8")
    subprocess.run(["git", "init", "--quiet", str(project)], check=True)
    subprocess.run(["git", "-C", str(project), "add", "."], check=True)
    subprocess.run(
        ["git", "-C", str(project), "-c", "user.name=MNCS Test",
         "-c", "user.email=mncs-test@example.invalid", "commit", "--quiet", "-m", "fixture"],
        check=True,
    )
    nested = project / ".worktrees" / "campaign" / "mncs-environment"
    nested.parent.mkdir(parents=True)
    subprocess.run(
        ["git", "-C", str(project), "worktree", "add", "--quiet", "--detach", str(nested), "HEAD"],
        check=True,
    )
    (nested / "src").mkdir()
    (nested / ".mncs" / "project-environment.json").write_text(
        json.dumps({"name": "nested", "workspace_scope": {"repositories": ["mncs-environment"]}}),
        encoding="utf-8",
    )

    def verify_registered_checkout(
        checkout: Path, *, repository: str, workspace_root: Path,
        expected_repository_root: Path,
    ) -> dict[str, str]:
        assert repository == "mncs-environment"
        assert workspace_root == workspace
        assert expected_repository_root == project
        assert checkout.resolve() == nested.resolve()
        top = subprocess.run(
            ["git", "-C", str(checkout), "rev-parse", "--show-toplevel"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        common = subprocess.run(
            ["git", "-C", str(checkout), "rev-parse", "--git-common-dir"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        common_path = (Path(top) / common).resolve()
        assert Path(top).resolve() == nested.resolve()
        assert common_path == (project / ".git").resolve()
        listing = subprocess.run(
            ["git", "-C", str(project), "worktree", "list", "--porcelain"],
            check=True, capture_output=True, text=True,
        ).stdout
        assert f"worktree {nested.resolve()}" in listing
        return {
            "repository": repository,
            "path": str(nested.resolve()),
            "checkout_identity": str(nested.resolve()),
            "git_common_directory_identity": str(common_path),
            "branch": "campaign/nested",
            "head": "fixture-head",
        }

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"

        @staticmethod
        def _pkg():
            return SimpleNamespace(
                workspace=SimpleNamespace(verify_registered_checkout=verify_registered_checkout),
                identity=SimpleNamespace(
                    environment_id=lambda definition: f"env_{definition['name']}",
                ),
            )

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    record = _GrantRecord(
        grant_id="nested-project-profile-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    checkout = server._registered_project_checkout(record, "mncs-environment", nested / "src")
    assert checkout is not None
    assert checkout["path"] == str(nested.resolve())
    unavailable = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "other-home",
            environment_rpc_socket=tmp_path / "other-rpc" / "environment.sock",
        ),
        environment_service=SimpleNamespace(state_dir=tmp_path / "other-state"),
        policy=object(),
    )
    with pytest.raises(ControlError) as missing_verifier:
        unavailable._registered_project_checkout(
            record, "mncs-environment", nested / "src",
        )
    assert missing_verifier.value.code == "ENVIRONMENT_WORKSPACE_UNKNOWN"
    assert server._project_environment_identity(
        record, "mncs-environment", working_checkout=checkout,
    ) == ("env_nested", str(workspace.resolve()))
    root_checkout = {
        "repository": "mncs-environment",
        "path": str(project.resolve()),
        "workspace_root": str(workspace.resolve()),
        "repository_root": str(project.resolve()),
    }
    assert server._project_environment_identity(
        record, "mncs-environment", working_checkout=root_checkout,
    ) == ("env_root", str(workspace.resolve()))

    manifest_path = project / ".mncs" / "project.json"
    manifest_path.write_text(json.dumps({
        "contracts": {"provides": [{"invocation": {
            "toolchain": {"repository": "mncs-compiler", "path": "."},
        }}]},
    }), encoding="utf-8")
    environment_definition = project / ".mncs" / "environment.json"
    environment_definition.write_text(json.dumps({
        "name": "root-with-protected-toolchain",
        "workspace_scope": {"kind": "workspace", "repositories": [
            "mncs-environment", "mncs-compiler",
        ]},
        "intent": {
            "repositories": ["mncs-environment"],
            "protected_repositories": ["mncs-compiler"],
        },
    }), encoding="utf-8")
    assert server._project_environment_identity(
        record, "mncs-environment", working_checkout=root_checkout,
    ) == ("env_root-with-protected-toolchain", str(workspace.resolve()))

    environment_definition.write_text(json.dumps({
        "name": "root-with-undeclared-protected-toolchain",
        "workspace_scope": {"kind": "workspace", "repositories": [
            "mncs-environment", "mncs-vm",
        ]},
        "intent": {
            "repositories": ["mncs-environment"],
            "protected_repositories": ["mncs-vm"],
        },
    }), encoding="utf-8")
    with pytest.raises(ControlError, match="declared protected toolchains") as rejected_toolchain:
        server._project_environment_identity(
            record, "mncs-environment", working_checkout=root_checkout,
        )
    assert rejected_toolchain.value.code == "ENVIRONMENT_AUTHORITY_DENIED"

    unrelated = project / "lookalike" / "mncs-environment"
    unrelated.mkdir(parents=True)
    subprocess.run(["git", "init", "--quiet", str(unrelated)], check=True)
    with pytest.raises(ControlError) as rejected:
        server._registered_project_checkout(
            record, "mncs-environment", unrelated,
        )
    assert rejected.value.code == "ENVIRONMENT_WORKSPACE_UNKNOWN"

    outside = tmp_path / "outside"
    outside.mkdir()
    (project / "escape").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ControlError) as escaped:
        server._registered_project_checkout(
            record, "mncs-environment", project / "escape",
        )
    assert escaped.value.code == "ENVIRONMENT_WORKSPACE_ESCAPE"


def test_registered_checkout_selects_one_campaign_and_scoped_claims(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-environment"
    project.mkdir(parents=True)

    def scopes_conflict(left: dict[str, object], right: dict[str, object]):
        if left.get("repository") != right.get("repository"):
            return None
        if left.get("kind") == "repository":
            return {"reason": "repository-wide claim"}
        if left.get("kind") != "worktree":
            raise ValueError("unknown claim scope")
        return {"reason": "same worktree"} if left.get("checkout") == right.get("checkout") else None

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"
        authenticated_principal_id = "principal-test"

        @staticmethod
        def _pkg():
            def matches_checkout(snapshot, requested):
                selected = snapshot.get("selected_checkouts")
                if isinstance(selected, dict):
                    observed = selected.get("mncs-environment")
                    return (
                        isinstance(observed, dict)
                        and observed.get("checkout_identity") == requested.get("checkout_identity")
                        and observed.get("git_common_directory_identity")
                        == requested.get("git_common_directory_identity")
                    )
                campaign = snapshot.get("campaign")
                workspace_facts = snapshot.get("workspace")
                references = campaign.get("repository_refs") if isinstance(campaign, dict) else None
                matches = [item for item in references or []
                           if isinstance(item, dict)
                           and item.get("repository") == "mncs-environment"]
                return (
                    len(matches) == 1
                    and isinstance(workspace_facts, dict)
                    and workspace_facts.get("root") == requested.get("workspace_root")
                    and matches[0].get("branch") == requested.get("branch")
                    and matches[0].get("head") == requested.get("head")
                )

            return SimpleNamespace(
                entry=SimpleNamespace(
                    _working_checkout_matches_snapshot=matches_checkout,
                ),
                claims=SimpleNamespace(scopes_conflict=scopes_conflict),
            )

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    record = _GrantRecord(
        grant_id="checkout-selection-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-environment",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )
    common = str(project / ".git")
    selected_path = project / ".worktrees" / "one"
    other_path = project / ".worktrees" / "two"
    selected_path.mkdir(parents=True)
    other_path.mkdir(parents=True)
    selected_checkout = {
        "repository": "mncs-environment", "path": str(selected_path),
        "checkout_identity": "checkout-one", "git_common_directory_identity": common,
        "branch": "campaign/one", "head": "one",
    }
    other_checkout = {
        "repository": "mncs-environment", "path": str(other_path),
        "checkout_identity": "checkout-two", "git_common_directory_identity": common,
        "branch": "campaign/two", "head": "two",
    }

    def row(session_id: str, checkout: dict[str, str], claim: dict[str, object] | None = None):
        claims = [] if claim is None else [claim]
        return {
            "session_id": session_id,
            "definition_id": "env_same",
            "workspace_root": str(workspace),
            "selected_checkout": checkout,
            "lifecycle": "active",
            "project_reference": {"status": "linked"},
            "claim_ids": [] if claim is None else [str(claim["claim_id"])],
            "claims": claims,
            "claims_truncated": False,
            "checkpoint_ids": [],
        }

    capsule = {
        "campaign_id": "cmp_shared_campaign",
        "repository": "mncs-environment",
        "status": "ambiguous",
        "continuations_count": 2,
        "continuations_truncated": False,
        "continuations": [
            row("ses_one", selected_checkout),
            row("ses_two", other_checkout, {
                "claim_id": "claim-two", "repository": "mncs-environment", "status": "held",
                "scope": {"kind": "worktree", "repository": "mncs-environment",
                          "checkout": other_checkout["path"]},
            }),
        ],
    }
    result = server._select_project_campaign_context(
        capsule, record, "mncs-environment", project_checkout=selected_checkout,
    )
    assert result["status"] == "ready"
    assert result["selected_session_id"] == "ses_one"
    assert result["selected_checkout"]["checkout_identity"] == "checkout-one"

    # A checkout-specific campaign context takes precedence over a session
    # matched only through the repository-root Environment definition.
    root_context = row("ses_repository_root", other_checkout)
    campaign_context = row("ses_campaign_worktree", selected_checkout)
    campaign_context["definition_id"] = "env_campaign_worktree"
    campaign_context["workspace_root"] = str(project / ".workspaces" / "campaign")
    cross_context_capsule = {
        "campaign_id": "cmp_cross_context",
        "repository": "mncs-environment",
        "status": "ambiguous",
        "continuations_count": 2,
        "continuations_truncated": False,
        "continuations": [root_context, campaign_context],
    }
    selected_campaign_context = server._select_project_campaign_context(
        cross_context_capsule, record, "mncs-environment",
        project_context=("env_same", str(workspace)),
        project_checkout=selected_checkout,
    )
    assert selected_campaign_context["status"] == "ready"
    assert selected_campaign_context["selected_session_id"] == "ses_campaign_worktree"
    assert selected_campaign_context["selection_basis"] == "authenticated-registered-checkout"

    # Older sessions have only a campaign repository reference. The matcher
    # receives that canonical record and the authenticated workspace, then
    # requires an exact branch and HEAD match with the registered checkout.
    legacy_checkout = {**selected_checkout, "workspace_root": str(workspace)}
    legacy_row = row("ses_legacy", {})
    legacy_row["selected_checkout"] = None
    legacy_row["repositories"] = [{
        "repository": "mncs-environment",
        "branch": legacy_checkout["branch"],
        "head": legacy_checkout["head"],
    }]
    legacy_capsule = {
        "campaign_id": "cmp_legacy",
        "repository": "mncs-environment",
        "status": "ready",
        "continuations_count": 1,
        "continuations_truncated": False,
        "continuations": [legacy_row],
    }
    resumed_legacy = server._select_project_campaign_context(
        legacy_capsule, record, "mncs-environment",
        project_checkout=legacy_checkout,
    )
    assert resumed_legacy["status"] == "ready"
    assert resumed_legacy["selected_session_id"] == "ses_legacy"

    stale_legacy = json.loads(json.dumps(legacy_capsule))
    stale_legacy["continuations"][0]["repositories"][0]["head"] = "stale"
    refused_legacy = server._select_project_campaign_context(
        stale_legacy, record, "mncs-environment",
        project_checkout=legacy_checkout,
    )
    assert "selected_session_id" not in refused_legacy
    assert refused_legacy["project_selection"]["reason"] == (
        "no-session-matches-registered-checkout"
    )

    # A fresh entry through the nested registered worktree can recover its
    # owner when the durable selected-checkout projection still names the
    # repository root. The worktree claim must match the exact canonical path
    # and branch; it cannot select a different checkout.
    stale_root_checkout = {
        **selected_checkout,
        "path": str(project.resolve()),
        "checkout_identity": "checkout-root",
        "branch": "main",
        "head": "root-head",
    }
    nested_claim = {
        "claim_id": "claim-nested-owner",
        "repository": "mncs-environment",
        "status": "held",
        "scope": {
            "kind": "worktree",
            "repository": "mncs-environment",
            "checkout": str(selected_path.resolve()),
            "branch": selected_checkout["branch"],
        },
    }
    stale_checkout_capsule = {
        "campaign_id": "cmp_nested_claim",
        "repository": "mncs-environment",
        "status": "ready",
        "continuations_count": 1,
        "continuations_truncated": False,
        "continuations": [row("ses_nested_claim", stale_root_checkout, nested_claim)],
    }
    nested_claim_selected = server._select_project_campaign_context(
        stale_checkout_capsule, record, "mncs-environment",
        project_checkout=selected_checkout,
    )
    assert nested_claim_selected["status"] == "ready"
    assert nested_claim_selected["selected_session_id"] == "ses_nested_claim"
    assert nested_claim_selected["selected_checkout"]["checkout_identity"] == "checkout-one"

    duplicate_nested_claims = dict(stale_checkout_capsule)
    duplicate_nested_claims["continuations"] = [
        row("ses_nested_writer_one", stale_root_checkout, nested_claim),
        row("ses_nested_writer_two", stale_root_checkout, {
            **nested_claim,
            "claim_id": "claim-nested-writer-two",
        }),
    ]
    duplicate_nested_claims["continuations_count"] = 2
    duplicate_nested_result = server._select_project_campaign_context(
        duplicate_nested_claims, record, "mncs-environment",
        project_checkout=selected_checkout,
    )
    assert duplicate_nested_result["status"] == "blocked"
    assert "selected_session_id" not in duplicate_nested_result
    assert duplicate_nested_result["project_selection"]["status"] == "blocked"
    assert duplicate_nested_result["project_selection"]["competing_claim_sessions"] == [
        "ses_nested_writer_one", "ses_nested_writer_two",
    ]

    unrelated_nested_claim = dict(stale_checkout_capsule)
    unrelated_nested_claim["continuations"] = [row(
        "ses_other_worktree_claim",
        stale_root_checkout,
        {
            **nested_claim,
            "claim_id": "claim-other-worktree",
            "scope": {
                **nested_claim["scope"],
                "checkout": str(other_path.resolve()),
                "branch": other_checkout["branch"],
            },
        },
    )]
    unrelated_nested_claim_result = server._select_project_campaign_context(
        unrelated_nested_claim, record, "mncs-environment",
        project_checkout=selected_checkout,
    )
    assert "selected_session_id" not in unrelated_nested_claim_result
    assert unrelated_nested_claim_result["project_selection"]["reason"] == (
        "no-session-matches-registered-checkout"
    )

    campaigns = {
        "status": "ambiguous-campaigns",
        "repository": "mncs-environment",
        "campaigns_count": 2,
        "campaigns_truncated": False,
        "campaigns": [
            {"campaign_id": "cmp_one", "repository": "mncs-environment", "status": "ready",
             "continuations_count": 1, "continuations_truncated": False,
             "continuations": [row("ses_one", selected_checkout)]},
            {"campaign_id": "cmp_two", "repository": "mncs-environment", "status": "ready",
             "continuations_count": 1, "continuations_truncated": False,
             "continuations": [row("ses_two", other_checkout)]},
        ],
    }
    selected_campaign = server._select_project_campaign_context(
        campaigns, record, "mncs-environment", project_checkout=selected_checkout,
    )
    assert selected_campaign["status"] == "ready"
    assert selected_campaign["campaign_id"] == "cmp_one"
    assert selected_campaign["selected_session_id"] == "ses_one"

    duplicate = dict(capsule)
    duplicate["continuations"] = [row("ses_one", selected_checkout), row("ses_duplicate", selected_checkout)]
    duplicate["continuations_count"] = 2
    unresolved = server._select_project_campaign_context(
        duplicate, record, "mncs-environment", project_checkout=selected_checkout,
    )
    assert unresolved["status"] == "ambiguous"
    assert unresolved["project_selection"]["candidate_sessions"] == ["ses_duplicate", "ses_one"]

    # Multiple sessions with the same canonical checkout are recoverable when
    # exactly one holds the live claim for that checkout.
    owned_duplicate = dict(capsule)
    owned_duplicate["continuations"] = [
        row("ses_unowned", selected_checkout),
        row("ses_owner", selected_checkout, {
            "claim_id": "claim-selected-checkout", "repository": "mncs-environment",
            "status": "held",
            "scope": {"kind": "worktree", "repository": "mncs-environment",
                      "checkout": str(selected_path)},
        }),
    ]
    owned_duplicate["continuations_count"] = 2
    owner_selected = server._select_project_campaign_context(
        owned_duplicate, record, "mncs-environment", project_checkout=selected_checkout,
    )
    assert owner_selected["status"] == "ready"
    assert owner_selected["selected_session_id"] == "ses_owner"
    assert owner_selected["selection_basis"] == (
        "authenticated-project-checkout-live-claim-owner"
    )
    assert owner_selected["unselected_sessions_count"] == 1

    # With no live claims, one session-specific checkpoint can identify the
    # continuation. A pair of equally progressed sessions remains ambiguous.
    checkpointed_duplicate = dict(capsule)
    checkpointed = row("ses_checkpointed", selected_checkout)
    checkpointed["checkpoint_ids"] = ["chk_saved"]
    checkpointed["latest_checkpoint"] = {"identity": "chk_saved", "sequence": 9}
    checkpointed_duplicate["continuations"] = [
        row("ses_empty", selected_checkout), checkpointed,
    ]
    checkpointed_duplicate["continuations_count"] = 2
    checkpoint_selected = server._select_project_campaign_context(
        checkpointed_duplicate, record, "mncs-environment",
        project_checkout=selected_checkout,
    )
    assert checkpoint_selected["status"] == "ready"
    assert checkpoint_selected["selected_session_id"] == "ses_checkpointed"
    assert checkpoint_selected["selection_basis"] == (
        "authenticated-project-checkout-unique-checkpoint"
    )

    equally_checkpointed = dict(capsule)
    equally_checkpointed["continuations"] = []
    for session_id, sequence in (("ses_checkpoint_one", 9), ("ses_checkpoint_two", 10)):
        candidate = row(session_id, selected_checkout)
        checkpoint_id = f"chk_saved_{sequence}"
        candidate["checkpoint_ids"] = [checkpoint_id]
        candidate["latest_checkpoint"] = {
            "identity": checkpoint_id, "sequence": sequence,
        }
        equally_checkpointed["continuations"].append(candidate)
    equally_checkpointed["continuations_count"] = 2
    equal_progress = server._select_project_campaign_context(
        equally_checkpointed, record, "mncs-environment",
        project_checkout=selected_checkout,
    )
    assert equal_progress["status"] == "ambiguous"
    assert "selected_session_id" not in equal_progress
    assert equal_progress["project_selection"]["candidate_sessions"] == [
        "ses_checkpoint_one", "ses_checkpoint_two",
    ]

    conflicting_duplicates = dict(capsule)
    conflicting_duplicates["continuations"] = [
        row("ses_writer_one", selected_checkout, {
            "claim_id": "claim-writer-one", "repository": "mncs-environment",
            "status": "held",
            "scope": {"kind": "worktree", "repository": "mncs-environment",
                      "checkout": str(selected_path)},
        }),
        row("ses_writer_two", selected_checkout, {
            "claim_id": "claim-writer-two", "repository": "mncs-environment",
            "status": "held",
            "scope": {"kind": "worktree", "repository": "mncs-environment",
                      "checkout": str(selected_path)},
        }),
    ]
    conflicting_duplicates["continuations_count"] = 2
    conflict = server._select_project_campaign_context(
        conflicting_duplicates, record, "mncs-environment",
        project_checkout=selected_checkout,
    )
    assert conflict["status"] == "ambiguous"
    assert "selected_session_id" not in conflict
    assert conflict["project_selection"]["status"] == "blocked"
    assert conflict["project_selection"]["competing_claim_sessions"] == [
        "ses_writer_one", "ses_writer_two",
    ]

    unknown_duplicate = dict(capsule)
    unknown_duplicate["continuations"] = [
        row("ses_unknown_owner", selected_checkout, {
            "claim_id": "claim-unknown", "repository": "mncs-environment",
            "status": "held",
        }),
        row("ses_no_claim", selected_checkout),
    ]
    unknown_duplicate["continuations_count"] = 2
    unknown = server._select_project_campaign_context(
        unknown_duplicate, record, "mncs-environment",
        project_checkout=selected_checkout,
    )
    assert unknown["status"] == "ambiguous"
    assert "selected_session_id" not in unknown
    assert unknown["project_selection"]["status"] == "unknown"
    assert unknown["project_selection"]["unknown_claim_sessions"] == [
        "ses_unknown_owner",
    ]

    conflicting = dict(capsule)
    conflicting["continuations"] = [
        row("ses_one", selected_checkout),
        row("ses_two", other_checkout, {
            "claim_id": "claim-global", "repository": "mncs-environment", "status": "held",
            "scope": {"kind": "repository", "repository": "mncs-environment"},
        }),
    ]
    selected_with_overlap = server._select_project_campaign_context(
        conflicting, record, "mncs-environment", project_checkout=selected_checkout,
    )
    assert selected_with_overlap["status"] == "ready"
    assert selected_with_overlap["selected_session_id"] == "ses_one"
    assert selected_with_overlap["coordination"]["claim_observation_status"] == "overlap"
    assert selected_with_overlap["coordination"]["overlapping_claim_sessions"] == [
        "ses_two",
    ]
    assert "does not release or override claims" in (
        selected_with_overlap["coordination"]["mutation_handling"]
    )


def test_project_root_resolves_unique_verified_nested_continuation(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "projects"
    project = workspace / "mncs-compiler"
    nested_one = project / ".worktrees" / "one" / "mncs-compiler"
    nested_two = project / ".worktrees" / "two" / "mncs-compiler"
    common = project / ".git"
    for path in (workspace, project, nested_one, nested_two):
        path.mkdir(parents=True, exist_ok=True)

    def checkout(path: Path, identity: str, branch: str, head: str) -> dict[str, str]:
        return {
            "repository": "mncs-compiler",
            "path": str(path),
            "workspace_root": str(workspace),
            "repository_root": str(project),
            "git_common_directory": str(common),
            "git_common_directory_identity": str(common),
            "checkout_identity": identity,
            "branch": branch,
            "head": head,
        }

    root_checkout = checkout(project, "checkout-root", "main", "root-head")
    first_checkout = checkout(nested_one, "checkout-one", "campaign/one", "head-one")
    second_checkout = checkout(nested_two, "checkout-two", "campaign/two", "head-two")
    registered = {str(nested_one): first_checkout, str(nested_two): second_checkout}

    def verify_registered_checkout(
        path: str, *, repository: str, workspace_root: str,
        expected_repository_root: str, expected_branch: str,
        expected_head: str | None = None,
    ) -> dict[str, str]:
        assert repository == "mncs-compiler"
        assert workspace_root == str(workspace)
        assert expected_repository_root == str(project)
        observed = registered.get(path)
        if (observed is None or observed["branch"] != expected_branch
                or (expected_head is not None and observed["head"] != expected_head)):
            raise ValueError("checkout is not a current registered worktree")
        return observed

    def list_registered_worktrees(repository_root: str) -> list[dict[str, str]]:
        assert repository_root == str(project)
        return [
            {
                "path": item["path"],
                "branch": f"refs/heads/{item['branch']}",
                "head": item["head"],
            }
            for item in registered.values()
        ]

    def scopes_conflict(left: dict[str, object], right: dict[str, object]):
        if left.get("repository") != right.get("repository"):
            return None
        if left.get("kind") == "repository" or right.get("kind") == "repository":
            return {"reason": "repository-wide claim"}
        if left.get("kind") != "worktree" or right.get("kind") != "worktree":
            raise ValueError("unknown claim scope")
        return {"reason": "same worktree"} if left.get("checkout") == right.get("checkout") else None

    class Environment:
        state_dir = tmp_path / "state"
        environment_path = tmp_path / "environment"

        @staticmethod
        def _pkg():
            def matches_checkout(snapshot, requested):
                selected = snapshot.get("selected_checkouts")
                if not isinstance(selected, dict):
                    return False
                observed = selected.get("mncs-compiler")
                return (
                    isinstance(observed, dict)
                    and observed.get("checkout_identity") == requested.get("checkout_identity")
                    and observed.get("git_common_directory_identity")
                    == requested.get("git_common_directory_identity")
                )

            return SimpleNamespace(
                entry=SimpleNamespace(
                    _working_checkout_matches_snapshot=matches_checkout,
                ),
                workspace=SimpleNamespace(
                    verify_registered_checkout=verify_registered_checkout,
                    _worktrees=list_registered_worktrees,
                    repository_checkout_identity=lambda root, repository, path: {
                        "checkout_identity": registered[str(Path(path).resolve())][
                            "checkout_identity"
                        ],
                        "git_common_directory_identity": registered[
                            str(Path(path).resolve())
                        ]["git_common_directory_identity"],
                        "observed_path": Path(path).resolve().relative_to(
                            Path(root).resolve()
                        ).as_posix(),
                    },
                ),
                claims=SimpleNamespace(scopes_conflict=scopes_conflict),
            )

    server = EnvironmentRPCServer(
        ControlConfig(
            workspace_root=workspace,
            sandbox_home=tmp_path / "home",
            environment_rpc_socket=tmp_path / "rpc" / "environment.sock",
        ),
        environment_service=Environment(),
        policy=object(),
    )
    record = _GrantRecord(
        grant_id="bare-root-continuation-grant",
        principal_id="principal-test",
        host_root=project,
        sandbox_root="/workspace/mncs-compiler",
        scope="project",
        uid=0,
        expires_at=time.monotonic() + 60,
        token_file=tmp_path / "grant",
    )

    def row(
        session_id: str, selected: dict[str, str] | None, *,
        definition: str = "env_compiler", claim: dict[str, object] | None = None,
        lifecycle: str = "active",
    ) -> dict[str, object]:
        claims = [] if claim is None else [claim]
        return {
            "session_id": session_id,
            "definition_id": definition,
            "workspace_root": str(workspace),
            "selected_checkout": selected,
            "lifecycle": lifecycle,
            "project_reference": {"status": "linked"},
            "claim_ids": [] if claim is None else [str(claim["claim_id"])],
            "claims": claims,
            "claims_truncated": False,
        }

    def capsule(rows: list[dict[str, object]]) -> dict[str, object]:
        return {
            "campaign_id": "cmp_compiler",
            "repository": "mncs-compiler",
            "status": "ready",
            "continuations_count": len(rows),
            "continuations_truncated": False,
            "continuations": rows,
        }

    def select(rows: list[dict[str, object]]) -> dict[str, object]:
        return server._select_project_campaign_context(
            capsule(rows), record, "mncs-compiler",
            project_context=("env_compiler", str(workspace)),
            derive_project_context=False,
            project_checkout=root_checkout,
        )

    legacy = row("ses_nested_legacy", None)
    legacy["repositories"] = [{
        "repository": "mncs-compiler",
        "branch": first_checkout["branch"],
        "head": first_checkout["head"],
    }]
    selected_legacy = select([legacy])
    assert selected_legacy["status"] == "ready"
    assert selected_legacy["selected_session_id"] == "ses_nested_legacy"
    assert selected_legacy["selected_checkout"] == first_checkout

    external_definition = row(
        "ses_external_campaign", None, definition="env_campaign_environment",
    )
    external_definition["repositories"] = [{
        "repository": "mncs-compiler",
        "branch": first_checkout["branch"],
        "head": first_checkout["head"],
    }]
    selected_external = server._select_project_campaign_context(
        capsule([external_definition]), record, "mncs-compiler",
        project_context=("env_local_compiler", str(workspace)),
        derive_project_context=False,
        project_checkout=root_checkout,
    )
    assert selected_external["status"] == "ready"
    assert selected_external["selected_session_id"] == "ses_external_campaign"
    assert selected_external["selected_checkout"] == first_checkout
    assert selected_external["selection_basis"] == (
        "authenticated-project-root-registered-worktree"
    )

    advanced_first_checkout = dict(first_checkout, head="head-one-after-commit")
    registered[str(nested_one)] = advanced_first_checkout
    external_path_reference = row(
        "ses_external_path_campaign", None, definition="env_campaign_environment",
    )
    external_path_reference["repositories"] = [{
        "repository": "mncs-compiler",
        "observed_path": "mncs-compiler/.worktrees/one/mncs-compiler",
        "checkout_identity": first_checkout["checkout_identity"],
        "git_common_directory_identity": first_checkout[
            "git_common_directory_identity"
        ],
        "branch": first_checkout["branch"],
        "head": first_checkout["head"],
    }]
    selected_after_commit = server._select_project_campaign_context(
        capsule([external_path_reference]), record, "mncs-compiler",
        project_context=("env_local_compiler", str(workspace)),
        derive_project_context=False,
        project_checkout=root_checkout,
    )
    assert selected_after_commit["status"] == "ready"
    assert selected_after_commit["selected_checkout"] == advanced_first_checkout
    registered[str(nested_one)] = first_checkout

    independent = select([
        row("ses_nested_one", first_checkout),
        row("ses_completed_old", first_checkout, lifecycle="completed"),
        row("ses_nested_two", second_checkout, definition="env_other", claim={
            "claim_id": "claim-other-worktree",
            "repository": "mncs-compiler",
            "status": "held",
            "scope": {
                "kind": "worktree",
                "repository": "mncs-compiler",
                "checkout": second_checkout["path"],
            },
        }),
    ])
    assert independent["status"] == "ready"
    assert independent["selected_session_id"] == "ses_nested_one"
    assert independent["selection_basis"] == (
        "authenticated-project-root-registered-worktree"
    )
    assert independent["selected_checkout"] == first_checkout

    overlapping = select([
        row("ses_nested_one", first_checkout),
        row("ses_other_context", second_checkout, definition="env_other", claim={
            "claim_id": "claim-overlap",
            "repository": "mncs-compiler",
            "status": "held",
            "scope": {
                "kind": "worktree",
                "repository": "mncs-compiler",
                "checkout": first_checkout["path"],
            },
        }),
    ])
    assert overlapping["status"] == "ready"
    assert overlapping["selected_session_id"] == "ses_nested_one"
    assert overlapping["coordination"]["claim_observation_status"] == "overlap"
    assert overlapping["coordination"]["overlapping_claim_sessions"] == [
        "ses_other_context"
    ]

    ambiguous = select([
        row("ses_nested_one", first_checkout),
        row("ses_nested_two", second_checkout),
    ])
    assert ambiguous["status"] == "ambiguous"
    assert ambiguous["project_selection"]["reason"] == (
        "multiple-sessions-match-bare-project-root-registered-worktrees"
    )
    assert ambiguous["project_selection"]["candidate_sessions"] == [
        "ses_nested_one", "ses_nested_two"
    ]
    assert [item["checkout_identity"] for item in ambiguous["project_selection"][
        "candidate_checkouts"
    ]] == ["checkout-one", "checkout-two"]

    stale_head = dict(first_checkout, head="stale-head")
    resumed_after_commit = select([row("ses_stale_head", stale_head)])
    assert resumed_after_commit["status"] == "ready"
    assert resumed_after_commit["selected_checkout"] == first_checkout

    forged_identity = dict(first_checkout, checkout_identity="checkout-from-another-path")
    rejected_identity = select([row("ses_forged_identity", forged_identity)])
    assert rejected_identity["status"] == "context-mismatch"
    assert rejected_identity["project_selection"]["reason"] == (
        "no-session-matches-registered-checkout"
    )

    inactive_only = select([
        row("ses_completed_one", first_checkout, lifecycle="completed"),
        row("ses_completed_two", second_checkout, lifecycle="completed"),
    ])
    assert inactive_only["status"] == "context-mismatch"
    assert inactive_only["project_selection"]["reason"] == (
        "no-session-matches-registered-checkout"
    )


def test_reconcile_route_uses_selected_session_mutation_contract(tmp_path, monkeypatch):
    root = tmp_path / "mncs-environment"
    root.mkdir()
    server = EnvironmentRPCServer(
        ControlConfig(workspace_root=tmp_path, environment_rpc_socket=tmp_path / "rpc.sock"),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state", environment_path=root),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="reconcile-test", principal_id="fresh-principal", host_root=root,
        sandbox_root="/workspace/mncs-environment", scope="project", uid=0,
        expires_at=time.monotonic() + 60, token_file=tmp_path / "grant",
        bound_session_id="ses_fresh",
    )
    assert server._translate_argv(["reconcile", "ses_fresh"], root, grant) == ["reconcile", "ses_fresh"]
    assert environment_rpc_module._requires_selected_session_for_mutation("reconcile", ["reconcile", "ses_fresh"])
    assert server._request_session(["reconcile", "ses_fresh"]) == "ses_fresh"
    with pytest.raises(ControlError, match="exactly one"):
        server._translate_argv(["reconcile", "ses_fresh", "--workspace", "/tmp"], root, grant)


def test_worktree_prepare_routes_exact_typed_contract_and_keeps_boundary(tmp_path):
    workspace = tmp_path / "workspace"
    project = workspace / "mncs-control-mcp"
    (project / ".git").mkdir(parents=True)
    server = EnvironmentRPCServer(
        ControlConfig(workspace_root=workspace, sandbox_home=tmp_path / "home",
                      environment_rpc_socket=tmp_path / "rpc.sock"),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state",
                                            environment_path=tmp_path / "environment"),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="worktree-route", principal_id="principal", host_root=project,
        sandbox_root="/workspace/mncs-control-mcp", scope="project", uid=0,
        expires_at=time.monotonic() + 60, token_file=tmp_path / "grant",
        bound_session_id="ses_selected",
    )
    request = [{"repository": "mncs-control-mcp", "name": "bounded",
                "branch": "campaign/bounded", "source_ref": "origin/main"}]
    argv = ["invoke", "ses_selected", "mncs-control-mcp:workspace.worktree.prepare",
            "--effect-repository", "mncs-control-mcp", "--", "prepare",
            "--workspace-root", str(workspace), "--requests-json", json.dumps(request)]
    assert server._translate_argv(argv, project, grant) == argv
    for changed in (
        [*argv, "--arbitrary"],
        [*argv[:8], str(tmp_path), *argv[9:]],
        [*argv[:4], "mncs-doctor", *argv[5:]],
        [argv[0], "ses_foreign", *argv[2:]],
        [*argv[:10], json.dumps(request * 2)],
    ):
        with pytest.raises(ControlError):
            server._translate_argv(changed, project, grant)


def test_fabric_capability_refresh_routes_only_for_selected_project_session(
    tmp_path, monkeypatch: pytest.MonkeyPatch,
):
    workspace = tmp_path / "workspace"
    project = workspace / "mncs-alpine"
    project.mkdir(parents=True)
    server = EnvironmentRPCServer(
        ControlConfig(workspace_root=workspace, sandbox_home=tmp_path / "home",
                      environment_rpc_socket=tmp_path / "rpc.sock"),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state",
                                            environment_path=tmp_path / "environment"),
        policy=object(),
    )
    grant = _GrantRecord(
        grant_id="fabric-refresh-route", principal_id="principal", host_root=project,
        sandbox_root="/workspace/mncs-alpine", scope="project", uid=0,
        expires_at=time.monotonic() + 60, token_file=tmp_path / "grant",
        bound_session_id="ses_selected",
    )
    monkeypatch.setattr(server, "_project_repository", lambda *_args, **_kwargs: "mncs-alpine")
    argv = [
        "invoke", "ses_selected", "mncs-control-mcp:fabric-capability-refresh",
    ]

    assert server._translate_argv(argv, project, grant) == argv
    for changed in (
        [*argv, "--worker", "private-worker-name"],
        [argv[0], "ses_foreign", *argv[2:]],
    ):
        with pytest.raises(ControlError) as raised:
            server._translate_argv(changed, project, grant)
        assert raised.value.code == "ENVIRONMENT_AUTHORITY_DENIED"

    workspace_grant = _GrantRecord(
        **{**grant.__dict__, "scope": "workspace", "host_root": workspace},
    )
    with pytest.raises(ControlError) as raised:
        server._translate_argv(argv, workspace, workspace_grant)
    assert raised.value.code == "ENVIRONMENT_AUTHORITY_DENIED"


def test_compiler_bootstrap_rpc_requires_selected_project_and_fixed_arguments(tmp_path):
    workspace = tmp_path / "workspace"
    project = workspace / "mncs-compiler"
    (project / ".git").mkdir(parents=True)
    server = EnvironmentRPCServer(
        ControlConfig(workspace_root=workspace, sandbox_home=tmp_path / "home",
                      environment_rpc_socket=tmp_path / "rpc.sock"),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state",
                                            environment_path=tmp_path / "environment"), policy=object(),
    )
    grant = _GrantRecord(grant_id="bootstrap", principal_id="principal", host_root=project,
                         sandbox_root="/workspace/mncs-compiler", scope="project", uid=0,
                         expires_at=time.monotonic()+60, token_file=tmp_path / "grant",
                         bound_session_id="ses_selected")
    argv = ["invoke", "ses_selected", "mncs-compiler:compiler-build"]
    assert server._translate_argv(argv, project, grant) == argv
    for changed in ([*argv, "--arbitrary"], [argv[0], "ses_foreign", argv[2]]):
        with pytest.raises(ControlError):
            server._translate_argv(changed, project, grant)


def test_project_entry_accepts_only_protected_declared_test_toolchains(tmp_path):
    project = tmp_path / "mncs-language"
    (project / ".mncs").mkdir(parents=True)
    definition_path = project / ".mncs/environment.json"
    (project / ".mncs/project.json").write_text(json.dumps({"contracts": {"tests": [{
        "test": "language-native-tests", "command": {"argv": ["cargo", "test"],
        "toolchains": {"MNCS_STDLIB_ROOT": {"repository": "mncs-stdlib", "path": "."}}}
    }]}}))
    record = SimpleNamespace(host_root=project)
    definition = {"workspace_scope": {"kind": "workspace"}, "intent": {
        "repositories": ["mncs-language"], "protected_repositories": ["mncs-stdlib"]}}
    check = EnvironmentRPCServer._project_entry_scope_is_authorized
    assert check(definition, definition_path, ["mncs-language", "mncs-stdlib"], record)
    assert not check(definition, definition_path, ["mncs-language", "mncs-forge"], record)
    definition["intent"]["protected_repositories"] = []
    assert not check(definition, definition_path, ["mncs-language", "mncs-stdlib"], record)


def test_project_entry_accepts_protected_consumed_provider_contract(tmp_path):
    project = tmp_path / "mncs-alpine"
    (project / ".mncs").mkdir(parents=True)
    definition_path = project / ".mncs/environment.json"
    (project / ".mncs/project.json").write_text(json.dumps({
        "contracts": {
            "consumes": [{
                "contract": "mncs-control-mcp:fabric-capability-refresh",
                "envelope": {"op": "exact", "version": "1"},
                "required": True,
            }],
        },
    }), encoding="utf-8")
    record = SimpleNamespace(host_root=project)
    definition = {
        "workspace_scope": {
            "kind": "workspace",
            "repositories": ["mncs-alpine", "mncs-control-mcp"],
        },
        "intent": {
            "repositories": ["mncs-alpine"],
            "protected_repositories": ["mncs-control-mcp"],
        },
    }
    check = EnvironmentRPCServer._project_entry_scope_is_authorized

    assert check(
        definition, definition_path, ["mncs-alpine", "mncs-control-mcp"], record,
    )

    manifest = json.loads((project / ".mncs/project.json").read_text(encoding="utf-8"))
    manifest["contracts"]["consumes"][0]["contract"] = "mncs-forge:unrelated-contract"
    (project / ".mncs/project.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert not check(
        definition, definition_path, ["mncs-alpine", "mncs-control-mcp"], record,
    )


def test_project_entry_allows_only_exact_campaign_granted_writable_repositories(tmp_path):
    project = tmp_path / "mncs-control-mcp"
    (project / ".mncs").mkdir(parents=True)
    definition_path = project / ".mncs/environment.json"
    (project / ".mncs/project.json").write_text(
        json.dumps(
            {
                "contracts": {
                    "tests": [
                        {
                            "test": "standard-manifest-conformance",
                            "command": {
                                "argv": ["pytest"],
                                "toolchains": {
                                    "MNCS_STANDARD_ROOT": {"repository": "mncs", "path": "."},
                                },
                            },
                        }
                    ]
                }
            }
        )
    )
    record = SimpleNamespace(host_root=project)
    definition = {
        "workspace_scope": {
            "kind": "workspace",
            "repositories": ["mncs-control-mcp", "mncs", "mncs-environment"],
        },
        "intent": {
            "repositories": ["mncs-control-mcp", "mncs-environment"],
            "protected_repositories": ["mncs"],
        },
    }
    check = EnvironmentRPCServer._project_entry_scope_is_authorized
    campaign_selector = EnvironmentRPCServer._single_option_value
    grants = {"cmp_scope_test": {"mncs-environment": "user-approval:environment"}}

    assert (
        campaign_selector(["enter", "--campaign-id", "cmp_scope_test"], "--campaign-id")
        == "cmp_scope_test"
    )
    assert (
        campaign_selector(
            ["enter", "--campaign-id=cmp_scope_test", "--campaign-id", "cmp_other"],
            "--campaign-id",
        )
        is None
    )
    assert check(
        definition,
        definition_path,
        ["mncs-control-mcp", "mncs", "mncs-environment"],
        record,
        owner_grants=grants,
        campaign_id=campaign_selector(["--campaign-id", "cmp_scope_test"], "--campaign-id"),
    )
    assert not check(
        definition,
        definition_path,
        ["mncs-control-mcp", "mncs", "mncs-environment"],
        record,
        owner_grants=grants,
        campaign_id="cmp_other_campaign",
    )
    assert not check(
        definition,
        definition_path,
        ["mncs-control-mcp", "mncs", "mncs-environment"],
        record,
        owner_grants={},
        campaign_id="cmp_scope_test",
    )

    definition["intent"]["repositories"].append("mncs-forge")
    definition["workspace_scope"]["repositories"].append("mncs-forge")
    assert not check(
        definition,
        definition_path,
        ["mncs-control-mcp", "mncs", "mncs-environment", "mncs-forge"],
        record,
        owner_grants=grants,
        campaign_id="cmp_scope_test",
    )


def test_discovery_lock_covers_lease_return_but_not_socket_io(tmp_path):
    from contextlib import contextmanager
    events = []

    @contextmanager
    def scope():
        events.append(("borrow", server._discovery_lock.locked()))
        try:
            yield
        finally:
            events.append(("return", server._discovery_lock.locked()))

    server = EnvironmentRPCServer(
        ControlConfig(sandbox_home=tmp_path / "home",
                      environment_rpc_socket=tmp_path / "rpc" / "environment.sock"),
        environment_service=SimpleNamespace(state_dir=tmp_path / "state", request_store_scope=scope),
        policy=object())
    server._peer_credentials = lambda conn: (10, os.getuid())
    server._grant = lambda *args: SimpleNamespace(client_pid=None)
    server.dispatch = lambda *args, **kw: {"ok": True, "result": {}}
    server._send_frame = lambda *args: events.append(("send", server._discovery_lock.locked()))
    for command in ("continuation", "context", "capabilities", "invoke"):
        server._receive_frame = lambda conn: {"argv": [command]}
        events.clear()
        server._serve_connection(mock.MagicMock())
        held = command != "invoke"
        assert events == [("borrow", held), ("return", held), ("send", False)]
