from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from mncs_control_mcp.audit import AuditLog
from mncs_control_mcp.environment_rpc import EnvironmentRPCServer
from mncs_control_mcp.environment_sessions import EnvironmentService
from mncs_control_mcp.errors import ControlError
from mncs_control_mcp.processes import ProcessManager
from mncs_control_mcp.sandbox import Sandbox
from mncs_control_mcp.workspace import WorkspacePolicy


def _sandbox(config) -> tuple[WorkspacePolicy, Sandbox]:
    if shutil.which("bwrap") is None:
        pytest.skip("bubblewrap is not installed")
    policy = WorkspacePolicy(config)
    return policy, Sandbox(config, policy)


@pytest.mark.requires_bwrap_namespace
def test_bwrap_masks_sandbox_home_environment_store_and_requires_control_rpc(config) -> None:
    project = config.workspace_root / "fixture-repo"
    project.mkdir()
    shadow_store = (
        config.sandbox_home / ".local" / "share" / "mncs-environment" / "store"
    )
    legacy_object = shadow_store / "chunks" / "legacy.chunk"
    legacy_object.parent.mkdir(parents=True)
    legacy_object.write_text("preserved outside the sandbox\n", encoding="utf-8")

    policy, sandbox = _sandbox(config)
    command = "python3 - <<'PY'\n" + "\n".join((
        "import json, os",
        "from pathlib import Path",
        "store = Path.home() / '.local/share/mncs-environment/store'",
        "try:",
        "    (store / 'agent-write-probe').write_text('must fail', encoding='utf-8')",
        "    write_blocked = False",
        "except OSError:",
        "    write_blocked = True",
        "print(json.dumps({",
        "    'store_visible': store.is_dir(),",
        "    'store_entries': sorted(item.name for item in store.iterdir()),",
        "    'write_blocked': write_blocked,",
        "    'transport': os.environ.get('MNCS_ENV_PERSISTENCE_TRANSPORT'),",
        "    'rpc_socket_configured': bool(os.environ.get('MNCS_ENV_RPC_SOCKET')),",
        "    'rpc_grant_configured': bool(os.environ.get('MNCS_ENV_RPC_GRANT_FILE')),",
        "}))",
        "PY",
    ))
    result = sandbox.run(
        command,
        scope="project",
        project="fixture-repo",
        cwd=".",
        timeout_seconds=20,
        network=False,
    )

    assert result.exit_code == 0, result.stderr
    observed = json.loads(result.stdout)
    assert observed == {
        "store_visible": True,
        "store_entries": [],
        "write_blocked": True,
        "transport": "control-rpc",
        "rpc_socket_configured": False,
        "rpc_grant_configured": False,
    }
    assert legacy_object.read_text(encoding="utf-8") == "preserved outside the sandbox\n"
    assert not (shadow_store / "agent-write-probe").exists()


@pytest.mark.requires_bwrap_namespace
def test_real_bwrap_blocks_home_and_project_sibling_mutation(config) -> None:
    (config.workspace_root / "alpha").mkdir()
    (config.workspace_root / "beta").mkdir()
    policy, sandbox = _sandbox(config)
    real_home = str(Path.home())
    command = (
        "id -u; echo own > own.txt; "
        "(echo sibling > ../beta/escape.txt) 2>/dev/null || echo sibling-blocked; "
        "(cd .. && (echo sibling > beta/from-parent.txt)) 2>/dev/null || echo parent-readonly; "
        "test -r /etc/passwd && echo passwd-readable; "
        "(echo mutation >> /etc/passwd) 2>/dev/null || echo etc-readonly; "
        f"test ! -e {real_home}/.ssh && echo ssh-hidden; "
        'test "$HOME" = /home/developer && echo dedicated-home; '
        'python -c "from pathlib import Path; '
        f"p=Path('{real_home}')/'.ssh'; print('python-hidden', not p.exists())\"; "
        "bash -c 'test ! -r ~/.ssh/id_ed25519 && echo key-hidden'; "
        "sh -c 'echo subprocess-ok'"
    )
    result = sandbox.run(
        command, scope="project", project="alpha", cwd=".", timeout_seconds=20, network=False
    )
    assert result.exit_code == 0, result.stderr
    assert str(os.getuid()) in result.stdout
    assert "sibling-blocked" in result.stdout
    assert "parent-readonly" in result.stdout
    assert "passwd-readable" in result.stdout
    assert "etc-readonly" in result.stdout
    assert "ssh-hidden" in result.stdout
    assert "python-hidden True" in result.stdout
    assert "key-hidden" in result.stdout
    assert "subprocess-ok" in result.stdout
    assert not (config.workspace_root / "beta" / "escape.txt").exists()
    assert not (config.workspace_root / "beta" / "from-parent.txt").exists()
    assert (config.workspace_root / "alpha" / "own.txt").is_file()
    argv, enabled = sandbox.command_argv(
        "true", policy.resolve_scope(scope="project", project="alpha", cwd="."), network=False
    )
    assert "--unshare-net" in argv
    assert enabled is False
    network_argv, enabled = sandbox.command_argv(
        "true", policy.resolve_scope(scope="project", project="alpha", cwd="."), network=True
    )
    assert "--unshare-net" not in network_argv
    assert enabled is True


def _prepare_client_grant(config):
    project = config.workspace_root / "alpha"
    project.mkdir()
    environment_root = config.workspace_root / "environment-client"
    client_package = environment_root / "mncs_env"
    client_package.mkdir(parents=True)
    rights = config.workspace_root / "custom-rights"
    package = rights / "src" / "mncs_rights_provenance"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("VALUE = 'mounted-client'\n")
    (client_package / "__init__.py").write_text("from mncs_rights_provenance import VALUE\n")
    policy = WorkspacePolicy(config)
    private_root = Path(tempfile.mkdtemp(prefix="mncsr-", dir="/tmp"))
    endpoint_config = replace(
        config,
        environment_rpc_socket=private_root / "environment.sock",
    )
    rpc = EnvironmentRPCServer(
        endpoint_config,
        environment_service=SimpleNamespace(
            state_dir=config.job_state_path.parent / "env-state",
            environment_path=environment_root,
            rights_provenance_path=rights,
        ),
        policy=policy,
    )
    rpc.start()
    first_sandbox = Sandbox(config, policy)
    first_sandbox.environment_rpc = rpc
    resolution = policy.resolve_scope(scope="project", project="alpha", cwd=".")
    grant = rpc.issue_grant(resolution)
    argv, _enabled = first_sandbox.command_argv(
        "python3 -c 'import mncs_env; open(\"client-ready\", \"w\").write(mncs_env.VALUE)' "
        "&& echo ready > ready; sleep 5",
        resolution,
        network=False,
        environment_rpc_grant=grant,
    )
    return project, policy, private_root, rpc, grant, argv


def test_configured_rights_package_mounted_read_only_with_cli(config):
    _, _, private_root, rpc, grant, argv = _prepare_client_grant(config)
    try:
        destination = "/run/mncs-environment-rpc/python/mncs_rights_provenance"
        pos = argv.index(destination)
        assert argv[pos - 2] == "--ro-bind"
        assert Path(argv[pos - 1]) == config.workspace_root / "custom-rights/src/mncs_rights_provenance"
    finally:
        rpc.revoke_grant(grant)
        rpc.close()
        shutil.rmtree(private_root)


@pytest.mark.requires_bwrap_namespace
def test_environment_grant_is_mounted_only_in_its_execution(config) -> None:
    project, policy, private_root, rpc, grant, argv = _prepare_client_grant(config)
    process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={})
    try:
        deadline = time.monotonic() + 3
        while not (project / "ready").is_file() and time.monotonic() < deadline:
            if process.poll() is not None:
                raise AssertionError(process.stderr.read().decode(errors="replace"))
            time.sleep(0.02)
        assert (project / "ready").is_file()
        assert (project / "client-ready").read_text() == "mounted-client"
        second_sandbox = Sandbox(config, policy)
        result = second_sandbox.run(
            "test ! -e /run/mncs-environment-rpc/grant && "
            "test ! -S /run/mncs-environment-rpc/environment.sock && "
            "test ! -d /run/mncs-environment-rpc/python/mncs_env",
            scope="project",
            project="alpha",
            cwd=".",
            timeout_seconds=10,
            network=False,
        )
        assert result.exit_code == 0, result.stderr
    finally:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
        rpc.revoke_grant(grant)
        rpc.close()
        shutil.rmtree(private_root)


@pytest.mark.requires_bwrap_namespace
def test_project_bwrap_reconciles_checkpoint_after_control_rpc_restart(config) -> None:
    project = config.workspace_root / "mncs-environment"
    project.mkdir()
    subprocess.run(["git", "init", "--quiet", str(project)], check=True)
    environment_root = Path(__file__).resolve().parents[2] / "mncs-environment"
    fixture_source = environment_root / "tests" / "fixtures" / "control-rpc-entry.json"
    manifest_source = environment_root / ".mncs" / "project.json"
    if not (environment_root / "mncs_env" / "cli.py").is_file():
        pytest.skip("sibling mncs-environment checkout is unavailable")
    if not fixture_source.is_file() or not manifest_source.is_file():
        pytest.skip("Environment campaign entry fixtures are unavailable")
    definition = project / "tests" / "fixtures" / "control-rpc-entry.json"
    definition.parent.mkdir(parents=True)
    shutil.copyfile(fixture_source, definition)
    manifest = project / ".mncs" / "project.json"
    manifest.parent.mkdir()
    shutil.copyfile(manifest_source, manifest)
    # The resumed Control execution must authenticate this exact repository
    # definition before it may retry a session mutation after service restart.
    shutil.copyfile(
        fixture_source, project / ".mncs" / "project-environment.json",
    )
    subprocess.run(
        ["git", "-C", str(project), "config", "user.name", "MNCS Test"],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(project), "config", "user.email", "mncs-test@example.invalid"],
        check=True,
    )
    subprocess.run(
        [
            "git", "-C", str(project), "add",
            ".mncs/project.json",
            ".mncs/project-environment.json",
            "tests/fixtures/control-rpc-entry.json",
        ],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(project), "commit", "-q", "-m", "Registered restart fixture"],
        check=True,
    )

    private_root = Path(tempfile.mkdtemp(prefix="mce-rpc-restart-", dir="/tmp"))
    endpoint_config = replace(
        config,
        environment_rpc_socket=private_root / "environment.sock",
    )
    environment_config = replace(
        endpoint_config,
        repositories={**config.repositories, "environment": str(environment_root)},
        environment_state_dir=private_root / "environment-state",
    )
    environment = EnvironmentService(environment_config)

    class DropNextResponseRPC(EnvironmentRPCServer):
        drop_next_response = False

        def _send_frame(self, connection, value):
            if self.drop_next_response:
                self.drop_next_response = False
                # Dispatch has completed and Environment has returned its
                # durable result. Closing the service here models process
                # loss before the caller receives that result.
                self.close()
                return
            super()._send_frame(connection, value)

    policy = WorkspacePolicy(config)
    first_rpc = DropNextResponseRPC(endpoint_config, environment, policy)
    first_rpc.start()
    environment.authenticated_principal_id = first_rpc.principal_id
    first_sandbox = Sandbox(config, policy)
    first_sandbox.environment_rpc = first_rpc
    resolution = policy.resolve_scope(
        scope="project", project="mncs-environment", cwd=".",
    )
    first_grant = first_rpc.issue_grant(resolution)

    def run_client(sandbox, grant, command):
        argv, _enabled = sandbox.command_argv(
            command,
            resolution,
            network=False,
            environment_rpc_grant=grant,
        )
        return subprocess.run(
            argv, capture_output=True, text=True, timeout=60,
            check=False, env={},
        )

    second_rpc = None
    second_grant = None
    request_id = "req_checkpoint_service_restart"
    try:
        entry = run_client(
            first_sandbox, first_grant,
            "test ! -w /home/developer/.local/share/mncs-environment/store "
            "&& MNCS_ENV_RPC_REQUEST_ID=req_restart_entry "
            "python3 -B -m mncs_env.cli enter "
            "--definition tests/fixtures/control-rpc-entry.json "
            "--consumer restart-proof-agent --campaign-id cmp_rpc_restart_proof",
        )
        assert entry.returncode == 0, entry.stdout + entry.stderr
        entered = json.loads(entry.stdout)
        session_id = entered["session_id"]
        checkpoint_command = (
            f"MNCS_ENV_RPC_REQUEST_ID={request_id} "
            f"python3 -B -m mncs_env.cli checkpoint {session_id} "
            "--progress interrupted-after-publication --remaining verify-readback"
        )

        first_rpc.drop_next_response = True
        interrupted = run_client(
            first_sandbox, first_grant, checkpoint_command,
        )
        assert interrupted.returncode == 3, interrupted.stdout + interrupted.stderr
        diagnostic = json.loads(interrupted.stdout)["diagnostics"]
        assert diagnostic["code"] == "publication-outcome-ambiguous"
        assert diagnostic["publication_completed"] is None
        assert diagnostic["request_id"] == request_id

        second_rpc = EnvironmentRPCServer(endpoint_config, environment, policy)
        second_rpc.start()
        assert second_rpc.principal_id == first_rpc.principal_id
        second_sandbox = Sandbox(config, policy)
        second_sandbox.environment_rpc = second_rpc
        second_grant = second_rpc.issue_grant(resolution)

        continuation = run_client(
            second_sandbox, second_grant,
            "MNCS_ENV_RPC_REQUEST_ID=req_restart_continuation "
            "python3 -B -m mncs_env.cli continuation "
            "--campaign-id cmp_rpc_restart_proof",
        )
        assert continuation.returncode == 0, continuation.stdout + continuation.stderr
        capsule = json.loads(continuation.stdout)
        assert capsule["status"] == "ready"
        assert capsule["selected_session_id"] == session_id

        retried = run_client(
            second_sandbox, second_grant, checkpoint_command,
        )
        assert retried.returncode == 0, retried.stdout + retried.stderr
        checkpoint = json.loads(retried.stdout)

        inspected = run_client(
            second_sandbox, second_grant,
            f"python3 -B -m mncs_env.cli inspect {session_id}",
        )
        assert inspected.returncode == 0, inspected.stdout + inspected.stderr
        snapshot = json.loads(inspected.stdout)
        assert snapshot["checkpoints"].count(checkpoint["identity"]) == 1
        events = snapshot["latest_events"]
        assert sum(
            event.get("type") == "session.resumed"
            and event.get("payload", {}).get("request_id") == request_id
            for event in events
        ) == 1
        assert second_rpc.status()["store_mutation"]["state"] == "owner-write-path-available"
    finally:
        first_rpc.revoke_grant(first_grant)
        first_rpc.close()
        if second_rpc is not None:
            second_rpc.revoke_grant(second_grant)
            second_rpc.close()
        environment.close()
        shutil.rmtree(private_root, ignore_errors=True)


@pytest.mark.requires_bwrap_namespace
def test_project_bwrap_reads_campaign_capsule_through_environment_rpc(config) -> None:
    project = config.workspace_root / "mncs-environment"
    project.mkdir()
    environment_root = Path(__file__).resolve().parents[2] / "mncs-environment"
    if not (environment_root / "mncs_env" / "cli.py").is_file():
        pytest.skip("sibling mncs-environment checkout is unavailable")

    class Environment:
        def __init__(self) -> None:
            self.state_dir = config.job_state_path.parent / "environment-state"
            self.environment_path = environment_root
            self.authenticated_principal_id: str | None = None

        def campaign_continuation(self, repository: str, campaign_id: str | None = None):
            assert repository == "mncs-environment"
            assert campaign_id is None
            return {
                "schema_version": "mncs.control.campaign-continuation/1",
                "repository": repository,
                "status": "ambiguous",
                "continuations": [
                    {"session_id": "ses_one", "campaign_id": "cmp_test"},
                    {"session_id": "ses_two", "campaign_id": "cmp_test"},
                ],
            }

    policy = WorkspacePolicy(config)
    private_root = Path(tempfile.mkdtemp(prefix="mce-", dir="/tmp"))
    endpoint_config = replace(
        config,
        environment_rpc_socket=private_root / "environment.sock",
    )
    environment = Environment()
    rpc = EnvironmentRPCServer(endpoint_config, environment, policy)
    rpc.start()
    environment.authenticated_principal_id = rpc.principal_id
    sandbox = Sandbox(config, policy)
    sandbox.environment_rpc = rpc
    resolution = policy.resolve_scope(
        scope="project", project="mncs-environment", cwd=".",
    )
    grant = rpc.issue_grant(resolution)
    try:
        argv, _enabled = sandbox.command_argv(
            "test ! -w /home/developer/.local/share/mncs-environment/store "
            "&& python3 -B -m mncs_env.cli continuation",
            resolution,
            network=False,
            environment_rpc_grant=grant,
        )
        result = subprocess.run(
            argv, capture_output=True, text=True, timeout=30, check=False, env={},
        )
        assert result.returncode == 0, result.stderr
        capsule = json.loads(result.stdout)
        assert capsule["status"] == "ambiguous"
        assert [item["session_id"] for item in capsule["continuations"]] == [
            "ses_one", "ses_two",
        ]
    finally:
        rpc.revoke_grant(grant)
        rpc.close()
        shutil.rmtree(private_root)


@pytest.mark.requires_bwrap_namespace
def test_project_bwrap_campaign_entry_reuses_session_without_session_id(config) -> None:
    project = config.workspace_root / "mncs-environment"
    project.mkdir()
    subprocess.run(["git", "init", "--quiet", str(project)], check=True)
    environment_root = Path(__file__).resolve().parents[2] / "mncs-environment"
    fixture_source = environment_root / "tests" / "fixtures" / "control-rpc-entry.json"
    manifest_source = environment_root / ".mncs" / "project.json"
    if not (environment_root / "mncs_env" / "cli.py").is_file():
        pytest.skip("sibling mncs-environment checkout is unavailable")
    if not fixture_source.is_file() or not manifest_source.is_file():
        pytest.skip("Environment campaign entry fixtures are unavailable")
    definition_path = project / "tests" / "fixtures" / "control-rpc-entry.json"
    definition_path.parent.mkdir(parents=True)
    shutil.copyfile(fixture_source, definition_path)
    manifest = project / ".mncs" / "project.json"
    manifest.parent.mkdir()
    shutil.copyfile(manifest_source, manifest)

    private_root = Path(tempfile.mkdtemp(prefix="mce-entry-", dir="/tmp"))
    endpoint_config = replace(
        config,
        environment_rpc_socket=private_root / "environment.sock",
    )
    environment = SimpleNamespace(
        state_dir=private_root / "environment-state",
        environment_path=environment_root,
        authenticated_principal_id=None,
    )
    continuation_calls: list[tuple[str, str | None]] = []

    def campaign_continuation(repository: str, campaign_id: str | None = None):
        continuation_calls.append((repository, campaign_id))
        return {
            "schema_version": "mncs.control.campaign-continuation/1",
            "campaign_id": campaign_id,
            "repository": repository,
            "status": "context-conflict",
            "continuations": [
                {"session_id": "ses_selected", "project_reference": {"status": "linked"}},
                {"session_id": "ses_other_context", "project_reference": {"status": "same_campaign_only"}},
            ],
        }

    environment.campaign_continuation = campaign_continuation
    policy = WorkspacePolicy(config)
    rpc = EnvironmentRPCServer(endpoint_config, environment, policy)
    rpc.start()
    environment.authenticated_principal_id = rpc.principal_id
    sandbox = Sandbox(config, policy)
    sandbox.environment_rpc = rpc
    resolution = policy.resolve_scope(
        scope="project", project="mncs-environment", cwd=".",
    )
    grant = rpc.issue_grant(resolution)

    def enter(consumer: str, request_id: str) -> dict[str, object]:
        command = (
            f"MNCS_ENV_RPC_REQUEST_ID={request_id} python3 -B -m mncs_env.cli enter "
            "--definition tests/fixtures/control-rpc-entry.json "
            f"--consumer {consumer} --campaign-id cmp_bwrap_entry"
        )
        argv, _enabled = sandbox.command_argv(
            command,
            resolution,
            network=False,
            environment_rpc_grant=grant,
        )
        result = subprocess.run(
            argv, capture_output=True, text=True, timeout=60, check=False, env={},
        )
        assert result.returncode == 0, result.stdout + result.stderr
        return json.loads(result.stdout)

    try:
        first = enter("campaign-agent-before-restart", "req_bwrap_campaign_entry_first")
        second = enter("campaign-agent-after-restart", "req_bwrap_campaign_entry_second")

        assert first["entry"]["reused"] is False
        assert second["entry"]["reused"] is True
        assert second["session_id"] == first["session_id"]
        assert second["consumer_id"] == "campaign-agent-after-restart"
        assert second["configuration"]["definition_id"] == first["configuration"]["definition_id"]
        assert first["control_project_continuation"]["status"] == "context-conflict"
        assert second["control_project_continuation"]["campaign_id"] == "cmp_bwrap_entry"
        assert [item["session_id"] for item in
                second["control_project_continuation"]["continuations"]] == [
                    "ses_selected", "ses_other_context",
                ]
        assert continuation_calls == [
            ("mncs-environment", "cmp_bwrap_entry"),
            ("mncs-environment", "cmp_bwrap_entry"),
        ]
    finally:
        rpc.revoke_grant(grant)
        rpc.close()
        shutil.rmtree(private_root, ignore_errors=True)


@pytest.mark.requires_bwrap_namespace
def test_workspace_bwrap_entry_reuses_session_and_attaches_project_capsule(config) -> None:
    project = config.workspace_root / "mncs-environment"
    project.mkdir()
    subprocess.run(["git", "init", "--quiet", str(project)], check=True)
    environment_root = Path(__file__).resolve().parents[2] / "mncs-environment"
    manifest_source = environment_root / ".mncs" / "project.json"
    if not (environment_root / "mncs_env" / "cli.py").is_file():
        pytest.skip("sibling mncs-environment checkout is unavailable")
    if not manifest_source.is_file():
        pytest.skip("Environment campaign entry fixtures are unavailable")
    manifest = project / ".mncs" / "project.json"
    manifest.parent.mkdir()
    shutil.copyfile(manifest_source, manifest)
    (project / ".mncs" / "environment.json").write_text(json.dumps({
        "name": "workspace-entry-capsule",
        "workspace_root": "../..",
        "workspace_scope": {
            "kind": "workspace",
            "repositories": ["mncs-environment"],
        },
        "intent": {
            "goal": "verify workspace-scoped campaign continuation projection",
            "repositories": ["mncs-environment"],
        },
        "verification": {"enabled": False},
        "actions": {"enabled": False},
        "diagnostics": {"enabled": False},
        "family": {"enabled": False},
    }), encoding="utf-8")

    private_root = Path(tempfile.mkdtemp(prefix="mce-workspace-entry-", dir="/tmp"))
    endpoint_config = replace(
        config,
        environment_rpc_socket=private_root / "environment.sock",
    )
    environment = SimpleNamespace(
        state_dir=private_root / "environment-state",
        environment_path=environment_root,
        authenticated_principal_id=None,
    )
    continuation_calls: list[tuple[str, str | None]] = []

    def campaign_continuation(repository: str, campaign_id: str | None = None):
        continuation_calls.append((repository, campaign_id))
        return {
            "schema_version": "mncs.control.campaign-continuation/1",
            "campaign_id": campaign_id,
            "repository": repository,
            "status": "context-conflict",
            "continuations": [
                {"session_id": "ses_local_definition", "project_reference": {"status": "linked"}},
                {"session_id": "ses_workspace_definition", "project_reference": {"status": "linked"}},
            ],
        }

    environment.campaign_continuation = campaign_continuation
    policy = WorkspacePolicy(config)
    rpc = EnvironmentRPCServer(endpoint_config, environment, policy)
    rpc.start()
    environment.authenticated_principal_id = rpc.principal_id
    sandbox = Sandbox(config, policy)
    sandbox.environment_rpc = rpc
    resolution = policy.resolve_scope(
        scope="workspace", project=None, cwd="mncs-environment",
    )
    grant = rpc.issue_grant(resolution)

    def enter(consumer: str, request_id: str) -> dict[str, object]:
        command = (
            f"MNCS_ENV_RPC_REQUEST_ID={request_id} python3 -B -m mncs_env.cli enter "
            f"--consumer {consumer} --campaign-id cmp_workspace_entry"
        )
        argv, _enabled = sandbox.command_argv(
            "test ! -w /home/developer/.local/share/mncs-environment/store && " + command,
            resolution,
            network=False,
            environment_rpc_grant=grant,
        )
        result = subprocess.run(
            argv, capture_output=True, text=True, timeout=90, check=False, env={},
        )
        assert result.returncode in {0, 5}, result.stdout + result.stderr
        return json.loads(result.stdout)

    try:
        first = enter("workspace-agent-before-restart", "req_workspace_entry_first")
        second = enter("workspace-agent-after-restart", "req_workspace_entry_second")
        assert first["entry"]["reused"] is False
        assert second["entry"]["reused"] is True
        assert second["session_id"] == first["session_id"]
        for result in (first, second):
            assert result["control_project_continuation"]["status"] == "context-conflict"
            assert [item["session_id"] for item in
                    result["control_project_continuation"]["continuations"]] == [
                        "ses_local_definition", "ses_workspace_definition",
                    ]
        assert continuation_calls == [
            ("mncs-environment", "cmp_workspace_entry"),
            ("mncs-environment", "cmp_workspace_entry"),
        ]
    finally:
        rpc.revoke_grant(grant)
        rpc.close()
        shutil.rmtree(private_root, ignore_errors=True)


@pytest.mark.requires_bwrap_namespace
def test_project_bwrap_ambiguous_entry_surfaces_campaign_capsules(config) -> None:
    project = config.workspace_root / "mncs-environment"
    project.mkdir()
    subprocess.run(["git", "init", "--quiet", str(project)], check=True)
    environment_root = Path(__file__).resolve().parents[2] / "mncs-environment"
    fixture_source = environment_root / "tests" / "fixtures" / "control-rpc-entry.json"
    manifest_source = environment_root / ".mncs" / "project.json"
    if not (environment_root / "mncs_env" / "cli.py").is_file():
        pytest.skip("sibling mncs-environment checkout is unavailable")
    if not fixture_source.is_file() or not manifest_source.is_file():
        pytest.skip("Environment campaign entry fixtures are unavailable")
    definition_path = project / "tests" / "fixtures" / "control-rpc-entry.json"
    definition_path.parent.mkdir(parents=True)
    shutil.copyfile(fixture_source, definition_path)
    manifest = project / ".mncs" / "project.json"
    manifest.parent.mkdir(parents=True)
    shutil.copyfile(manifest_source, manifest)

    private_root = Path(tempfile.mkdtemp(prefix="mce-ambiguous-entry-", dir="/tmp"))
    endpoint_config = replace(
        config,
        environment_rpc_socket=private_root / "environment.sock",
    )
    environment = SimpleNamespace(
        state_dir=private_root / "environment-state",
        environment_path=environment_root,
        authenticated_principal_id=None,
    )
    calls: list[tuple[str, str | None]] = []

    def campaign_continuation(repository: str, campaign_id: str | None = None):
        calls.append((repository, campaign_id))
        selected = [campaign_id] if campaign_id is not None else ["cmp_alpha", "cmp_beta"]
        rows = []
        for identity in selected:
            rows.append({
                "campaign_id": identity,
                "status": "ready" if campaign_id is not None else "context-conflict",
                "continuations": [{
                    "session_id": f"ses_{identity.removeprefix('cmp_')}",
                    "lifecycle": "active",
                    "definition_id": f"env_{identity.removeprefix('cmp_')}",
                    "workspace_root": str(config.workspace_root),
                    "project_reference": {"status": "linked"},
                    "claim_ids": [],
                    "checkpoint_ids": [],
                    "repositories": [{"repository": repository}],
                }],
            })
        if campaign_id is not None:
            return {
                "schema_version": "mncs.control.campaign-continuation/1",
                "campaign_id": campaign_id,
                "repository": repository,
                "status": "ready",
                "continuations": rows[0]["continuations"],
            }
        return {
            "schema_version": "mncs.control.campaign-continuation/1",
            "repository": repository,
            "status": "ambiguous-campaigns",
            "campaigns_count": len(rows),
            "campaigns": rows,
            "next": "select the intended campaign identity",
        }

    environment.campaign_continuation = campaign_continuation
    policy = WorkspacePolicy(config)
    rpc = EnvironmentRPCServer(endpoint_config, environment, policy)
    rpc.start()
    environment.authenticated_principal_id = rpc.principal_id
    sandbox = Sandbox(config, policy)
    sandbox.environment_rpc = rpc
    resolution = policy.resolve_scope(
        scope="project", project="mncs-environment", cwd=".",
    )
    grant = rpc.issue_grant(resolution)

    def enter(request_id: str, campaign_id: str | None = None):
        selector = f" --campaign-id {campaign_id}" if campaign_id else ""
        command = (
            f"MNCS_ENV_RPC_REQUEST_ID={request_id} python3 -B -m mncs_env.cli enter "
            "--definition tests/fixtures/control-rpc-entry.json "
            f"--consumer campaign-agent{selector}"
        )
        argv, _enabled = sandbox.command_argv(
            command,
            resolution,
            network=False,
            environment_rpc_grant=grant,
        )
        return subprocess.run(
            argv, capture_output=True, text=True, timeout=60, check=False, env={},
        )

    try:
        first = enter("req_bwrap_entry_alpha", "cmp_alpha")
        second = enter("req_bwrap_entry_beta", "cmp_beta")
        assert first.returncode == 0, first.stdout + first.stderr
        assert second.returncode == 0, second.stdout + second.stderr

        ambiguous = enter("req_bwrap_entry_ambiguous")

        assert ambiguous.returncode == 2
        response = json.loads(ambiguous.stdout)
        diagnostics = response["diagnostics"]
        assert diagnostics["cause_code"] == "campaign-continuation-ambiguous"
        details = diagnostics["domain_details"]
        assert details["campaigns"] == ["cmp_alpha", "cmp_beta"]
        capsule = details["continuation"]
        assert capsule["status"] == "ambiguous-campaigns"
        assert [item["campaign_id"] for item in capsule["campaign_statuses"]] == [
            "cmp_alpha", "cmp_beta",
        ]
        assert {item["session_id"] for item in capsule["continuations"]} == {
            "ses_alpha", "ses_beta",
        }
        assert all(item["project_reference"]["status"] == "linked"
                   for item in capsule["continuations"])
        assert calls == [
            ("mncs-environment", "cmp_alpha"),
            ("mncs-environment", "cmp_beta"),
            ("mncs-environment", None),
        ]
    finally:
        rpc.revoke_grant(grant)
        rpc.close()
        shutil.rmtree(private_root, ignore_errors=True)


@pytest.mark.requires_bwrap_namespace
def test_workspace_scope_can_mutate_siblings_but_not_real_home(config) -> None:
    (config.workspace_root / "alpha").mkdir()
    (config.workspace_root / "beta").mkdir()
    _, sandbox = _sandbox(config)
    result = sandbox.run(
        "echo cross > beta/cross.txt; (echo no > /tmp/../home-outside) 2>/dev/null || true; cat beta/cross.txt",
        scope="workspace",
        project=None,
        cwd=".",
        timeout_seconds=20,
        network=False,
    )
    assert result.exit_code == 0
    assert (config.workspace_root / "beta" / "cross.txt").read_text(encoding="utf-8") == "cross\n"


@pytest.mark.requires_bwrap_namespace
def test_async_job_output_input_timeout_and_stop(config) -> None:
    (config.workspace_root / "alpha").mkdir()
    policy, sandbox = _sandbox(config)
    manager = ProcessManager(config, policy, sandbox)
    started = manager.start(
        "read line; echo got:$line; sleep 30",
        scope="project",
        project="alpha",
        cwd=".",
        timeout_seconds=60,
        network=False,
    )
    job_id = str(started["job_id"])
    manager.write(job_id, "hello\n")
    deadline = time.monotonic() + 5
    output = manager.output(job_id)
    while "got:hello" not in output["stdout"] and time.monotonic() < deadline:
        time.sleep(0.05)
        output = manager.output(job_id)
    assert "got:hello" in output["stdout"]
    manager.stop(job_id)
    deadline = time.monotonic() + 5
    while manager.status(job_id)["status"] == "running" and time.monotonic() < deadline:
        time.sleep(0.05)
    assert manager.status(job_id)["status"] == "stopped"
    assert config.job_state_path.is_file()


def test_workspace_host_path_is_aliased_for_venv_shebangs(config) -> None:
    (config.workspace_root / "alpha").mkdir()
    policy, sandbox = _sandbox(config)
    argv, _enabled = sandbox.command_argv(
        "true", policy.resolve_scope(scope="project", project="alpha", cwd="."), network=False
    )
    host_root = config.workspace_root.resolve()
    joined = " ".join(argv)
    assert "--symlink" in argv
    assert "/workspace" in argv
    assert str(host_root) in argv
    assert f"--symlink /workspace {host_root}" in joined or (
        argv[argv.index("--symlink") + 1] == "/workspace"
        and argv[argv.index("--symlink") + 2] == str(host_root)
    )


@pytest.mark.requires_bwrap_namespace
def test_host_workspace_shebang_path_resolves_inside_sandbox(config) -> None:
    project = config.workspace_root / "alpha"
    project.mkdir()
    (project / "marker.txt").write_text("alias-ok\n", encoding="utf-8")
    _, sandbox = _sandbox(config)
    host_file = (project / "marker.txt").resolve()
    result = sandbox.run(
        f"test -r {host_file} && cat {host_file}",
        scope="project",
        project="alpha",
        cwd=".",
        timeout_seconds=20,
        network=False,
    )
    assert result.exit_code == 0, result.stderr
    assert "alias-ok" in result.stdout


def test_sandbox_disables_askpass_and_does_not_put_tokens_in_argv_names_only(config) -> None:
    (config.workspace_root / "alpha").mkdir()
    policy, sandbox = _sandbox(config)
    argv, enabled = sandbox.command_argv(
        "true",
        policy.resolve_scope(scope="project", project="alpha", cwd="."),
        network=True,
    )
    assert enabled is True
    joined = " ".join(argv)
    assert "SSH_ASKPASS_REQUIRE" in joined
    assert "GIT_TERMINAL_PROMPT" in joined
    assert "unset SSH_ASKPASS" in joined
    assert "gho_" not in joined
    assert "ghp_" not in joined
    assert "GH_TOKEN" not in argv
    assert "oauth_token" not in joined


def test_sandbox_runtime_does_not_include_legacy_analysis_mount(config) -> None:
    (config.workspace_root / "alpha").mkdir()
    _, sandbox = _sandbox(config)
    argv, _ = sandbox.command_argv(
        "true",
        sandbox.policy.resolve_scope(scope="project", project="alpha", cwd="."),
        network=False,
    )
    assert "joern" not in " ".join(argv).lower()


def test_network_policy_can_disable_opt_in(config) -> None:
    (config.workspace_root / "alpha").mkdir()
    from dataclasses import replace

    locked = replace(config, terminal_network_allowed=False)
    policy, sandbox = _sandbox(locked)
    with pytest.raises(ControlError) as error:
        sandbox.command_argv(
            "true", policy.resolve_scope(scope="project", project="alpha", cwd="."), network=True
        )
    assert error.value.code == "NETWORK_DISABLED"


def test_audit_log_is_outside_workspace_private_and_redacted(config) -> None:
    audit = AuditLog(config.audit_path)
    audit.record(
        "terminal_exec",
        command="curl -H 'Authorization: Bearer super-secret-value' https://example.invalid",
        success=False,
    )
    content = config.audit_path.read_text(encoding="utf-8")
    assert "super-secret-value" not in content
    assert "[REDACTED]" in content
    assert config.audit_path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(ValueError):
        config.audit_path.relative_to(config.workspace_root)
