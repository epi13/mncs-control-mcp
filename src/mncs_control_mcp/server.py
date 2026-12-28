from __future__ import annotations

import argparse
import atexit
import json
import logging
import os
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import __version__
from .actions import ActionRegistry, ActionSpec
from .adapters import IntegrationBundle
from .audit import AuditLog
from .config import ControlConfig, load_config
from .control_plane import ControlPlaneService
from .deployment import repository_revision
from .effect_admission import (
    MUTATING_TOOL_EFFECTS,
    STRUCTURED_RPC_PROTOCOL,
    EffectAdmissionGate,
    PrincipalRegistry,
    relations_provider_status,
)
from .environment_rpc import EnvironmentRPCServer
from .environment_sessions import EnvironmentService
from .errors import ControlError
from .experiments import ExperimentManager
from .filesystem import FileService
from .git_adapter import GitService
from .journal_context import JournalContextService
from .manifest import tool_surface_manifest
from .processes import ProcessManager
from .replication import ReplicationManager
from .sandbox import Sandbox
from .security import redact_text
from .storage import StorageService
from .tooling import ProjectService, ToolInventory
from .workspace import WorkspacePolicy

LOGGER = logging.getLogger("mncs_control_mcp")


def _logging() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")


def _register_actions() -> ActionRegistry:
    registry = ActionRegistry()
    for name, executable, description in (
        ("test.pytest", "python", "run pytest inside the developer sandbox"),
        ("test.cargo", "cargo", "run cargo test inside the developer sandbox"),
        ("model.ollama_list", "ollama", "list local Ollama models"),
        ("system.nvidia_smi", "nvidia-smi", "read local NVIDIA diagnostics"),
    ):
        registry.register(ActionSpec(name, executable, description))
    return registry


def _bounded_response(value: object, maximum: int) -> object:
    encoded = json.dumps(value, ensure_ascii=False, default=str)
    if len(encoded.encode("utf-8")) <= maximum:
        return value
    return {
        "error": "RESPONSE_LIMIT_EXCEEDED",
        "message": "MCP response exceeds the configured limit",
        "output_truncated": True,
    }


def build_server(config: ControlConfig | None = None) -> Any:
    try:
        from mcp.server.fastmcp import FastMCP
        from mcp.types import ToolAnnotations
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("MCP support requires the 'mcp' dependency") from exc

    selected = config or load_config()
    policy = WorkspacePolicy(selected)
    sandbox = Sandbox(selected, policy)
    audit = AuditLog(selected.audit_path)
    actions = _register_actions()
    integrations = IntegrationBundle(selected, actions, policy, sandbox)
    files = FileService(selected, policy)
    storage = StorageService(policy)
    git = GitService(selected, policy, sandbox)
    processes = ProcessManager(selected, policy, sandbox)
    experiments = ExperimentManager(selected)
    replications = ReplicationManager(
        selected,
        fabric=integrations.fabric,
        forge=integrations.forge,
        commons=integrations.commons,
    )
    journal_context = JournalContextService(selected, policy, git, experiments, integrations, audit, processes)
    projects = ProjectService(selected, policy, sandbox, git)
    inventory = ToolInventory(selected)
    environment_sessions = EnvironmentService(selected)
    environment_rpc = EnvironmentRPCServer(
        selected, environment_sessions, policy, process_manager=processes,
        audit_log=audit, owns_environment_service=True, git_service=git,
    )
    shutdown_lock = threading.Lock()

    def _shutdown_server() -> None:
        with shutdown_lock:
            atexit.unregister(_shutdown_server)
            atexit.unregister(processes.cleanup)
            resume_timer = getattr(experiments, "_resume_timer", None)
            if resume_timer is not None:
                resume_timer.cancel()
            try:
                processes.cleanup()
            finally:
                try:
                    environment_rpc.close()
                finally:
                    environment_sessions.close()

    try:
        environment_rpc.start()
    except BaseException:
        _shutdown_server()
        raise
    environment_sessions.authenticated_principal_id = environment_rpc.principal_id
    principal_registry = PrincipalRegistry(environment_rpc.principal_id)
    effect_admission = EffectAdmissionGate(
        registry=principal_registry,
        workspace_root=policy.root,
        environment_rpc=environment_rpc,
    )
    environment_rpc.attach_effect_admission(principal_registry, effect_admission)
    sandbox.environment_rpc = environment_rpc
    atexit.register(_shutdown_server)
    control_plane = ControlPlaneService(
        selected, policy, sandbox, projects, git, integrations.tests, integrations, processes, journal_context
    )
    source_repository = Path(__file__).resolve().parents[2]
    runtime_revision = repository_revision(source_repository)

    server = FastMCP(
        selected.name,
        instructions=(
            "Protected Fedora developer workspace rooted at the configured Projects directory. "
            "Prefer structured file and Git tools; terminal_exec is the general sandboxed escape "
            "hatch. Project scope is the default. Workspace scope and network access are explicit "
            "high-impact capabilities. Personal home and credential files are not mounted. "
            "For authorized Environment lifecycle operations, use the typed `mncs_env.cli` "
            "entry point inside the selected project; Control forwards only its allowlisted "
            "operations through authenticated Environment RPC. `system_status` reports this "
            "server's registrations and cannot observe a Codex client's captured tool list."
        ),
    )

    def annotation(
        *, read_only: bool, destructive: bool = False, idempotent: bool = False, open_world: bool = False
    ) -> Any:
        return ToolAnnotations(
            readOnlyHint=read_only,
            destructiveHint=destructive,
            idempotentHint=idempotent,
            openWorldHint=open_world,
        )

    def invoke(
        name: str,
        function: Callable[..., object],
        *args: object,
        audit_metadata: dict[str, object] | None = None,
        **kwargs: object,
    ) -> object:
        started = time.monotonic()
        LOGGER.info("MCP call received tool=%s", name)
        admission_details: dict[str, object] = {}
        try:
            if name in MUTATING_TOOL_EFFECTS:
                receipt = effect_admission.admit(
                    name,
                    args_metadata=audit_metadata,
                    call_kwargs=kwargs,
                    call_args=args,
                )
                admission_details = {
                    "admission_id": receipt.admission_id,
                    "principal_id": receipt.principal_id,
                    "delegated_from": receipt.delegated_from,
                    "effect_action": receipt.action,
                    "effect_resource": receipt.resource,
                    "admission_digest": receipt.evidence_digest,
                }
            result = function(*args, **kwargs)
            bounded = _bounded_response(result, selected.max_response_bytes)
            details = dict(audit_metadata or {})
            details.update(admission_details)
            if isinstance(result, dict):
                for key in ("exit_code", "job_id", "scope", "project", "cwd", "network", "timed_out"):
                    if key in result:
                        details[key] = result[key]
                # Keep only machine-readable Git outcome facts. Raw Git output
                # can contain remote URLs, paths, or commit messages and stays
                # in the bounded tool response rather than the durable audit.
                outcome_fields = {
                    "git_merge": ("source_branch", "target_branch", "commit"),
                    "git_push": ("remote", "branch", "force"),
                }.get(name, ())
                for key in outcome_fields:
                    if key in result:
                        details[key] = result[key]
            audit.record(name, success=True, duration_seconds=round(time.monotonic() - started, 3), **details)
            LOGGER.info("MCP call completed tool=%s success=true duration=%.3f", name, time.monotonic() - started)
            return bounded
        except ControlError as exc:
            details = dict(audit_metadata or {})
            details.update(admission_details)
            if name == "git_merge" and isinstance(exc.details, dict):
                # Capture bounded evidence about a rejected merge attempt,
                # including whether Git restored the original clean tree.
                for key in ("source_branch", "target_branch", "merge_aborted", "working_tree_clean", "exit_code", "head"):
                    if key in exc.details:
                        details[key] = exc.details[key]
            audit.record(
                name,
                success=False,
                error=exc.code,
                duration_seconds=round(time.monotonic() - started, 3),
                **details,
            )
            LOGGER.info("MCP call completed tool=%s success=false code=%s", name, exc.code)
            return exc.as_dict()
        except Exception as exc:
            err_details = dict(audit_metadata or {})
            err_details.update(admission_details)
            audit.record(
                name,
                success=False,
                error="INTEGRATION_FAILURE",
                duration_seconds=round(time.monotonic() - started, 3),
                **err_details,
            )
            LOGGER.exception("MCP call failed tool=%s", name)
            return {"error": "INTEGRATION_FAILURE", "message": redact_text(str(exc))}

    def _sync_commons_work_state(payload: dict[str, object], fabric_work_id: str) -> None:
        """Project observed Fabric state into the inert Commons lineage.

        Commons remains record-only: failures here are returned as diagnostics by
        the caller and never authorize, retry, or redirect execution.
        """
        state_raw = str(payload.get("state") or payload.get("status") or "").lower()
        mapped = {
            "submitted": "accepted",
            "accepted": "accepted",
            "queued": "queued",
            "running": "running",
            "completed": "completed",
            "failed": "failed",
            "timed_out": "failed",
            "cancelled": "cancelled",
            "canceled": "cancelled",
        }.get(state_raw)
        if mapped is None:
            return
        commons_work_id = "work:" + fabric_work_id.removeprefix("sha256:")
        try:
            current = integrations.commons.work_status(commons_work_id)
            current_record = current.get("current")
            details = current_record.get("details") if isinstance(current_record, dict) else None
            if not isinstance(details, dict) or details.get("state") == mapped:
                return
            digest = current.get("currentDigest")
            if not isinstance(digest, str):
                return
            integrations.commons.transition_work(
                commons_work_id,
                {
                    "state": mapped,
                    "actor": {"type": "service", "id": selected.fabric_consumer_identity},
                    "expectedPreviousDigest": digest,
                    "fabricJobId": fabric_work_id,
                },
            )
        except Exception:
            LOGGER.warning("could not project Fabric state into Commons", exc_info=True)

    ro = annotation(read_only=True, idempotent=True)
    mutate = annotation(read_only=False)
    destructive = annotation(read_only=False, destructive=True)
    network_mutate = annotation(read_only=False, open_world=True)

    @server.tool(name="workspace_info", description="Describe the protected workspace and active sandbox policy.", annotations=ro, structured_output=True)
    def workspace_info() -> dict[str, object]:
        return invoke("workspace_info", projects.workspace_info)  # type: ignore[return-value]

    @server.tool(name="workspace_storage_inventory", description="Measure workspace disk use, Btrfs allocation and device counters, and classify common generated-data roots without changing files.", annotations=ro, structured_output=True)
    def workspace_storage_inventory() -> dict[str, object]:
        return invoke("workspace_storage_inventory", storage.inventory)  # type: ignore[return-value]

    @server.tool(name="workspace_storage_plan", description="Plan safe reclamation of recognized Cargo outputs; unknown, dirty, active, or multi-worktree data is preserved.", annotations=ro, structured_output=True)
    def workspace_storage_plan() -> dict[str, object]:
        return invoke("workspace_storage_plan", storage.plan)  # type: ignore[return-value]

    @server.tool(name="workspace_storage_reclaim", description="Remove only Cargo outputs from a fresh storage plan after explicit confirmation.", annotations=destructive, structured_output=True)
    def workspace_storage_reclaim(plan_id: str, confirm: bool = False) -> dict[str, object]:
        return invoke(
            "workspace_storage_reclaim",
            storage.reclaim,
            plan_id,
            confirm=confirm,
            audit_metadata={"plan_id": plan_id, "confirmed": confirm},
        )  # type: ignore[return-value]

    project_service = projects

    @server.tool(name="list_projects", description="Dynamically discover immediate workspace projects and build/Git metadata without running working-tree status unless requested.", annotations=ro, structured_output=True)
    def list_projects(
        limit: int = 500,
        include_status: bool = False,
        include_worktrees: bool = False,
        projects: list[str] | None = None,
    ) -> dict[str, object]:
        return invoke(
            "list_projects",
            project_service.list_projects,
            limit=limit,
            include_status=include_status,
            include_worktrees=include_worktrees,
            projects=projects,
        )  # type: ignore[return-value]

    @server.tool(name="project_info", description="Inspect one dynamically discovered workspace project.", annotations=ro, structured_output=True)
    def project_info(project: str) -> dict[str, object]:
        return invoke("project_info", projects.info, project)  # type: ignore[return-value]

    @server.tool(name="project_review", description="Aggregate bounded project, Git, test, documentation, and integration context for agent planning.", annotations=ro, structured_output=True)
    def project_review(project: str, depth: str = "standard") -> dict[str, object]:
        return invoke("project_review", control_plane.review, project, depth=depth, audit_metadata={"project": project, "depth": depth})  # type: ignore[return-value]

    @server.tool(name="project_create", description="Create an empty, Python, Rust, or Node project inside the workspace.", annotations=mutate, structured_output=True)
    def project_create(name: str, kind: str = "empty", git_init: bool = False) -> dict[str, object]:
        return invoke("project_create", projects.create, name, kind=kind, git_init=git_init, audit_metadata={"project": name})  # type: ignore[return-value]

    @server.tool(name="file_stat", description="Stat a workspace-relative path without following escapes.", annotations=ro, structured_output=True)
    def file_stat(path: str) -> dict[str, object]:
        return invoke("file_stat", files.stat, path)  # type: ignore[return-value]

    @server.tool(name="file_list", description="List a bounded workspace directory.", annotations=ro, structured_output=True)
    def file_list(path: str = ".", limit: int | None = None) -> dict[str, object]:
        return invoke("file_list", files.list, path, limit=limit)  # type: ignore[return-value]

    @server.tool(name="file_tree", description="Return a bounded recursive workspace tree without following symlinks.", annotations=ro, structured_output=True)
    def file_tree(path: str = ".", depth: int = 3, limit: int | None = None) -> dict[str, object]:
        return invoke("file_tree", files.tree, path, depth=depth, limit=limit)  # type: ignore[return-value]

    @server.tool(name="file_read", description="Read bounded UTF-8 text or base64 binary content from a workspace file.", annotations=ro, structured_output=True)
    def file_read(path: str, offset: int = 0, limit: int | None = None) -> dict[str, object]:
        return invoke("file_read", files.read, path, offset=offset, limit=limit)  # type: ignore[return-value]

    @server.tool(name="file_write", description="Write UTF-8 or base64 content to a workspace-relative regular file.", annotations=mutate, structured_output=True)
    def file_write(path: str, content: str, encoding: str = "utf-8", overwrite: bool = True, create_parents: bool = False) -> dict[str, object]:
        return invoke("file_write", files.write, path, content, encoding=encoding, overwrite=overwrite, create_parents=create_parents, audit_metadata={"path": path})  # type: ignore[return-value]

    @server.tool(name="file_patch", description="Validate and apply a unified Git-style patch to workspace files.", annotations=mutate, structured_output=True)
    def file_patch(patch: str) -> dict[str, object]:
        return invoke("file_patch", files.patch, patch, audit_metadata={"patch_bytes": len(patch.encode())})  # type: ignore[return-value]

    @server.tool(name="file_mkdir", description="Create a workspace directory.", annotations=mutate, structured_output=True)
    def file_mkdir(path: str, parents: bool = False, exist_ok: bool = False) -> dict[str, object]:
        return invoke("file_mkdir", files.mkdir, path, parents=parents, exist_ok=exist_ok, audit_metadata={"path": path})  # type: ignore[return-value]

    @server.tool(name="file_move", description="Move a workspace file or directory without crossing the workspace boundary.", annotations=destructive, structured_output=True)
    def file_move(source: str, destination: str, overwrite: bool = False) -> dict[str, object]:
        return invoke("file_move", files.move, source, destination, overwrite=overwrite, audit_metadata={"source": source, "destination": destination})  # type: ignore[return-value]

    @server.tool(name="file_copy", description="Copy a regular workspace file or directory; symbolic links are refused.", annotations=mutate, structured_output=True)
    def file_copy(source: str, destination: str, overwrite: bool = False) -> dict[str, object]:
        return invoke("file_copy", files.copy, source, destination, overwrite=overwrite, audit_metadata={"source": source, "destination": destination})  # type: ignore[return-value]

    @server.tool(name="file_delete", description="Delete a workspace path; the workspace root is always protected.", annotations=destructive, structured_output=True)
    def file_delete(path: str, recursive: bool = False) -> dict[str, object]:
        return invoke("file_delete", files.delete, path, recursive=recursive, audit_metadata={"path": path, "recursive": recursive})  # type: ignore[return-value]

    @server.tool(name="file_glob", description="Find bounded workspace paths by a relative glob.", annotations=ro, structured_output=True)
    def file_glob(pattern: str, limit: int | None = None) -> dict[str, object]:
        return invoke("file_glob", files.glob, pattern, limit=limit)  # type: ignore[return-value]

    @server.tool(name="file_search", description="Search bounded UTF-8 workspace files with literal or regular-expression matching.", annotations=ro, structured_output=True)
    def file_search(query: str, path: str = ".", glob: str = "*", regex: bool = False, case_sensitive: bool = True, limit: int | None = None) -> dict[str, object]:
        return invoke("file_search", files.search, query, path=path, glob=glob, regex=regex, case_sensitive=case_sensitive, limit=limit)  # type: ignore[return-value]

    @server.tool(name="terminal_exec", description="Run Bash inside the real Fedora workspace sandbox. Project scope is default; workspace scope and network are explicit. For Environment lifecycle work, use the typed mncs_env.cli entry point; Control forwards its allowlisted operations through authenticated RPC to canonical Store.", annotations=annotation(read_only=False, destructive=True, open_world=True), structured_output=True)
    def terminal_exec(command: str, cwd: str = ".", scope: str = "project", project: str | None = None, timeout: float | None = None, network: bool | None = None, environment: dict[str, str] | None = None) -> dict[str, object]:
        return invoke("terminal_exec", lambda: sandbox.run(command, scope=scope, project=project, cwd=cwd, timeout_seconds=timeout, network=network, environment=environment).as_dict(), audit_metadata={"command": command, "cwd": cwd, "scope": scope, "project": project, "network": network})  # type: ignore[return-value]

    @server.tool(name="terminal_start", description="Start a tracked asynchronous command in the Fedora workspace sandbox.", annotations=annotation(read_only=False, destructive=True, open_world=True), structured_output=True)
    def terminal_start(command: str, cwd: str = ".", execution_scope: str = "project", project: str | None = None, timeout: float | None = None, network: bool | None = None, environment: dict[str, str] | None = None) -> dict[str, object]:
        return invoke("terminal_start", processes.start, command, scope=execution_scope, project=project, cwd=cwd, timeout_seconds=timeout, network=network, environment=environment, audit_metadata={"command": command, "cwd": cwd, "scope": execution_scope, "project": project, "network": network})  # type: ignore[return-value]

    @server.tool(name="terminal_status", description="Inspect a terminal job owned by this server.", annotations=ro, structured_output=True)
    def terminal_status(job_id: str) -> dict[str, object]:
        return invoke("terminal_status", processes.status, job_id)  # type: ignore[return-value]

    @server.tool(name="terminal_output", description="Read incremental bounded stdout/stderr from an owned terminal job.", annotations=ro, structured_output=True)
    def terminal_output(job_id: str, stdout_offset: int = 0, stderr_offset: int = 0) -> dict[str, object]:
        return invoke("terminal_output", processes.output, job_id, stdout_offset=stdout_offset, stderr_offset=stderr_offset)  # type: ignore[return-value]

    @server.tool(name="terminal_write", description="Write bounded UTF-8 input to an owned running terminal job.", annotations=mutate, structured_output=True)
    def terminal_write(job_id: str, data: str, close: bool = False) -> dict[str, object]:
        return invoke("terminal_write", processes.write, job_id, data, close=close, audit_metadata={"job_id": job_id, "bytes": len(data.encode())})  # type: ignore[return-value]

    @server.tool(name="terminal_stop", description="Terminate an owned terminal job and its process group.", annotations=destructive, structured_output=True)
    def terminal_stop(job_id: str, force: bool = False) -> dict[str, object]:
        return invoke("terminal_stop", processes.stop, job_id, force=force, audit_metadata={"job_id": job_id, "force": force})  # type: ignore[return-value]

    @server.tool(name="control_jobs", description="List terminal jobs and completed upstream Fabric, Forge, or Harness execution records.", annotations=ro, structured_output=True)
    def control_jobs() -> dict[str, object]:
        return invoke("control_jobs", processes.list)  # type: ignore[return-value]

    @server.tool(name="terminal_jobs", description="List terminal jobs owned by this server.", annotations=ro, structured_output=True)
    def terminal_jobs() -> dict[str, object]:
        return invoke("terminal_jobs", processes.list)  # type: ignore[return-value]

    @server.tool(name="git_status", description="Inspect structured status for any Git repository inside the workspace.", annotations=ro, structured_output=True)
    def git_status(repository: str) -> dict[str, object]:
        return invoke("git_status", git.status, repository)  # type: ignore[return-value]

    @server.tool(name="git_worktree_list", description="List a repository's linked worktrees and their observed revisions.", annotations=ro, structured_output=True)
    def git_worktree_list(repository: str) -> dict[str, object]:
        return invoke("git_worktree_list", git.worktree_list, repository)  # type: ignore[return-value]

    @server.tool(name="git_worktree_add", description="Create a new managed worktree for a short local branch name; do not prefix the branch with refs/heads/. start_point may be an explicit ref.", annotations=mutate, structured_output=True)
    def git_worktree_add(
        repository: str,
        branch: str,
        name: str | None = None,
        start_point: str | None = None,
    ) -> dict[str, object]:
        return invoke(
            "git_worktree_add",
            git.worktree_add,
            repository,
            branch,
            name,
            start_point,
            audit_metadata={
                "repository": repository,
                "branch": branch,
                "start_point": start_point,
            },
        )  # type: ignore[return-value]

    @server.tool(name="git_worktree_prepare", description="Select or create a clean worktree. branch must be a short branch name, while source_ref may be an authoritative ref such as origin/main.", annotations=mutate, structured_output=True)
    def git_worktree_prepare(
        repository: str,
        name: str,
        branch: str,
        source_ref: str = "origin/main",
    ) -> dict[str, object]:
        return invoke(
            "git_worktree_prepare",
            git.worktree_prepare,
            repository,
            name=name,
            branch=branch,
            source_ref=source_ref,
            audit_metadata={
                "repository": repository,
                "name": name,
                "branch": branch,
                "source_ref": source_ref,
            },
        )  # type: ignore[return-value]

    @server.tool(name="git_diff", description="Inspect bounded working-tree or staged diffs.", annotations=ro, structured_output=True)
    def git_diff(repository: str, staged: bool = False, path: str | None = None, context_lines: int = 3) -> dict[str, object]:
        return invoke("git_diff", git.diff, repository, staged=staged, path=path, context_lines=context_lines)  # type: ignore[return-value]

    @server.tool(name="git_log", description="Inspect structured Git commit history.", annotations=ro, structured_output=True)
    def git_log(repository: str, limit: int = 20, revision: str = "HEAD") -> dict[str, object]:
        return invoke("git_log", git.log, repository, limit=limit, revision=revision)  # type: ignore[return-value]

    @server.tool(name="git_show", description="Show one bounded Git revision.", annotations=ro, structured_output=True)
    def git_show(repository: str, revision: str = "HEAD", stat_only: bool = False) -> dict[str, object]:
        return invoke("git_show", git.show, repository, revision, stat_only=stat_only)  # type: ignore[return-value]

    @server.tool(name="git_branches", description="List local and remote Git branches.", annotations=ro, structured_output=True)
    def git_branches(repository: str, all_branches: bool = True) -> dict[str, object]:
        return invoke("git_branches", git.branches, repository, all_branches=all_branches)  # type: ignore[return-value]

    @server.tool(name="git_create_branch", description="Create a non-forced Git branch from a short branch name such as campaign/fix; do not prefix branch names with refs/heads/.", annotations=mutate, structured_output=True)
    def git_create_branch(repository: str, branch: str, checkout: bool = True) -> dict[str, object]:
        return invoke("git_create_branch", git.create_branch, repository, branch, checkout=checkout, audit_metadata={"repository": repository, "branch": branch})  # type: ignore[return-value]

    @server.tool(name="git_checkout", description="Switch to an existing Git branch using its short name; refuses to overwrite conflicting work. Do not prefix branch names with refs/heads/.", annotations=mutate, structured_output=True)
    def git_checkout(repository: str, branch: str) -> dict[str, object]:
        return invoke("git_checkout", git.checkout, repository, branch, audit_metadata={"repository": repository, "branch": branch})  # type: ignore[return-value]

    @server.tool(name="git_merge", description="Merge one local branch (use its short name, not refs/heads/...) into the checked out branch. Requires a clean worktree and aborts merge conflicts; never resets or force-updates.", annotations=mutate, structured_output=True)
    def git_merge(repository: str, source_branch: str) -> dict[str, object]:
        project = selected.repositories.get(repository, repository).split("/", 1)[0]
        return invoke("git_merge", git.merge, repository, source_branch, audit_metadata={"repository": repository, "project": project, "source_branch": source_branch})  # type: ignore[return-value]

    @server.tool(name="git_add", description="Stage validated repository-relative paths.", annotations=mutate, structured_output=True)
    def git_add(repository: str, paths: list[str]) -> dict[str, object]:
        return invoke("git_add", git.add, repository, paths, audit_metadata={"repository": repository, "paths": paths})  # type: ignore[return-value]

    @server.tool(name="git_commit", description="Create a normal Git commit; hooks run inside the workspace sandbox.", annotations=mutate, structured_output=True)
    def git_commit(repository: str, message: str, allow_empty: bool = False) -> dict[str, object]:
        return invoke("git_commit", git.commit, repository, message, allow_empty=allow_empty, audit_metadata={"repository": repository})  # type: ignore[return-value]

    @server.tool(name="git_fetch", description="Fetch from a configured remote using sandboxed network access and optional SSH agent forwarding.", annotations=annotation(read_only=False, idempotent=True, open_world=True), structured_output=True)
    def git_fetch(repository: str, remote: str = "origin", prune: bool = False) -> dict[str, object]:
        return invoke("git_fetch", git.fetch, repository, remote, prune=prune, audit_metadata={"repository": repository, "remote": remote, "network": True})  # type: ignore[return-value]

    @server.tool(name="git_pull", description="Fetch and integrate a remote branch without forced reset; branch, when supplied, must be a short branch name, not refs/heads/....", annotations=network_mutate, structured_output=True)
    def git_pull(repository: str, remote: str = "origin", branch: str | None = None, rebase: bool = False) -> dict[str, object]:
        return invoke("git_pull", git.pull, repository, remote, branch, rebase=rebase, audit_metadata={"repository": repository, "remote": remote, "network": True})  # type: ignore[return-value]

    @server.tool(name="git_push", description="Push normally through the sandbox and SSH agent; branch must be a short name such as main, not refs/heads/main. Force push is not exposed.", annotations=network_mutate, structured_output=True)
    def git_push(repository: str, remote: str = "origin", branch: str | None = None, set_upstream: bool = False) -> dict[str, object]:
        project = selected.repositories.get(repository, repository).split("/", 1)[0]
        return invoke("git_push", git.push, repository, remote, branch, set_upstream=set_upstream, audit_metadata={"repository": repository, "project": project, "remote": remote, "branch": branch, "network": True})  # type: ignore[return-value]

    @server.tool(name="git_clone", description="Clone a repository into a new workspace-relative destination.", annotations=network_mutate, structured_output=True)
    def git_clone(url: str, destination: str, branch: str | None = None, depth: int | None = None) -> dict[str, object]:
        return invoke("git_clone", git.clone, url, destination, branch=branch, depth=depth, audit_metadata={"destination": destination, "network": True})  # type: ignore[return-value]

    @server.tool(name="git_remotes", description="List configured Git remotes.", annotations=ro, structured_output=True)
    def git_remotes(repository: str) -> dict[str, object]:
        return invoke("git_remotes", git.remotes, repository)  # type: ignore[return-value]

    @server.tool(name="git_restore", description="Restore selected paths without exposing hard reset.", annotations=destructive, structured_output=True)
    def git_restore(repository: str, paths: list[str], staged: bool = False) -> dict[str, object]:
        return invoke("git_restore", git.restore, repository, paths, staged=staged, audit_metadata={"repository": repository, "paths": paths})  # type: ignore[return-value]

    @server.tool(name="git_stash", description="Stash tracked changes and optionally untracked files.", annotations=destructive, structured_output=True)
    def git_stash(repository: str, message: str | None = None, include_untracked: bool = False) -> dict[str, object]:
        return invoke("git_stash", git.stash, repository, message, include_untracked=include_untracked, audit_metadata={"repository": repository})  # type: ignore[return-value]

    @server.tool(name="tool_inventory", description="Detect safe paths and versions for installed developer tools without exposing environment secrets.", annotations=ro, structured_output=True)
    def tool_inventory() -> dict[str, object]:
        return invoke("tool_inventory", inventory.inventory)  # type: ignore[return-value]

    @server.tool(name="control_capabilities", description="Report the structured capabilities, limits, security boundaries, and upstream ownership of this control plane.", annotations=ro, structured_output=True)
    def control_capabilities() -> dict[str, object]:
        return invoke("control_capabilities", control_plane.capabilities)  # type: ignore[return-value]

    @server.tool(name="developer_readiness", description="Observe whether the protected environment can carry a development task through analysis, GitHub, and Forge without granting those capabilities.", annotations=ro, structured_output=True)
    def developer_readiness(repository: str | None = None) -> dict[str, object]:
        return invoke("developer_readiness", control_plane.developer_readiness, repository, audit_metadata={"repository": repository})  # type: ignore[return-value]

    @server.tool(name="journal_context_status", description="Report bounded MNCS local evidence classes available to the Atlas journal editor; this is readiness only and never writes project memory.", annotations=ro, structured_output=True)
    def journal_context_status() -> dict[str, object]:
        return invoke("journal_context_status", journal_context.status)  # type: ignore[return-value]

    @server.tool(name="journal_context_collect", description="Collect an immutable, bounded, provenance-rich local MNCS evidence bundle for an explicit journal interval. Evidence is untrusted developmental data; Atlas owns journal semantics.", annotations=mutate, structured_output=True)
    def journal_context_collect(start: str, end: str, projects: list[str] | None = None, include_local_git: bool = True, include_uncommitted: bool = True, include_experiments: bool = True, include_commons: bool = True, include_control_activity: bool = True, include_fabric_refs: bool = True, include_forge_refs: bool = True, editor_hints: list[str] | None = None, page_size: int = 50) -> dict[str, object]:
        return invoke(
            "journal_context_collect",
            journal_context.collect,
            start=start,
            end=end,
            projects=projects,
            include_local_git=include_local_git,
            include_uncommitted=include_uncommitted,
            include_experiments=include_experiments,
            include_commons=include_commons,
            include_control_activity=include_control_activity,
            include_fabric_refs=include_fabric_refs,
            include_forge_refs=include_forge_refs,
            editor_hints=editor_hints,
            page_size=page_size,
            audit_metadata={"projects": projects},
        )  # type: ignore[return-value]

    @server.tool(name="journal_context_get", description="Retrieve a bounded page from an immutable local journal context bundle by stable bundle ID and cursor.", annotations=ro, structured_output=True)
    def journal_context_get(bundle_id: str, cursor: int = 0, page_size: int = 50) -> dict[str, object]:
        return invoke("journal_context_get", journal_context.get, bundle_id, cursor=cursor, page_size=page_size)  # type: ignore[return-value]

    @server.tool(name="experiment_readiness", description="Inspect whether the MNCS experiment stack may start experiments. Observation only; does not repair, refresh, or publish.", annotations=ro, structured_output=True)
    def experiment_readiness(profile: str = "base-inference") -> dict[str, object]:
        return invoke("experiment_readiness", control_plane.experiment_readiness, profile, audit_metadata={"profile": profile})  # type: ignore[return-value]

    @server.tool(name="specialist_route_shadow", description="Evaluate an external MNEL routing proposal in shadow mode. The existing policy decision remains authoritative; no tool is authorized or executed by this operation.", annotations=annotation(read_only=False, destructive=True), structured_output=True)
    def specialist_route_shadow(
        artifact: dict[str, object],
        request_features: list[int],
        catalog: list[dict[str, object]],
        existing_decision: dict[str, object] | None = None,
        provider_command: list[str] | None = None,
        timeout_seconds: float = 5.0,
    ) -> dict[str, object]:
        return invoke(
            "specialist_route_shadow",
            control_plane.specialist_route_shadow,
            artifact,
            request_features,
            catalog,
            existing_decision=existing_decision,
            provider_command=provider_command,
            timeout_seconds=timeout_seconds,
        )  # type: ignore[return-value]

    @server.tool(name="experiment_start", description="Start a durable multi-turn experiment. Control persists coordinator state; Harness resolves exact model pins; Fabric owns detached execution. The MCP client may disconnect after acceptance.", annotations=network_mutate, structured_output=True)
    def experiment_start(spec: dict[str, object]) -> dict[str, object]:
        def start() -> dict[str, object]:
            readiness = control_plane.experiment_readiness("sustained-experiment")
            status = readiness.get("profile_status") or readiness.get("status")
            if status != "READY":
                required = set(readiness.get("required_layers") or [])
                blockers = [
                    name
                    for name, layer in (readiness.get("layers") or {}).items()
                    if name in required and isinstance(layer, dict) and layer.get("status") != "READY"
                ]
                raise ControlError(
                    "EXPERIMENT_NOT_READY",
                    "sustained-experiment readiness is "
                    f"{status}; blockers={','.join(blockers) or 'unknown'}",
                )
            return experiments.start(spec)

        return invoke(
            "experiment_start",
            start,
            audit_metadata={"profile": "sustained-experiment"},
        )  # type: ignore[return-value]

    @server.tool(name="experiment_status", description="Inspect one durable experiment and its current Fabric-backed turn without executing work.", annotations=ro, structured_output=True)
    def experiment_status(experiment_id: str) -> dict[str, object]:
        return invoke("experiment_status", experiments.status, experiment_id)  # type: ignore[return-value]

    @server.tool(name="experiment_result", description="Read retained outputs, failures, and Fabric evidence for one durable experiment.", annotations=ro, structured_output=True)
    def experiment_result(experiment_id: str) -> dict[str, object]:
        return invoke("experiment_result", experiments.result, experiment_id)  # type: ignore[return-value]

    @server.tool(name="experiment_list", description="List bounded durable experiment state retained by Control.", annotations=ro, structured_output=True)
    def experiment_list() -> dict[str, object]:
        return invoke("experiment_list", experiments.list)  # type: ignore[return-value]

    @server.tool(name="experiment_stop", description="Stop a durable experiment coordinator from starting more turns. Already-detached Fabric work remains Fabric-owned and may complete independently.", annotations=destructive, structured_output=True)
    def experiment_stop(experiment_id: str) -> dict[str, object]:
        return invoke("experiment_stop", experiments.stop, experiment_id)  # type: ignore[return-value]

    @server.tool(name="experiment_attach_reference", description="Attach one exact producer-owned identity to a durable Concept Experiment without copying or reinterpreting its payload.", annotations=mutate, structured_output=True)
    def experiment_attach_reference(experiment_id: str, relation: str, reference: dict[str, object]) -> dict[str, object]:
        return invoke("experiment_attach_reference", experiments.attach_reference, experiment_id, relation, reference)  # type: ignore[return-value]

    @server.tool(name="experiment_publish", description="Idempotently publish or synchronize a terminal Concept Experiment revision through the separate Commons operator boundary.", annotations=network_mutate, structured_output=True)
    def experiment_publish(experiment_id: str) -> dict[str, object]:
        return invoke("experiment_publish", experiments.publish, experiment_id)  # type: ignore[return-value]

    @server.tool(name="experiment_rerun", description="Create a new frozen durable experiment with explicit rerun/predecessor lineage to an existing experiment.", annotations=network_mutate, structured_output=True)
    def experiment_rerun(experiment_id: str) -> dict[str, object]:
        return invoke("experiment_rerun", experiments.rerun, experiment_id)  # type: ignore[return-value]

    @server.tool(name="experiment_graph", description="Inspect the Commons Family Record graph for one durable Concept Experiment.", annotations=ro, structured_output=True)
    def experiment_graph(experiment_id: str) -> dict[str, object]:
        return invoke("experiment_graph", integrations.commons.experiment, experiment_id)  # type: ignore[return-value]

    @server.tool(name="experiment_replicate", description="Replicate one already-frozen Concept Experiment realization on one exactly requested Fabric worker without recompiling. Control verifies the frozen identities through the MNCS language CLI, executes the exact bundle via Fabric's no-fallback exact-target boundary, records baseline/replication comparison evidence in Forge, and publishes a Replication Family Record to Commons. Identity mismatches fail closed.", annotations=network_mutate, structured_output=True)
    def experiment_replicate(spec: dict[str, object]) -> dict[str, object]:
        return invoke(
            "experiment_replicate",
            replications.start,
            spec,
            audit_metadata={"profile": "frozen-experiment-replication"},
        )  # type: ignore[return-value]

    @server.tool(name="replication_status", description="Inspect one durable replication: its verified language identities, Fabric execution attempt evidence, Forge comparison reference, and Commons Family Record publication. Safe to call after reconnecting; the coordinator persists state on disk.", annotations=ro, structured_output=True)
    def replication_status(replication_id: str) -> dict[str, object]:
        return invoke("replication_status", replications.status, replication_id)  # type: ignore[return-value]

    @server.tool(name="replication_list", description="List durable replication attempts with their coordination outcomes.", annotations=ro, structured_output=True)
    def replication_list() -> dict[str, object]:
        return invoke("replication_list", replications.list)  # type: ignore[return-value]

    @server.tool(name="forge_candidate_status", description="Inspect whether the current Forge candidate still matches the working tree.", annotations=ro, structured_output=True)
    def forge_candidate_status(repository: str) -> dict[str, object]:
        return invoke("forge_candidate_status", integrations.forge.candidate_status, repository, audit_metadata={"repository": repository})  # type: ignore[return-value]

    @server.tool(name="forge_candidate_refresh", description="Rebind the active Forge candidate to current content and keep prior evidence attached to the previous identity.", annotations=mutate, structured_output=True)
    def forge_candidate_refresh(repository: str, hypothesis: str = "working-tree content changed after the previous candidate binding", changed_files: list[str] | None = None) -> dict[str, object]:
        return invoke("forge_candidate_refresh", integrations.forge.refresh_candidate, repository, hypothesis=hypothesis, changed_files=changed_files, audit_metadata={"repository": repository})  # type: ignore[return-value]

    @server.tool(name="env_status", description="Report whether the sibling mncs-environment checkout is available, with session schema and Store versions.", annotations=ro, structured_output=True)
    def env_status() -> dict[str, object]:
        def view() -> dict[str, object]:
            return {
                **environment_sessions.status(),
                "persistence_transport": environment_rpc.status(),
            }
        return invoke("env_status", view)  # type: ignore[return-value]

    @server.tool(
        name="env_enter",
        description=(
            "Resolve an environment definition and enter or continue its durable "
            "campaign. An explicit campaign_id selects durable identity; an "
            "authenticated task_identity binds a stable task selector and keeps "
            "ambiguous campaigns explicit."
        ),
        annotations=mutate,
        structured_output=True,
    )
    def env_enter(
        definition: dict[str, object],
        consumer: str,
        workspace: str | None = None,
        consumer_kind: str = "agent",
        campaign_id: str | None = None,
        task_identity: str | None = None,
    ) -> dict[str, object]:
        return invoke(
            "env_enter",
            environment_sessions.enter,
            definition,
            consumer,
            workspace=workspace,
            consumer_kind=consumer_kind,
            campaign_id=campaign_id,
            task_identity=task_identity,
            audit_metadata={
                "consumer": consumer,
                "campaign_id": campaign_id,
                "task_identity_present": task_identity is not None,
            },
        )  # type: ignore[return-value]

    @server.tool(
        name="env_campaign_task_bind",
        description=(
            "Bind a stable task identity to one explicitly named, authenticated "
            "Environment campaign session linked to the selected project. This "
            "publishes a lookup index only and does not transfer claims or grant "
            "session authority."
        ),
        annotations=mutate,
        structured_output=True,
    )
    def env_campaign_task_bind(
        repository: str,
        campaign_id: str,
        session_id: str,
        task_identity: str,
    ) -> dict[str, object]:
        return invoke(
            "env_campaign_task_bind",
            environment_sessions.bind_task_identity,
            repository,
            campaign_id,
            session_id,
            task_identity,
            audit_metadata={
                "repository": repository,
                "campaign_id": campaign_id,
                "session_id": session_id,
                "task_identity_present": bool(task_identity),
            },
        )  # type: ignore[return-value]

    @server.tool(name="env_campaign_continuation", description="Discover authenticated campaign continuations for one project, or select an exact authenticated session, campaign, or previously bound task identity. Selectors preserve project and principal checks and never adopt work.", annotations=ro, structured_output=True)
    def env_campaign_continuation(
        repository: str,
        campaign_id: str | None = None,
        task_identity: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, object]:
        return invoke(
            "env_campaign_continuation",
            environment_sessions.campaign_continuation,
            repository,
            campaign_id,
            task_identity,
            **({"session_id": session_id} if session_id is not None else {}),
            audit_metadata={
                "campaign_id": campaign_id,
                "task_identity_present": task_identity is not None,
                "session_id_present": session_id is not None,
                "repository": repository,
            },
        )  # type: ignore[return-value]

    @server.tool(name="env_inspect", description="Read-only inspection of one environment session: lifecycle, authority, rights, claims, bindings, recent events.", annotations=ro, structured_output=True)
    def env_inspect(session_id: str) -> dict[str, object]:
        return invoke("env_inspect", environment_sessions.inspect, session_id, audit_metadata={"session_id": session_id})  # type: ignore[return-value]

    @server.tool(name="env_projection_evidence", description="Read retained Environment projection evidence for one authenticated session. This reads the latest immutable evidence and history; it does not run a projection pass.", annotations=ro, structured_output=True)
    def env_projection_evidence(session_id: str) -> dict[str, object]:
        return invoke(
            "env_projection_evidence",
            environment_sessions.projection_evidence,
            session_id,
            audit_metadata={"session_id": session_id},
        )  # type: ignore[return-value]

    @server.tool(name="env_resume", description="Resume participation in one environment session without changing its lifecycle state.", annotations=mutate, structured_output=True)
    def env_resume(session_id: str) -> dict[str, object]:
        return invoke("env_resume", environment_sessions.resume, session_id, audit_metadata={"session_id": session_id})  # type: ignore[return-value]

    @server.tool(name="env_claim_acquire", description="Claim the session's selected worktree. A same-operator orphan is recovered automatically only after Control proves its execution stopped.", annotations=mutate, structured_output=True)
    def env_claim_acquire(session_id: str, repository: str, reason: str = "", basis: str = "explicit-claim", ttl_hours: int = 24) -> dict[str, object]:
        return invoke("env_claim_acquire", environment_rpc.acquire_claim, session_id, repository, reason=reason, basis=basis, ttl_hours=ttl_hours, audit_metadata={"session_id": session_id, "repository": repository})  # type: ignore[return-value]

    @server.tool(name="env_claim_release", description="Release a workspace repository claim held by a session.", annotations=mutate, structured_output=True)
    def env_claim_release(session_id: str, repository: str, reason: str = "") -> dict[str, object]:
        return invoke("env_claim_release", environment_sessions.release_claim, session_id, repository, reason=reason, audit_metadata={"session_id": session_id, "repository": repository})  # type: ignore[return-value]

    @server.tool(name="env_claims", description="List all workspace claim records known to the environment state.", annotations=ro, structured_output=True)
    def env_claims() -> dict[str, object]:
        return invoke("env_claims", environment_sessions.list_claims)  # type: ignore[return-value]

    @server.tool(name="system_status", description="Inspect Fedora host resources, sandbox, MCP jobs, and MNCS subsystem availability.", annotations=ro, structured_output=True)
    def system_status() -> dict[str, object]:
        def view() -> dict[str, object]:
            fabric = integrations.fabric.status()
            source_revision = repository_revision(source_repository)
            manager = getattr(server, "_tool_manager", None)
            registered = getattr(manager, "_tools", {})
            tool_names = registered.keys() if isinstance(registered, dict) else ()
            tool_surface = tool_surface_manifest(tool_names)
            restart_required = (
                runtime_revision is not None
                and source_revision is not None
                and runtime_revision != source_revision
            )
            return {
                **integrations.system.status(),
                "sandbox": {"backend": sandbox.backend, "available": sandbox.available, "required": selected.require_real_sandbox},
                "workspace": projects.workspace_info(),
                "jobs": processes.list(),
                "local_harness": integrations.harness.status(),
                "commons": integrations.commons.status(),
                "fabric": fabric,
                "forge": integrations.forge.status(),
                "environment_persistence": environment_rpc.status(),
                "effect_admission": {
                    "rights_provider": relations_provider_status(),
                    "mediated_mutating_tools": len(MUTATING_TOOL_EFFECTS),
                    "unmediated_mutating_tools": sum(
                        1
                        for tname, tool_obj in (registered.items() if isinstance(registered, dict) else ())
                        if (
                            getattr(tool_obj, "annotations", None) is None
                            or not bool(getattr(tool_obj.annotations, "readOnlyHint", False))
                        )
                        and tname not in MUTATING_TOOL_EFFECTS
                    ),
                    "operator_principal_id": environment_rpc.principal_id,
                    "default_client_principal_id": principal_registry.default_client_principal.principal_id,
                    "active_principal_id": principal_registry.active_principal_id(),
                    "structured_rpc_protocol": STRUCTURED_RPC_PROTOCOL,
                },
                "server": {
                    "name": selected.name,
                    "version": __version__,
                    "transport": "stdio",
                    "fabric_client_version": fabric.get("client_fabric_version"),
                    "fabric_mode": selected.fabric_mode,
                    "fabric_consumer_identity": selected.fabric_consumer_identity,
                    "runtime_revision": runtime_revision,
                    "source_revision": source_revision,
                    "restart_required": restart_required,
                    "restart_guidance": (
                        (
                            "The running process was imported from an older commit than the "
                            "checked-out source, so newly installed tools are absent from this "
                            "tool surface. Restart is an operator action, not an MCP operation: "
                            "run: systemctl --user restart mncs-control-tunnel.service"
                        )
                        if restart_required
                        else ""
                    ),
                    "tunnel_profile": os.environ.get("MNCS_CONTROL_TUNNEL_PROFILE"),
                    "organization_context_configured": bool(
                        os.environ.get("CONTROL_PLANE_ORGANIZATION_ID")
                    ),
                    "tool_surface": tool_surface,
                },
            }

        return invoke(
            "system_status",
            view,
        )  # type: ignore[return-value]

    @server.tool(name="audit_summary", description="Show bounded aggregate control activity from the private audit log without exposing raw commands or secrets.", annotations=ro, structured_output=True)
    def audit_summary(limit: int = 50) -> dict[str, object]:
        return invoke("audit_summary", audit.summary, limit=limit)  # type: ignore[return-value]

    @server.tool(name="list_repositories", description="List configured MNCS aliases; aliases specialize but do not authorize general workspace access.", annotations=ro, structured_output=True)
    def list_repositories() -> dict[str, object]:
        return invoke("list_repositories", lambda: {"workspace_root": str(policy.root), "repositories": [{"alias": key, "path": value, "exists": (policy.root / value).is_dir()} for key, value in sorted(selected.repositories.items())]})  # type: ignore[return-value]

    @server.tool(name="repo_status", description="Backward-compatible Git status for one configured MNCS alias.", annotations=ro, structured_output=True)
    def repo_status(repository: str) -> dict[str, object]:
        def status_alias() -> dict[str, object]:
            if repository not in selected.repositories:
                raise ControlError("UNAUTHORIZED_REPOSITORY", f"repository alias is unknown: {repository}")
            return git.status(selected.repositories[repository])

        return invoke("repo_status", status_alias)  # type: ignore[return-value]

    @server.tool(name="commons_status", description="Inspect the controller-local Commons service through the Harness-owned MCP boundary.", annotations=ro, structured_output=True)
    def commons_status() -> dict[str, object]:
        return invoke("commons_status", integrations.commons.status)  # type: ignore[return-value]

    @server.tool(name="commons_work", description="List bounded durable Commons work records as untrusted inert data.", annotations=ro, structured_output=True)
    def commons_work(limit: int = 100) -> dict[str, object]:
        return invoke("commons_work", integrations.commons.work, limit)  # type: ignore[return-value]

    @server.tool(name="commons_work_status", description="Read one durable Commons work record and its append-only history as untrusted inert data.", annotations=ro, structured_output=True)
    def commons_work_status(work_id: str) -> dict[str, object]:
        return invoke("commons_work_status", integrations.commons.work_status, work_id)  # type: ignore[return-value]

    @server.tool(name="commons_opportunities", description="List legacy open Commons work opportunities as untrusted inert data.", annotations=ro, structured_output=True)
    def commons_opportunities(limit: int = 100) -> dict[str, object]:
        return invoke("commons_opportunities", integrations.commons.opportunities, limit)  # type: ignore[return-value]

    @server.tool(name="commons_query", description="Run a bounded read-only Commons query through the Harness-owned MCP boundary.", annotations=ro, structured_output=True)
    def commons_query(kind: str | None = None, state: str | None = None, subject: str | None = None, related: str | None = None, limit: int = 100, open_work: bool = False) -> dict[str, object]:
        return invoke("commons_query", integrations.commons.query, kind=kind, state=state, subject=subject, related=related, limit=limit, open_work=open_work)  # type: ignore[return-value]

    @server.tool(name="commons_get", description="Get one Commons record by digest as untrusted inert data.", annotations=ro, structured_output=True)
    def commons_get(digest: str) -> dict[str, object]:
        return invoke("commons_get", integrations.commons.get, digest)  # type: ignore[return-value]

    @server.tool(name="commons_conversation", description="Project a bounded Commons conversation graph rooted at one digest.", annotations=ro, structured_output=True)
    def commons_conversation(digest: str) -> dict[str, object]:
        return invoke("commons_conversation", integrations.commons.conversation, digest)  # type: ignore[return-value]

    @server.tool(name="commons_evidence", description="Trace bounded Commons evidence lineage rooted at one digest.", annotations=ro, structured_output=True)
    def commons_evidence(digest: str) -> dict[str, object]:
        return invoke("commons_evidence", integrations.commons.evidence, digest)  # type: ignore[return-value]

    @server.tool(name="commons_sync", description="Read a bounded ordered Commons ledger slice after an optional store-local cursor.", annotations=ro, structured_output=True)
    def commons_sync(cursor: dict[str, object] | None = None, limit: int = 1000) -> dict[str, object]:
        return invoke("commons_sync", integrations.commons.sync, cursor, limit)  # type: ignore[return-value]

    @server.tool(name="fabric_status", description="Inspect Fabric workers through FabricClient's public API.", annotations=ro, structured_output=True)
    def fabric_status() -> dict[str, object]:
        return invoke("fabric_status", integrations.fabric.status)  # type: ignore[return-value]

    @server.tool(name="model_status", description="Report local Ollama and Fabric model observations.", annotations=ro, structured_output=True)
    def model_status() -> dict[str, object]:
        return invoke("model_status", integrations.models.status)  # type: ignore[return-value]

    @server.tool(name="test_discover", description="Detect a bounded test workflow for a workspace project without executing it.", annotations=ro, structured_output=True)
    def test_discover(project: str) -> dict[str, object]:
        return invoke("test_discover", integrations.tests.discover, project, audit_metadata={"project": project})  # type: ignore[return-value]

    @server.tool(name="test_run", description="Run a detected pytest, Cargo, Node, Go, or CTest workflow inside the project sandbox.", annotations=mutate, structured_output=True)
    def test_run(project: str, test_suite: str = "repository", component: str | None = None, timeout: float | None = None) -> dict[str, object]:
        return invoke("test_run", integrations.tests.run, project, test_suite, component, timeout, audit_metadata={"project": project})  # type: ignore[return-value]

    @server.tool(name="project_check", description="Run a bounded quick, standard, or full project verification profile using detected tooling.", annotations=mutate, structured_output=True)
    def project_check(project: str, profile: str = "standard", timeout: float | None = None) -> dict[str, object]:
        return invoke("project_check", integrations.tests.check, project, profile, timeout, audit_metadata={"project": project, "profile": profile})  # type: ignore[return-value]

    @server.tool(name="run_mncs_evaluation", description="Invoke a configured Forge development workflow through Forge's public operation registry.", annotations=mutate, structured_output=True)
    def run_mncs_evaluation(repository: str, case_study: str, model: str | None = None, evaluation_profile: str | None = None) -> dict[str, object]:
        return invoke("run_mncs_evaluation", integrations.forge.evaluate, repository, case_study, model, evaluation_profile, audit_metadata={"project": repository})  # type: ignore[return-value]

    @server.tool(name="dispatch_fabric_job", description="Build validated Fabric plans/manifests/bundles and dispatch bounded pytest, Python, or cargo-test work through FabricClient.", annotations=network_mutate, structured_output=True)
    def dispatch_fabric_job(task_type: str, project: str, model: str | None = None, node: str | None = None, parameters: dict[str, object] | None = None, wait: bool = True) -> dict[str, object]:
        def dispatch() -> dict[str, object]:
            def operation() -> dict[str, object]:
                return integrations.fabric.dispatch(task_type, project, model, node, parameters)
            if not wait:
                if selected.fabric_mode == "service":
                    result = integrations.fabric.dispatch(
                        task_type,
                        project,
                        model,
                        node,
                        parameters,
                        detached=True,
                    )
                    commons_lifecycle: dict[str, object] | None = None
                    accepted_payload = result.get("accepted")
                    if isinstance(accepted_payload, dict) and isinstance(
                        accepted_payload.get("work_id"), str
                    ):
                        fabric_work_id = str(accepted_payload["work_id"])
                        commons_work_id = "work:" + fabric_work_id.removeprefix("sha256:")
                        try:
                            submitted = integrations.commons.submit_work(
                                {
                                    "workId": commons_work_id,
                                    "submittingConsumer": {
                                        "type": "service",
                                        "id": selected.fabric_consumer_identity,
                                    },
                                    "project": {"id": project},
                                    "repository": project,
                                    "task": f"MNCS Control detached {task_type} workload",
                                    "constraints": [
                                        "record is inert and untrusted; execution authority remains external",
                                    ],
                                    "fabricJobId": fabric_work_id,
                                    "workerId": node,
                                    "modelId": model,
                                }
                            )
                            commons_lifecycle = {"submitted": submitted}
                            if submitted.get("currentDigest"):
                                commons_lifecycle["accepted"] = integrations.commons.transition_work(
                                    commons_work_id,
                                    {
                                        "state": "accepted",
                                        "actor": {
                                            "type": "service",
                                            "id": selected.fabric_consumer_identity,
                                        },
                                        "expectedPreviousDigest": submitted["currentDigest"],
                                        "fabricJobId": fabric_work_id,
                                        "workerId": node,
                                        "modelId": model,
                                    },
                                )
                        except Exception as exc:
                            # Fabric remains the execution authority; expose the
                            # durable-record failure explicitly instead of hiding it.
                            commons_lifecycle = {
                                "error": type(exc).__name__ + ": " + str(exc),
                                "contentTrust": "UNTRUSTED",
                                "executionAuthority": "none",
                            }
                    result["control_job"] = processes.record_external(
                        "fabric_" + task_type,
                        project=project,
                        node=node,
                        model=model,
                        result_summary={
                            "status": result.get("status"),
                            "fabric_work_id": (
                                result.get("accepted", {}).get("work_id")
                                if isinstance(result.get("accepted"), dict)
                                else None
                            ),
                        },
                    )
                    if commons_lifecycle is not None:
                        result["commons_lifecycle"] = commons_lifecycle
                    return result
                return {"status": "running", "control_job": processes.submit_external(
                    "fabric_" + task_type,
                    operation,
                    project=project,
                    node=node,
                    model=model,
                    timeout_seconds=(
                        float(parameters["timeout_seconds"])
                        if isinstance(parameters, dict) and parameters.get("timeout_seconds") is not None
                        else None
                    ),
                )}
            result = operation()
            result["control_job"] = processes.record_external(
                "fabric_" + task_type,
                project=project,
                node=node,
                model=model,
                result_summary={"status": result.get("status"), "task_type": task_type, "node": node},
            )
            return result

        return invoke("dispatch_fabric_job", dispatch, audit_metadata={"project": project, "task_type": task_type, "node": node})  # type: ignore[return-value]

    @server.tool(name="fabric_work_status", description="Read one detached persistent Fabric workload state.", annotations=ro, structured_output=True)
    def fabric_work_status(work_id: str, sync_commons: bool = False) -> dict[str, object]:
        def read() -> dict[str, object]:
            payload = dict(integrations.fabric.work_status(work_id))
            if sync_commons:
                effect_admission.admit(
                    "commons_work_transition",
                    args_metadata={"work_id": work_id},
                    call_kwargs={"work_id": work_id},
                )
                _sync_commons_work_state(payload, work_id)
            return payload

        return invoke("fabric_work_status", read)  # type: ignore[return-value]

    @server.tool(name="fabric_work_result", description="Read one detached persistent Fabric workload result.", annotations=ro, structured_output=True)
    def fabric_work_result(work_id: str, sync_commons: bool = False) -> dict[str, object]:
        def read() -> dict[str, object]:
            payload = dict(integrations.fabric.work_result(work_id))
            if sync_commons:
                effect_admission.admit(
                    "commons_work_transition",
                    args_metadata={"work_id": work_id},
                    call_kwargs={"work_id": work_id},
                )
                _sync_commons_work_state(payload, work_id)
            return payload

        return invoke("fabric_work_result", read)  # type: ignore[return-value]

    @server.tool(name="fabric_work_list", description="List detached persistent Fabric workloads.", annotations=ro, structured_output=True)
    def fabric_work_list(limit: int = 100) -> dict[str, object]:
        return invoke("fabric_work_list", integrations.fabric.work_list, limit)  # type: ignore[return-value]

    @server.tool(name="fabric_schedule_list", description="List Fabric scheduled work. Commons has no execution authority.", annotations=ro, structured_output=True)
    def fabric_schedule_list() -> dict[str, object]:
        return invoke("fabric_schedule_list", integrations.fabric.schedule_list)  # type: ignore[return-value]

    @server.tool(name="fabric_schedule_tick", description="Evaluate availability windows and dispatch eligible queued Fabric work.", annotations=destructive, structured_output=True)
    def fabric_schedule_tick(now: str | None = None) -> dict[str, object]:
        return invoke("fabric_schedule_tick", integrations.fabric.schedule_tick, now)  # type: ignore[return-value]

    @server.tool(name="control_job_status", description="Inspect a local terminal or upstream control-plane job by stable control ID.", annotations=ro, structured_output=True)
    def control_job_status(job_id: str) -> dict[str, object]:
        return invoke("control_job_status", processes.status, job_id)  # type: ignore[return-value]

    @server.tool(name="control_job_result", description="Retrieve a completed upstream result or bounded terminal output for a control job.", annotations=ro, structured_output=True)
    def control_job_result(job_id: str) -> dict[str, object]:
        return invoke("control_job_result", processes.result, job_id)  # type: ignore[return-value]

    @server.tool(name="control_job_stop", description="Stop a local process or request cancellation of an upstream control job; Fabric-owned work cannot be force-killed by this MCP.", annotations=destructive, structured_output=True)
    def control_job_stop(job_id: str) -> dict[str, object]:
        return invoke("control_job_stop", processes.stop_control, job_id)  # type: ignore[return-value]

    server._control_processes = processes
    server._control_environment_rpc = environment_rpc
    server._control_environment_sessions = environment_sessions
    server._control_principal_registry = principal_registry
    server._control_effect_admission = effect_admission
    server._control_integrations = integrations
    server._control_close = _shutdown_server
    return server


def _validate_isolated_probe_dir(raw_path: str) -> Path:
    """Validate an owner-private temporary directory for isolated stdio probes."""
    import stat

    candidate = Path(raw_path).expanduser()
    if candidate.is_symlink() or not candidate.is_dir():
        raise ControlError(
            "CONFIG_INVALID",
            "isolated probe directory must be an existing non-symlink directory",
        )
    resolved = candidate.resolve(strict=True)
    info = resolved.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ControlError(
            "CONFIG_INVALID",
            "isolated probe directory must be user-owned with 0700 permissions",
        )
    return resolved


def main(argv: list[str] | None = None) -> int:
    from dataclasses import replace

    selected_argv = list(sys.argv[1:] if argv is None else argv)
    if selected_argv and selected_argv[0] == "doctor":
        from .doctor import doctor_main

        return doctor_main(selected_argv[1:])
    if selected_argv and selected_argv[0] == "environment-source":
        from .environment_source_cli import main as environment_source_main

        return environment_source_main(selected_argv[1:])
    parser = argparse.ArgumentParser(prog="mncs-control-mcp")
    parser.add_argument("--config", help="path to a control TOML configuration")
    parser.add_argument(
        "--isolated-probe-dir",
        help="run with an isolated probe runtime directory instead of canonical IPC state",
    )
    args = parser.parse_args(argv)
    _logging()
    config = load_config(args.config)
    if args.isolated_probe_dir:
        probe_dir = _validate_isolated_probe_dir(args.isolated_probe_dir)
        config = replace(
            config,
            environment_rpc_socket=probe_dir / "environment.sock",
            audit_path=probe_dir / "audit.jsonl",
            job_state_path=probe_dir / "jobs.json",
        )
    server = build_server(config)
    try:
        server.run(transport="stdio")
    finally:
        close_server = getattr(server, "_control_close", None)
        if callable(close_server):
            close_server()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
