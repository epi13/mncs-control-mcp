"""Narrow Environment CLI bridge for protected bwrap consumers.

The host Control MCP process owns this endpoint and invokes Environment with
its configured canonical Store. Clients receive a per-sandbox-run bearer
grant, but never Store paths or filesystem handles.
"""

from __future__ import annotations

import errno
import hashlib
from contextlib import contextmanager, nullcontext
import json
import logging
import os
import re
import secrets
import shlex
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import weakref
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .residency import Replay, limits
from .effect_admission import (
    STRUCTURED_RPC_PROTOCOL,
    EffectAdmissionGate,
    PrincipalRegistry,
)
from .environment_sessions import _claim_matches_working_checkout
from .errors import ControlError, bounded_diagnostic
from .native_application_contract import canonical_native_application_call
from .project_identity import (
    project_repository_identity,
    resolve_workspace_project_identity,
)


def _inspection_section(argv: list[str]) -> str | None:
    """Recognize only the bridge's exact bounded, read-only selector."""
    if (len(argv) in (3, 4) and argv[0] == "inspect"
            and argv[3:] in ([], ["--compact"])
            and argv[2] in ("--section=authority", "--section=bindings",
                            "--section=workspace", "--section=readiness",
                            "--section=events")):
        return argv[2].partition("=")[2]
    return None


MAX_REQUEST_BYTES = 256 * 1024
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_ARGUMENT_BYTES = 48 * 1024
ALLOWED_COMMANDS = frozenset({
    "enter", "inspect", "context", "resume", "reconcile", "health", "capabilities", "checkpoint", "handoff", "accept", "claims",
    "complete", "store", "invoke", "artifact-read", "campaign-state",
    "projections", "updates", "retire", "continuation", "campaign-bind", "scope-grant",
    "claim-recover", "prepare-checkout",
})
MAX_CAMPAIGN_EVIDENCE_PAGE = 128
MAX_ENVIRONMENTAL_PROJECTION_HISTORY_PAGES = 4
MAX_ENVIRONMENTAL_PROJECTION_EVIDENCE_PAGE = 32
MAX_ENVIRONMENTAL_PROJECTION_SESSION_EVENT_PAGE = 256
MAX_CONTEXT_RESPONSE_SUMMARY_BYTES = 128 * 1024
MAX_CONTEXT_RESPONSE_CAPABILITY_LIST = 20
CONTEXT_RESPONSE_SUMMARY_SCHEMA = "mncs.environment.context-response-summary/2"
ALLOWED_INVOKE_CAPABILITIES = frozenset({
    "mncs-control-mcp:workspace.worktree.prepare",
    "mncs-control-mcp:fabric-capability-refresh",
    "mncs-environment:ambient-projection-coherence",
    "mncs-environment:projection-evidence-inspection",
    "mncs-environment:campaign-state-inspection",
    "mncs-compiler:compiler-producer",
    "mncs-compiler:compiler-build",
    "mncs-vm:vm-build",
    "mncs-language:reference-build",
    "mncs-vm:vm-runtime",
    "mncs-language:reference-runtime",
    "mncs-compiler:native-application-build",
    "mncs-forge:canonical-vm-work",
    "mncs-forge:provider-artifact-execution",
    "mncs-forge:compiler-vm-scheduled-work",
    "mncs-forge:native-application-execution",
    "mncs-system-monitor:system-resource-sample",
    "mncs-system-monitor:system-observability",
    "mncs-automation:automation-resource-headroom-evaluation",
})
RPC_SANDBOX_SOCKET = "/run/mncs-environment-rpc/environment.sock"
LOGGER = logging.getLogger(__name__)


def _has_option(argv: list[Any], option: str) -> bool:
    return any(
        isinstance(item, str)
        and (item == option or item.startswith(option + "="))
        for item in argv
    )


def _requires_selected_session_for_mutation(command: str, argv: list[Any]) -> bool:
    """Identify session mutations that must match this grant's project selection."""
    if not isinstance(argv, list):
        return False
    if command in {
        "resume", "reconcile", "checkpoint", "handoff", "complete", "scope-grant", "invoke",
        "claim-recover", "prepare-checkout",
    }:
        return True
    if command == "claims":
        return any(_has_option(argv, option) for option in (
            "--acquire", "--release", "--transfer-to",
        ))
    if command == "retire":
        has_target = any(_has_option(argv, option) for option in ("--branch", "--worktree"))
        return has_target and not _has_option(argv, "--dry-run")
    if command == "capabilities":
        return _has_option(argv, "--preflight")
    if command == "projections":
        return _has_option(argv, "--apply")
    return False


_SESSION_POSITIONAL_VALUE_OPTIONS: dict[str, dict[str, int | None]] = {
    "capabilities": {"--preflight": 1, "--effect-repository": 1,
                     "--capability": 1, "--limit": 1, "--offset": 1},
    "inspect": {"--section": 1},
    "campaign-state": {
        "--consumer": 1, "--consumer-kind": 1,
        "--evidence-offset": 1, "--evidence-limit": 1,
    },
    "updates": {"--since": 1},
    "claims": {
        "--acquire": 1, "--expected-store-generation": 1, "--release": 1,
        "--claim-id": 1, "--repository": 1, "--offset": 1, "--limit": 1,
        "--transfer-to": 1, "--transfer-consumer": 1, "--paths": None,
        "--worktree": 1, "--branch": 1, "--basis": 1, "--reason": 1,
        "--ttl": 1, "--explain": 1,
    },
    "claim-recover": {
        "--campaign-id": 1, "--claim-id": 1, "--repository": 1,
        "--owner-session-id": 1, "--expected-version": 1,
        "--approval-reference": 1, "--reason": 1,
    },
    "scope-grant": {
        "--campaign-id": 1, "--repository": 1,
        "--expected-authority-revision": 1, "--approval-reference": 1,
        "--checkout": 1, "--workspace-checkout": 1,
        "--owner-authorized-checkout-json": 1,
    },
    "projections": {
        "--consumer": 1, "--consumer-kind": 1, "--interpret": 1,
        "--repository": 1, "--history-pages": 1,
        "--evidence-offset": 1, "--evidence-limit": 1,
        "--session-event-before-sequence": 1, "--session-event-limit": 1,
        "--apply": 1, "--watch": 1, "--watch-iterations": 1,
    },
    "retire": {
        "--consumer": 1, "--consumer-kind": 1, "--repository": 1,
        "--branch": 1, "--worktree": 1, "--canonical": 1,
        "--execution-root": 1, "--sandbox-root": 1, "--request-id": 1,
    },
    "resume": {"--consumer": 1, "--consumer-kind": 1, "--workspace": 1},
    "reconcile": {"--consumer": 1, "--consumer-kind": 1},
    "authority": {"--consumer": 1, "--consumer-kind": 1, "--action": 1, "--target": 1},
    "invoke": {
        "--consumer": 1, "--consumer-kind": 1, "--effect-repository": 1,
        "--input-artifact": 4, "--cwd": 1, "--timeout": 1,
        "--output-limit-bytes": 1,
    },
    "test": {
        "--consumer": 1, "--consumer-kind": 1, "--checkout": 1,
        "--format": 1, "--execution": 1, "--timeout": 1,
        "--max-executions": 1,
    },
    "checkpoint": {
        "--consumer": 1, "--consumer-kind": 1, "--progress": 1,
        "--remaining": None, "--campaign-base-checkpoint": 1,
        "--campaign-evidence-json": 1,
        "--campaign-evidence-delta-json": 1,
        "--campaign-delivery-json": 1,
    },
    "handoff": {
        "--consumer": 1, "--consumer-kind": 1, "--to": 1,
        "--to-principal": 1, "--notes": None, "--blockers": None,
        "--next": None,
    },
    "complete": {
        "--consumer": 1, "--consumer-kind": 1, "--outcome": 1,
        "--summary": 1,
    },
    "store": {"--session": 1},
}


def _environment_pythonpath(environment_path: Path, rights_provenance_path: Path) -> str:
    """Build an isolated import path for Environment and its configured Rights provider."""
    entries = [str(environment_path)]
    source = rights_provenance_path / "src"
    package = source / "mncs_rights_provenance" / "__init__.py"
    if (source.is_dir() and not rights_provenance_path.is_symlink()
            and not source.is_symlink()
            and package.is_file() and not package.is_symlink()):
        entries.append(str(source))
    return os.pathsep.join(entries)


def _safe_relative_artifact_path(value: Any) -> bool:
    """Accept a bounded relative path; Environment checks the binding whitelist."""
    if (not isinstance(value, str) or not value or len(value) > 1024
            or "\\" in value or "\x00" in value):
        return False
    return all(
        segment not in {".", ".."}
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", segment)
        for segment in value.split("/")
    )


def _safe_relative_request_file_path(value: Any) -> bool:
    """Accept a bounded request path, including safe dot-prefixed build dirs."""
    if (not isinstance(value, str) or not value or len(value) > 1024
            or "\\" in value or "\x00" in value):
        return False
    return all(
        segment not in {".", ".."}
        and re.fullmatch(r"(?:[A-Za-z0-9]|\.[A-Za-z0-9])[A-Za-z0-9._-]{0,127}", segment)
        for segment in value.split("/")
    )


@dataclass(frozen=True)
class EnvironmentRPCGrant:
    token_digest: str
    grant_id: str
    token_file: Path
    sandbox_token_file: str


@dataclass
class _GrantRecord:
    grant_id: str
    principal_id: str
    host_root: Path
    sandbox_root: str
    scope: str
    uid: int
    expires_at: float
    token_file: Path
    working_root: Path | None = None
    client_pid: int | None = None
    client_start_ticks: str | None = None
    bound_session_id: str | None = None
    client_principal_id: str | None = None
    selection_lock: threading.RLock = field(default_factory=threading.RLock, repr=False)


class EnvironmentRPCServer:
    """Authenticated, operation-bounded AF_UNIX transport owned by Control."""

    def __init__(
        self, config: Any, environment_service: Any, policy: Any,
        process_manager: Any | None = None, audit_log: Any | None = None,
        *, owns_environment_service: bool = False, git_service: Any | None = None,
    ) -> None:
        self.config = config
        self.environment_service = environment_service
        self.git_service = git_service
        self._pending_verifications: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._owns_environment_service = bool(owns_environment_service)
        self.policy = policy
        self.process_manager = process_manager
        self.audit_log = audit_log
        self.socket_path = Path(config.environment_rpc_socket).expanduser().resolve()
        self.token_root = self.socket_path.parent / "grants"
        # The namespace belongs to the operator configuration, never request
        # metadata. Preserve the exact original principal when it is absent.
        subject = {"service": "mncs-control-environment-principal/1",
                   "uid": os.getuid(), "state_dir": str(environment_service.state_dir.resolve())}
        namespace = config.environment_principal_namespace
        if namespace is not None:
            subject["namespace"] = namespace
        stable = json.dumps(subject, sort_keys=True).encode()
        self.principal_id = "ctrl_" + hashlib.sha256(stable).hexdigest()[:32]
        self.principal_registry = PrincipalRegistry(self.principal_id)
        self.effect_admission: EffectAdmissionGate | None = None
        self._lock = threading.RLock()
        self._grants: dict[str, _GrantRecord] = {}
        self._request_condition = threading.Condition(threading.RLock())
        self._request_records = Replay(self.socket_path.parent)
        self._active_requests: set[str] = set()
        self._active_request_sessions: dict[str, str] = {}
        self._active_request_peer_ids: dict[str, dict[str, object]] = {}
        self._session_locks = weakref.WeakValueDictionary()
        self._fenced_sessions: set[str] = set()
        self._socket: socket.socket | None = None
        self._socket_identity: tuple[int, int] | None = None
        self._thread: threading.Thread | None = None
        self._connection_threads: set[threading.Thread] = set()
        self._discovery_lock = threading.Lock()
        # Entry and lifecycle operations open independent Store writers.
        # Queue before authorization reads allocate a generation or VM.
        self._publication_lane = threading.Lock()
        self._closed = False
        self._close_done = threading.Event()
        self._closing_thread_id: int | None = None

    def attach_effect_admission(
        self,
        registry: PrincipalRegistry,
        gate: EffectAdmissionGate,
    ) -> None:
        """Bind the shared authenticated client principal registry & effect admission gate."""
        with self._lock:
            self.principal_registry = registry
            self.effect_admission = gate

    def start(self) -> None:
        with self._lock:
            if self._closed:
                raise ControlError(
                    "ENVIRONMENT_PERSISTENCE_UNAVAILABLE",
                    "Environment RPC server is closed",
                )
            if self._socket is not None:
                raise ControlError(
                    "ENVIRONMENT_RPC_ALREADY_STARTED",
                    "Environment RPC server is already started",
                )
        self.socket_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        stat_result = self.socket_path.parent.stat()
        if stat_result.st_uid != os.getuid() or stat_result.st_mode & 0o077:
            raise ControlError("ENVIRONMENT_RPC_DIRECTORY_DENIED",
                               "Environment IPC directory must be private and owned by Control")
        self.token_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        token_stat = self.token_root.stat()
        if token_stat.st_uid != os.getuid() or token_stat.st_mode & 0o077:
            raise ControlError("ENVIRONMENT_RPC_DIRECTORY_DENIED",
                               "Environment grant directory must be private and owned by Control")
        self._remove_stale_socket()
        for old_grant in self.token_root.glob("*.grant"):
            try:
                observed = old_grant.lstat()
                if stat.S_ISREG(observed.st_mode) and observed.st_uid == os.getuid():
                    old_grant.unlink()
            except FileNotFoundError:
                continue
        endpoint = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        bound_path = False
        try:
            old_umask = os.umask(0o177)
            try:
                endpoint.bind(str(self.socket_path))
                bound_path = True
            finally:
                os.umask(old_umask)
            endpoint.listen(32)
            endpoint.settimeout(0.5)
            bound = self.socket_path.lstat()
            socket_identity = (bound.st_dev, bound.st_ino)
            serve_thread = threading.Thread(target=self._serve, name="mncs-environment-rpc", daemon=True)
            with self._lock:
                if self._closed:
                    raise ControlError(
                        "ENVIRONMENT_PERSISTENCE_UNAVAILABLE",
                        "Environment RPC server is closed",
                    )
                if self._socket is not None:
                    raise ControlError(
                        "ENVIRONMENT_RPC_ALREADY_STARTED",
                        "Environment RPC server is already started",
                    )
                self._socket = endpoint
                self._socket_identity = socket_identity
                self._thread = serve_thread
                try:
                    serve_thread.start()
                except BaseException:
                    self._socket = None
                    self._socket_identity = None
                    self._thread = None
                    raise
        except BaseException:
            try:
                endpoint.close()
            except OSError:
                pass
            if bound_path:
                try:
                    self.socket_path.unlink()
                except FileNotFoundError:
                    pass
            raise

    def status(self) -> dict[str, Any]:
        """Report whether the owner-bound endpoint is still the bound socket."""
        available = False
        if (not self._closed and self._socket is not None
                and self._socket.fileno() >= 0 and self._thread is not None
                and self._thread.is_alive() and self._socket_identity is not None):
            try:
                observed = self.socket_path.lstat()
                available = (
                    stat.S_ISSOCK(observed.st_mode)
                    and observed.st_uid == os.getuid()
                    and (observed.st_dev, observed.st_ino) == self._socket_identity
                )
            except OSError:
                available = False
        from .observation import view_status
        return {
            "provider": "mncs-control-environment-rpc",
            "residency": dict(limits(), replay_bytes=self._request_records.used,
                              replay_count=len(self._request_records), view=view_status()),
            "available": available,
            "state": "ready" if available else "unavailable",
            "authorization": "per-execution-grant-and-peer-credentials",
            "principal_id": self.principal_id,
            "principal_scope": ("configured-instance" if self.config.environment_principal_namespace
                                else "shared-service"),
            "client_principals_enabled": True,
            "supported_protocols": ["argv/1", "structured/2"],
            "structured_rpc_protocol": STRUCTURED_RPC_PROTOCOL,
            "store_mutation": self._store_mutation_status(),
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

    def _store_mutation_status(self) -> dict[str, str]:
        """Observe whether this service's mount permits Store publication.

        This checks the service's current mount flags and path permissions;
        it does not attempt a write or claim that Store integrity is healthy.
        Agent-visible status therefore distinguishes an available IPC socket
        from an OS boundary that still prevents the Store owner process from
        publishing.
        """
        store_root = Path(self.environment_service.state_dir).expanduser() / "store"
        try:
            store_root.stat()
            filesystem = os.statvfs(store_root)
        except FileNotFoundError:
            return {"state": "store-missing", "code": "store-missing"}
        except PermissionError:
            return {"state": "unknown", "code": "store-stat-denied"}
        except OSError:
            return {"state": "unknown", "code": "store-stat-unavailable"}
        if filesystem.f_flag & getattr(os, "ST_RDONLY", 1):
            return {"state": "direct-filesystem-read-only",
                    "code": "direct-filesystem-read-only"}
        if not os.access(store_root, os.W_OK | os.X_OK):
            return {"state": "filesystem-write-denied",
                    "code": "filesystem-write-denied"}
        return {"state": "owner-write-path-available",
                "code": "owner-write-path-available"}

    def _remove_stale_socket(self) -> None:
        try:
            observed = self.socket_path.lstat()
        except FileNotFoundError:
            return
        if not stat.S_ISSOCK(observed.st_mode) or observed.st_uid != os.getuid():
            raise ControlError("ENVIRONMENT_RPC_ENDPOINT_CONFLICT",
                               "refusing to replace a non-owned Environment endpoint")
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.settimeout(0.2)
            probe.connect(str(self.socket_path))
        except OSError as error:
            if error.errno not in (errno.ECONNREFUSED, errno.ENOENT):
                raise ControlError("ENVIRONMENT_RPC_ENDPOINT_CONFLICT",
                                   "could not prove the previous Environment endpoint is stale") from error
        else:
            raise ControlError("ENVIRONMENT_RPC_ENDPOINT_CONFLICT",
                               "another Environment publication endpoint is already active")
        finally:
            probe.close()
        self.socket_path.unlink()

    def issue_grant(
        self, resolution: Any, *, client_pid: int | None = None,
        working_root: Path | None = None,
    ) -> EnvironmentRPCGrant:
        if self._closed or self._socket is None:
            raise ControlError("ENVIRONMENT_PERSISTENCE_UNAVAILABLE",
                               "Control Environment publication endpoint is unavailable")
        token = secrets.token_urlsafe(32)
        grant_id = secrets.token_hex(16)
        token_digest = hashlib.sha256(token.encode()).hexdigest()
        token_file = self.token_root / f"{grant_id}.grant"
        fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                handle.write(token)
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            token_file.unlink(missing_ok=True)
            raise
        sandbox_root = "/workspace" if resolution.scope == "workspace" else f"/workspace/{resolution.project}"
        start_ticks = self._proc_start_ticks(client_pid) if client_pid is not None else None
        allowed_projects = (
            [str(resolution.project)]
            if resolution.scope == "project" and getattr(resolution, "project", None)
            else None
        )
        client_principal = self.principal_registry.issue_client_principal(
            client_id=f"rpc-grant:{grant_id}",
            peer_pid=client_pid,
            peer_start_ticks=start_ticks,
            working_root=str(working_root.resolve()) if working_root is not None else None,
            allowed_projects=allowed_projects,
            allow_workspace_scope=(resolution.scope == "workspace"),
            allow_network=False,
        )
        record = _GrantRecord(
            grant_id=grant_id,
            principal_id=self.principal_id,
            host_root=resolution.host_root.resolve(),
            sandbox_root=sandbox_root,
            scope=resolution.scope,
            uid=os.getuid(),
            expires_at=time.monotonic() + max(30.0, float(self.config.max_timeout_seconds) + 15.0),
            token_file=token_file,
            working_root=working_root.resolve() if working_root is not None else None,
            client_pid=client_pid,
            client_start_ticks=start_ticks,
            client_principal_id=client_principal.principal_id,
        )
        if record.client_pid is not None and record.client_start_ticks is None:
            token_file.unlink(missing_ok=True)
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "local MCP process identity could not be established",
            )
        with self._lock:
            if self._closed or self._socket is None:
                token_file.unlink(missing_ok=True)
                raise ControlError(
                    "ENVIRONMENT_PERSISTENCE_UNAVAILABLE",
                    "Control Environment publication endpoint is unavailable",
                )
            now = time.monotonic()
            expired = [
                (digest, existing)
                for digest, existing in self._grants.items()
                if now >= existing.expires_at
            ]
            for digest, existing in expired:
                self._grants.pop(digest, None)
                existing.token_file.unlink(missing_ok=True)
            self._grants[token_digest] = record
        return EnvironmentRPCGrant(
            token_digest=token_digest,
            grant_id=grant_id,
            token_file=token_file,
            sandbox_token_file="/run/mncs-environment-rpc/grant",
        )

    def issue_local_project_grant(
        self, project: Any, cwd: Any, *, peer_uid: int | None, peer_pid: int | None,
    ) -> dict[str, Any]:
        """Issue a project capability to the authenticated local stdio MCP process."""
        if peer_uid != os.getuid() or type(peer_pid) is not int or peer_pid < 1:
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "local Environment entry requires authenticated same-user process credentials",
            )
        if not isinstance(project, str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", project,
        ):
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "local Environment entry requires one immediate workspace project name",
            )
        workspace_root = self.config.workspace_root.expanduser().resolve(strict=True)
        repository = project
        try:
            repository_identity, project_root = resolve_workspace_project_identity(
                workspace_root, repository,
                repository_directories=self.config.repositories,
            )
        except ControlError as original_error:
            configured_aliases = [
                identity for identity, directory in self.config.repositories.items()
                if isinstance(directory, str)
                and directory.casefold() == project.casefold()
            ]
            if len(configured_aliases) != 1:
                if (original_error.code == "ENVIRONMENT_PROJECT_UNKNOWN"
                        and isinstance(original_error.details, dict)
                        and original_error.details.get("matches") == 0):
                    raise ControlError(
                        "ENVIRONMENT_RPC_INVALID_REQUEST",
                        "local Environment project does not identify a configured workspace checkout",
                    ) from original_error
                raise original_error
            repository = configured_aliases[0]
            repository_identity, project_root = resolve_workspace_project_identity(
                workspace_root, repository,
                repository_directories=self.config.repositories,
            )
        repository = repository_identity
        repository_identity = self._project_repository_identity(project_root)
        git_marker = project_root / ".git"
        try:
            marker_stat = git_marker.lstat()
        except FileNotFoundError:
            # Local projects participate through their explicit MNCS manifest.
            # Git remains an optional provider; it must not define the project
            # identity or be synthesized for projects that do not use it.
            registered_identity = project_repository_identity(
                project_root,
                require_manifest=True,
                repository_directories=self.config.repositories,
                require_non_git_registration=True,
            )
            if registered_identity.casefold() != repository_identity.casefold():
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "local project manifest identity does not match the selected project",
                    details={"selected": repository_identity, "manifest": registered_identity},
                ) from None
        except OSError as error:
            raise ControlError(
                "ENVIRONMENT_PROJECT_UNKNOWN",
                "project version-control metadata could not be inspected",
            ) from error
        else:
            if not (stat.S_ISDIR(marker_stat.st_mode) or stat.S_ISREG(marker_stat.st_mode)):
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "project .git marker must be a regular file or directory",
                )
        if cwd in (None, ""):
            try:
                peer_cwd = self._peer_process_cwd(peer_pid)
                working_root = peer_cwd if peer_cwd.is_relative_to(project_root) else project_root
            except (OSError, ValueError):
                working_root = project_root
        else:
            if (not isinstance(cwd, str) or len(cwd) > 1024 or "\x00" in cwd
                    or "\\" in cwd or Path(cwd).is_absolute()
                    or any(part in {"..", ""} for part in cwd.split("/") if part != ".")):
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "local Environment working directory must be a safe project-relative path",
                )
            relative_cwd = Path(cwd)
            candidate = project_root.joinpath(*relative_cwd.parts)
            try:
                working_root = candidate.resolve(strict=True)
                working_root.relative_to(project_root)
            except (OSError, ValueError) as error:
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "local Environment working directory must remain inside its configured project",
                ) from error
            if not working_root.is_dir():
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_MISSING",
                    "local Environment working directory is unavailable",
                )
        from types import SimpleNamespace

        grant = self.issue_grant(
            SimpleNamespace(scope="project", project=project, host_root=project_root),
            client_pid=peer_pid,
            working_root=working_root,
        )
        token = grant.token_file.read_text(encoding="ascii")
        if self.audit_log is not None:
            self.audit_log.record(
                "mncs_environment_bootstrap", success=True, project=project,
                client_pid=peer_pid, scope="project",
            )
        return {
            "grant": token,
            "grant_id": grant.grant_id,
            "project": project,
            "repository_identity": repository_identity,
            "working_directory": str(working_root),
            "sandbox_cwd": "/workspace/" + project + (
                "" if working_root == project_root
                else "/" + working_root.relative_to(project_root).as_posix()
            ),
            "scope": "project",
            "expires_in_seconds": max(0, int(
                float(self.config.max_timeout_seconds) + 15.0
            )),
        }

    @staticmethod
    def _grant_auth_error(
        message: str, reason: str, *, recoverable: bool,
    ) -> ControlError:
        """Build a local-grant authentication failure with recovery classification."""
        return ControlError(
            "ENVIRONMENT_AUTHORITY_DENIED",
            message,
            details={
                "error_category": "authentication",
                "reason": reason,
                "recoverable": recoverable,
            },
        )

    def grant_mount_source(self, grant: EnvironmentRPCGrant) -> Path:
        """Return the private host file for an active, Control-issued grant."""
        with self._lock:
            record = self._grants.get(grant.token_digest)
        if record is None or record.grant_id != grant.grant_id:
            raise self._grant_auth_error(
                "Environment capability is no longer active",
                "grant_inactive",
                recoverable=True,
            )
        try:
            observed = record.token_file.lstat()
        except FileNotFoundError as error:
            raise self._grant_auth_error(
                "Environment capability file is unavailable",
                "grant_file_unavailable",
                recoverable=True,
            ) from error
        if (not stat.S_ISREG(observed.st_mode) or observed.st_uid != os.getuid()
                or observed.st_mode & 0o077 or record.token_file.resolve() != grant.token_file.resolve()):
            raise self._grant_auth_error(
                "Environment capability file failed validation",
                "grant_file_invalid",
                recoverable=False,
            )
        return record.token_file

    def revoke_grant(self, grant: EnvironmentRPCGrant | None) -> None:
        if grant is None:
            return
        with self._lock:
            self._grants.pop(grant.token_digest, None)
        grant.token_file.unlink(missing_ok=True)

    @staticmethod
    def _cli_positionals(
        argv: Any, command_index: int = 0,
    ) -> list[tuple[int, str]]:
        """Read positional tokens without mistaking option values for them.

        Environment's argparse CLI permits options before or after positional
        arguments. Control must follow that grammar when it binds a request to
        the selected session; taking the first non-flag token can instead bind
        ``claims --acquire REPOSITORY ... SESSION`` to the repository name.
        """
        if (not isinstance(argv, list) or not argv
                or type(command_index) is not int
                or not 0 <= command_index < len(argv)
                or not all(isinstance(item, str) for item in argv)):
            return []
        command = argv[command_index]
        value_options = {
            "--consumer": 1,
            "--consumer-kind": 1,
            **_SESSION_POSITIONAL_VALUE_OPTIONS.get(command, {}),
        }
        positionals: list[tuple[int, str]] = []
        index = command_index + 1
        while index < len(argv):
            item = argv[index]
            if item == "--":
                positionals.extend(
                    (position, value)
                    for position, value in enumerate(argv[index + 1:], index + 1)
                )
                break
            if item.startswith("-"):
                option, separator, _ = item.partition("=")
                arity = value_options.get(option)
                if option in value_options:
                    if separator:
                        index += 1
                    elif arity is None:
                        index += 1
                        while index < len(argv) and not argv[index].startswith("-"):
                            index += 1
                    else:
                        index += 1 + arity
                else:
                    # A flag, or an option that the CLI will reject. Unknown
                    # arguments are left for argparse to diagnose downstream.
                    index += 1
                continue
            positionals.append((index, item))
            index += 1
        return positionals

    @classmethod
    def _session_argument(
        cls, argv: Any, command_index: int = 0,
    ) -> tuple[int, str] | None:
        """Find the first session-shaped positional in a CLI argument list."""
        for position, value in cls._cli_positionals(argv, command_index):
            if re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", value):
                return position, value
        return None

    @staticmethod
    def _request_session(
        argv: Any, *, bound_session_id: str | None = None,
    ) -> str | None:
        if not isinstance(argv, list) or not argv:
            return None
        command = argv[0]
        if command not in {
            "inspect", "context", "resume", "reconcile", "health", "capabilities", "continuation",
            "checkpoint", "handoff", "accept", "claims", "claim-recover",
            "invoke", "retire", "store", "scope-grant", "prepare-checkout", "complete",
            "campaign-bind", "campaign-state", "projections", "updates", "artifact-read",
        }:
            return None
        if command == "accept":
            if all(isinstance(item, str) for item in argv):
                positionals = EnvironmentRPCServer._accept_positionals(argv)
                return positionals[0] if positionals else None
            return None
        if command == "continuation":
            return bound_session_id
        if command == "store":
            try:
                index = argv.index("--session")
                return argv[index + 1]
            except (ValueError, IndexError):
                return None
        if command == "campaign-bind":
            try:
                index = argv.index("--session-id")
                value = argv[index + 1]
                return value if isinstance(value, str) else None
            except (ValueError, IndexError):
                return None
        selected = EnvironmentRPCServer._session_argument(argv)
        return selected[1] if selected is not None else None

    @staticmethod
    def _read_only_operation_identity(argv: Any) -> str | None:
        """Return a stable label only for Control's read-only RPC forms."""
        if not isinstance(argv, list) or not argv or not all(
            isinstance(item, str) for item in argv
        ):
            return None
        command = argv[0]
        if command == "health" and _has_option(argv, "--live"):
            return None
        if command == "capabilities" and _has_option(argv, "--preflight"):
            # Advice can append existing authority/preflight observations.
            return None
        if command == "projections" and _has_option(argv, "--apply"):
            return None
        simple = {
            "inspect": "session.inspect",
            "context": "session.context",
            "health": "session.health",
            "capabilities": "session.capabilities",
            "continuation": "campaign.continuation",
            "campaign-state": "campaign.state",
            "projections": "environmental-capability.projection",
            "updates": "session.updates",
            "artifact-read": "session.artifact-read",
        }
        if command in simple:
            return simple[command]
        if command == "store":
            if "--generation" in argv:
                return "store.generation"
            if "--verify" in argv:
                return "store.verify"
            return None
        if command == "claims":
            if any(_has_option(argv, option) for option in (
                "--acquire", "--release", "--transfer-to",
            )):
                return None
            return (
                "workspace-claim.explain" if _has_option(argv, "--explain")
                else "workspace-claims.list"
            )
        return None

    @staticmethod
    def _read_operation_failure_code(result: dict[str, Any]) -> str:
        stderr = result.get("stderr")
        if isinstance(stderr, str) and len(stderr.encode("utf-8")) <= 16 * 1024:
            try:
                parsed = json.loads(stderr)
            except (TypeError, json.JSONDecodeError):
                parsed = None
            if isinstance(parsed, dict):
                diagnostics = parsed.get("diagnostics")
                error = parsed.get("error")
                candidates = [
                    diagnostics.get("code") if isinstance(diagnostics, dict) else None,
                    error.get("code") if isinstance(error, dict) else None,
                ]
                for candidate in candidates:
                    if (isinstance(candidate, str)
                            and re.fullmatch(r"[A-Za-z0-9._-]{1,96}", candidate)):
                        return candidate
        return "environment-operation-failed"

    @staticmethod
    def _context_response_summary(
        result: Any, *, succeeded: bool,
    ) -> dict[str, Any]:
        """Capture only bounded capability-list shape from session.context."""
        empty = {
            "schema_version": CONTEXT_RESPONSE_SUMMARY_SCHEMA,
            "capture_status": "unavailable",
            "capture_reason": None,
            "context_schema_version": None,
            "available_count": None,
            "listed_available_count": None,
            "unavailable_count": None,
            "unknown_count": None,
            "capabilities_truncated": None,
            "available_identity_digest": None,
            "identity_digest_status": "unavailable",
            "available_binding_ids": None,
            "binding_ids_status": "unavailable",
        }

        def unavailable(reason: str) -> dict[str, Any]:
            return {**empty, "capture_reason": reason}

        def partial(reason: str) -> dict[str, Any]:
            return {
                **empty,
                "capture_status": "partial",
                "capture_reason": reason,
                "context_schema_version": "mncs.environment.entry-context/1",
            }

        if not succeeded:
            return unavailable("operation-failed")
        stdout = result.get("stdout") if isinstance(result, dict) else None
        if not isinstance(stdout, str):
            return unavailable("stdout-unavailable")
        try:
            if len(stdout.encode("utf-8")) > MAX_CONTEXT_RESPONSE_SUMMARY_BYTES:
                return unavailable("response-too-large")
            context = json.loads(stdout)
        except (UnicodeEncodeError, json.JSONDecodeError, TypeError):
            return unavailable("invalid-json")
        if (not isinstance(context, dict)
                or context.get("schema_version") != "mncs.environment.entry-context/1"):
            return unavailable("invalid-context-schema")
        capabilities = context.get("capabilities")
        if not isinstance(capabilities, dict):
            return partial("capability-summary-unavailable")
        available = capabilities.get("available")
        available_count = capabilities.get("available_count")
        unavailable_count = capabilities.get("unavailable_count")
        unknown_count = capabilities.get("unknown_count")
        truncated = capabilities.get("truncated")
        if (not isinstance(available, list)
                or len(available) > MAX_CONTEXT_RESPONSE_CAPABILITY_LIST
                or type(available_count) is not int
                or not 0 <= available_count <= 1_000_000
                or type(unavailable_count) is not int
                or not 0 <= unavailable_count <= 1_000_000
                or type(unknown_count) is not int
                or not 0 <= unknown_count <= 1_000_000
                or type(truncated) is not bool
                or available_count < len(available)
                or (not truncated and available_count != len(available))):
            return partial("capability-summary-invalid")

        identities: list[dict[str, str]] = []
        binding_ids: list[str] = []
        identity_complete = True
        binding_ids_complete = True
        for item in available:
            if not isinstance(item, dict):
                identity_complete = False
                binding_ids_complete = False
                continue
            capability = item.get("capability")
            provider = item.get("provider")
            contract_revision = item.get("contract_revision")
            values = (capability, provider, contract_revision)
            if any(
                not isinstance(value, str) or not value or len(value) > 256
                or "\x00" in value
                for value in values
            ):
                identity_complete = False
                continue
            identities.append({
                "capability": capability,
                "provider": provider,
                "contract_revision": contract_revision,
            })
            binding_id = item.get("binding_id")
            if (not isinstance(binding_id, str)
                    or re.fullmatch(r"cap_[0-9a-f]{64}", binding_id) is None):
                binding_ids_complete = False
            else:
                binding_ids.append(binding_id)
        if identity_complete and not truncated:
            identities.sort(key=lambda item: (
                item["capability"], item["provider"], item["contract_revision"],
            ))
            identity_digest = hashlib.sha256(json.dumps(
                identities, ensure_ascii=False, sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")).hexdigest()
            identity_digest_status = "complete"
        else:
            identity_digest = None
            identity_digest_status = "partial"
        unique_binding_ids = sorted(set(binding_ids))
        binding_ids_status = (
            "complete"
            if binding_ids_complete and not truncated
            and len(unique_binding_ids) == len(available)
            else "partial"
        )
        return {
            "schema_version": CONTEXT_RESPONSE_SUMMARY_SCHEMA,
            "capture_status": "captured",
            "capture_reason": None,
            "context_schema_version": context["schema_version"],
            "available_count": available_count,
            "listed_available_count": len(available),
            "unavailable_count": unavailable_count,
            "unknown_count": unknown_count,
            "capabilities_truncated": truncated,
            "available_identity_digest": identity_digest,
            "identity_digest_status": identity_digest_status,
            "available_binding_ids": unique_binding_ids,
            "binding_ids_status": binding_ids_status,
        }

    def _record_read_operation_activity(
        self,
        *,
        grant: _GrantRecord,
        session_id: str | None,
        operation: str | None,
        operation_elapsed_ms: float,
        request_id: str,
        operation_digest: str,
        peer_pid: int | None,
        response: dict[str, Any],
    ) -> None:
        """Persist a redacted read result without changing the RPC response."""
        recorder = getattr(
            self.environment_service, "record_read_operation_activity", None,
        )
        if not callable(recorder) or session_id is None or operation is None:
            return
        result = response.get("result")
        if response.get("ok") is True:
            if not isinstance(result, dict):
                return
            exit_code = result.get("exit_code")
            if type(exit_code) is not int:
                exit_code = None
            succeeded = exit_code == 0
            failure_code = (
                None if succeeded else self._read_operation_failure_code(result)
            )
        elif response.get("ok") is False:
            error = response.get("error")
            if not isinstance(error, dict):
                return
            raw_code = error.get("code")
            failure_code = (
                raw_code if isinstance(raw_code, str)
                and re.fullmatch(r"[A-Za-z0-9._-]{1,96}", raw_code)
                else "environment-rpc-failed"
            )
            exit_code = None
            succeeded = False
        else:
            return
        process_identity = None
        if peer_pid is not None:
            with self._request_condition:
                process = self._active_request_peer_ids.get(request_id)
            if isinstance(process, dict):
                material = {
                    "process": process,
                    "host_boot_id": self._host_boot_id(),
                }
                process_identity = "proc_" + hashlib.sha256(json.dumps(
                    material, sort_keys=True, separators=(",", ":"),
                ).encode()).hexdigest()[:32]
        try:
            record = {
                "session_id": session_id,
                "repository": grant.host_root.name,
                "operation": operation,
                "outcome_status": "succeeded" if succeeded else "failed",
                "exit_code": exit_code,
                "failure_code": failure_code,
                "operation_elapsed_ms": operation_elapsed_ms,
                "request_id": request_id,
                "operation_digest": operation_digest,
                "control_grant_id": grant.grant_id,
                "process_identity": process_identity,
            }
            if operation == "session.context":
                record["context_response_summary"] = self._context_response_summary(
                    result if response.get("ok") is True else None,
                    succeeded=succeeded,
                )
            recorder(**record)
        except Exception as error:  # telemetry must not change a read result
            LOGGER.warning(
                "could not persist Environment read-operation observation "
                "operation=%s request_id=%s error_type=%s",
                operation, request_id, type(error).__name__,
            )

    def _serve(self) -> None:
        with self._lock:
            sock = self._socket
        if sock is None:
            return
        while not self._closed:
            try:
                connection, _ = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                if self._closed:
                    break
                continue
            worker = threading.Thread(target=self._run_connection, args=(connection,), daemon=True)
            with self._lock:
                if self._closed:
                    try:
                        connection.close()
                    except OSError:
                        pass
                    break
                if len(self._connection_threads) >= limits()["outstanding"]:
                    connection.close()
                    continue
                self._connection_threads.add(worker)
            try:
                worker.start()
            except BaseException:
                with self._lock:
                    self._connection_threads.discard(worker)
                try:
                    connection.close()
                except OSError:
                    pass
                raise

    def _run_connection(self, connection: socket.socket) -> None:
        try:
            self._serve_connection(connection)
        finally:
            with self._lock:
                self._connection_threads.discard(threading.current_thread())

    @staticmethod
    def _peer_uid(connection: socket.socket) -> int | None:
        if not hasattr(socket, "SO_PEERCRED"):
            return None
        try:
            _, uid, _ = struct.unpack("3i", connection.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            return uid
        except OSError:
            return None

    @staticmethod
    def _peer_credentials(connection: socket.socket) -> tuple[int, int] | None:
        """Return Linux AF_UNIX peer (pid, uid) credentials."""
        if not hasattr(socket, "SO_PEERCRED"):
            return None
        try:
            pid, uid, _ = struct.unpack("3i", connection.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            if pid < 1 or uid < 0:
                return None
            return pid, uid
        except OSError:
            return None

    def _receive_frame(self, connection: socket.socket) -> dict[str, Any]:
        header = self._read_exact(connection, 4)
        size = struct.unpack("!I", header)[0]
        if size < 2 or size > MAX_REQUEST_BYTES:
            raise ValueError("request frame size is invalid")
        value = json.loads(self._read_exact(connection, size).decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("request frame must contain an object")
        return value

    @staticmethod
    def _read_exact(connection: socket.socket, count: int) -> bytes:
        chunks = bytearray()
        while len(chunks) < count:
            value = connection.recv(count - len(chunks))
            if not value:
                raise ConnectionError("caller disconnected during request")
            chunks.extend(value)
        return bytes(chunks)

    @staticmethod
    def _send_frame(connection: socket.socket, value: dict[str, Any]) -> None:
        payload = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
        if len(payload) > MAX_RESPONSE_BYTES:
            payload = json.dumps({
                "ok": False,
                "error": {"code": "ENVIRONMENT_RPC_RESPONSE_TOO_LARGE",
                          "message": "Environment response exceeded the transport limit"},
            }).encode()
        connection.sendall(struct.pack("!I", len(payload)) + payload)

    @staticmethod
    def _test_drop_checkpoint_response_after_commit(
        request: dict[str, Any], response: dict[str, Any],
    ) -> bool:
        """Match and consume one owner-armed post-commit response drop.

        The one-shot environment variable is set only by an owner-controlled
        acceptance run. A protected RPC caller cannot enable it, and normal
        service operation has no response-loss path when it is absent.
        """
        variable = "MNCS_CONTROL_TEST_DROP_CHECKPOINT_RESPONSE_REQUEST_ID"
        request_id = os.environ.get(variable, "")
        if not request_id or request.get("request_id") != request_id:
            return False
        argv = request.get("argv")
        if not isinstance(argv, list) or not argv or argv[0] != "checkpoint":
            return False
        result = response.get("result")
        successful_checkpoint = (
            response.get("ok") is True
            and isinstance(result, dict)
            and result.get("exit_code") == 0
        )
        if successful_checkpoint:
            os.environ.pop(variable, None)
        return successful_checkpoint

    @staticmethod
    def _test_terminate_checkpoint_service_after_commit(
        request: dict[str, Any], response: dict[str, Any],
    ) -> bool:
        """Match and consume one owner-armed post-commit service termination.

        This fault is only enabled by the host service owner for a specific
        request identity. Protected callers cannot arm it. It is deliberately
        limited to a successful checkpoint response, after Environment has
        durably returned, so acceptance can exercise lost-response recovery
        across an actual Control process restart.
        """
        variable = "MNCS_CONTROL_TEST_TERMINATE_CHECKPOINT_SERVICE_REQUEST_ID"
        request_id = os.environ.get(variable, "")
        if not request_id or request.get("request_id") != request_id:
            return False
        argv = request.get("argv")
        if not isinstance(argv, list) or not argv or argv[0] != "checkpoint":
            return False
        result = response.get("result")
        successful_checkpoint = (
            response.get("ok") is True
            and isinstance(result, dict)
            and result.get("exit_code") == 0
        )
        if successful_checkpoint:
            os.environ.pop(variable, None)
        return successful_checkpoint

    @contextmanager
    def _lifecycle_lane(self):
        # No grant/session locks have been taken. These bounded owner
        # callbacks cannot invoke a provider. Always acquire in this order.
        with self._publication_lane, self._discovery_lock:
            yield

    def _request_lane(self, request):
        """Serialize Store-owning CLI frames without holding a grant/session lock.

        Provider invocations can reenter Control. They and the independent
        structured protocol must never wait on a lane held by their caller.
        """
        if request.get("protocol") != STRUCTURED_RPC_PROTOCOL:
            argv = request.get("argv")
            if isinstance(argv, list) and argv:
                if argv[0] in ("checkpoint", "complete"):
                    from .observation import lifecycle_shape
                    if lifecycle_shape(argv) is not None:
                        return self._lifecycle_lane()
                if argv[0] == "claims":
                    # A repository page is a discovery frame even though its
                    # audit may promote the lease. Hand it back before letting
                    # another discovery allocate a second reader and VM.
                    from .observation import claim_selector
                    if claim_selector(argv) is not None:
                        return self._discovery_lock
                if argv[0] in ("enter", "claims", "checkpoint", "complete"):
                    return self._publication_lane
                if argv[0] in ("context", "continuation", "capabilities", "inspect"):
                    return self._discovery_lock
        return nullcontext()

    def _serve_connection(self, connection: socket.socket) -> None:
        request: dict[str, Any] | None = None
        peer_pid: int | None = None
        peer_uid: int | None = None
        local_record: _GrantRecord | None = None
        with connection:
            try:
                connection.settimeout(300.0)
                peer_credentials = self._peer_credentials(connection)
                if peer_credentials is None:
                    raise ControlError("ENVIRONMENT_AUTHORITY_DENIED",
                                       "Environment IPC peer credentials were not admitted")
                peer_pid, peer_uid = peer_credentials
                if peer_uid != os.getuid():
                    raise ControlError("ENVIRONMENT_AUTHORITY_DENIED",
                                       "Environment IPC peer credentials were not admitted")
                request = self._receive_frame(connection)
                if request.get("action") == "local-project-grant":
                    if set(request) != {"action", "project", "cwd"}:
                        raise ControlError(
                            "ENVIRONMENT_RPC_INVALID_REQUEST",
                            "local Environment bootstrap accepts only project and working directory",
                        )
                    result = self.issue_local_project_grant(
                        request.get("project"), request.get("cwd"),
                        peer_uid=peer_uid, peer_pid=peer_pid,
                    )
                    response = {"ok": True, "result": result}
                else:
                    local_record = (
                        self._grant(request, peer_uid, peer_pid)
                        if peer_pid is not None else self._grant(request, peer_uid)
                    )
                    # Keep slow frame reads and socket writes outside the
                    # exclusive handoff. The next discovery must wait until
                    # the first frame has returned its Store lease. Provider
                    # effects may reenter Control and never take this lock.
                    scope = getattr(self.environment_service, "request_store_scope", nullcontext)
                    with self._request_lane(request), scope():
                        response = self.dispatch(
                            request, peer_uid=peer_uid, peer_pid=peer_pid,
                        )
            except ControlError as error:
                response = {"ok": False, "error": {
                    "code": error.code, "message": error.message,
                    "details": error.details,
                }}
            except (OSError, ValueError, UnicodeDecodeError, ConnectionError) as error:
                response = {"ok": False, "error": {
                    "code": "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "message": str(error),
                }}
            if (self.audit_log is not None and request is not None
                    and local_record is not None and local_record.client_pid is not None):
                argv = request.get("argv")
                if request.get("protocol") == STRUCTURED_RPC_PROTOCOL:
                    command = f"rpc2:{request.get('operation', 'unknown')}"
                else:
                    command = argv[0] if isinstance(argv, list) and argv else "unknown"
                result = response.get("result") if isinstance(response, dict) else None
                successful = (
                    response.get("ok") is True
                    and isinstance(result, dict)
                    and result.get("exit_code", 0) == 0
                )
                client_start_ticks = self._proc_start_ticks(peer_pid)
                client_agent = self._agent_process_identity(
                    peer_pid,
                    expected_peer_start_ticks=client_start_ticks,
                )
                self.audit_log.record(
                    "mncs_environment", success=successful,
                    error=(response.get("error") or {}).get("code")
                    if isinstance(response.get("error"), dict) else None,
                    operation=command, project=local_record.host_root.name,
                    session_id=local_record.bound_session_id, client_pid=peer_pid,
                    client_start_ticks=client_start_ticks,
                    client_agent_pid=(client_agent or {}).get("pid"),
                    client_agent_start_ticks=(client_agent or {}).get("start_ticks"),
                    client_host_boot_id=self._host_boot_id(),
                )
            if request is not None and self._test_terminate_checkpoint_service_after_commit(
                request, response,
            ):
                LOGGER.critical(
                    "owner-armed Control termination after committed checkpoint request_id=%s",
                    request.get("request_id"),
                )
                # os._exit models loss of the service process before the
                # caller receives a receipt. systemd restarts the owner
                # service, and a fresh authorized caller reconciles by ID.
                os._exit(86)
            if request is not None and self._test_drop_checkpoint_response_after_commit(
                request, response,
            ):
                # Close before sending the committed response. The protected
                # client retries the same request ID and reconciles the cached
                # result without a second authoritative publication.
                LOGGER.info(
                    "owner-armed checkpoint response drop after commit request_id=%s",
                    request.get("request_id"),
                )
                return
            try:
                self._send_frame(connection, response)
            except OSError:
                pass

    def _grant(
        self, request: dict[str, Any], peer_uid: int,
        peer_pid: int | None = None,
    ) -> _GrantRecord:
        token = request.get("grant")
        if not isinstance(token, str) or len(token) > 128:
            raise self._grant_auth_error(
                "Environment capability is missing",
                "grant_missing",
                recoverable=False,
            )
        token_digest = hashlib.sha256(token.encode()).hexdigest()
        with self._lock:
            record = self._grants.get(token_digest)
        if record is None or record.uid != peer_uid or time.monotonic() >= record.expires_at:
            raise self._grant_auth_error(
                "Environment capability is expired or unknown",
                "grant_expired_or_unknown",
                recoverable=True,
            )
        if record.client_pid is not None and (
            peer_pid != record.client_pid
            or self._proc_start_ticks(record.client_pid) != record.client_start_ticks
        ):
            raise self._grant_auth_error(
                "local Environment capability belongs to another MCP process execution",
                "grant_process_mismatch",
                recoverable=False,
            )
        return record

    def _map_client_path(
        self, value: str, record: _GrantRecord, cwd: Path, *,
        allow_workspace_worktree: bool = False,
    ) -> Path:
        if not isinstance(value, str) or "\x00" in value:
            raise ControlError("ENVIRONMENT_WORKSPACE_ESCAPE", "client path is invalid")
        candidate = Path(value)
        if candidate.is_absolute():
            sandbox_path = candidate
            if allow_workspace_worktree:
                workspace_root = Path(self.config.workspace_root).expanduser().resolve(
                    strict=True
                )
                host_candidate = Path(os.path.abspath(str(candidate)))
                try:
                    workspace_relative = host_candidate.relative_to(workspace_root)
                except ValueError:
                    pass
                else:
                    host_root = record.host_root.expanduser().resolve(strict=True)
                    if (record.scope != "project"
                            or host_root.parent != workspace_root
                            or Path(record.sandbox_root)
                            != Path("/workspace") / host_root.name):
                        raise ControlError(
                            "ENVIRONMENT_WORKSPACE_ESCAPE",
                            "host checkout paths require an immediate project grant",
                        )
                    cursor = workspace_root
                    for part in workspace_relative.parts:
                        if part in {"", "."}:
                            continue
                        cursor = cursor / part
                        if cursor.is_symlink():
                            raise ControlError(
                                "ENVIRONMENT_WORKSPACE_ESCAPE",
                                "host checkout path traverses a symbolic link",
                            )
                    resolved_host_candidate = host_candidate.resolve(strict=False)
                    if (resolved_host_candidate != workspace_root
                            and workspace_root not in resolved_host_candidate.parents):
                        raise ControlError(
                            "ENVIRONMENT_WORKSPACE_ESCAPE",
                            "host checkout path resolves outside the configured workspace",
                        )
                    sandbox_path = Path("/workspace") / workspace_relative
        else:
            sandbox_path = (
                Path(record.sandbox_root)
                / cwd.relative_to(record.host_root).as_posix()
                / candidate
            )
        project_relative = None
        try:
            project_relative = sandbox_path.relative_to(record.sandbox_root)
        except ValueError:
            pass
        if project_relative is not None:
            host_path = (record.host_root / project_relative).resolve(strict=False)
            host_root = record.host_root.resolve(strict=True)
            if host_path == host_root or host_root in host_path.parents:
                return host_path
            if not allow_workspace_worktree:
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "client path resolves outside its granted root",
                )
        elif not allow_workspace_worktree:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "client path escapes its scoped sandbox root",
            )

        workspace_root = Path(self.config.workspace_root).expanduser().resolve(
            strict=True
        )
        host_root = record.host_root.expanduser().resolve(strict=True)
        if (record.scope != "project" or host_root.parent != workspace_root
                or Path(record.sandbox_root) != Path("/workspace") / host_root.name):
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "cross-project worktree paths require an immediate project grant",
            )

        normalized_sandbox_path = Path(os.path.normpath(str(sandbox_path)))
        try:
            relative = normalized_sandbox_path.relative_to(Path("/workspace"))
        except ValueError as error:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "client worktree path escapes the configured workspace",
            ) from error
        try:
            original_relative = sandbox_path.relative_to(Path("/workspace"))
        except ValueError as error:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "client worktree path escapes the configured workspace",
            ) from error
        cursor = Path("/workspace")
        for part in original_relative.parts:
            if part in {"", "."}:
                continue
            if part == "..":
                cursor = cursor.parent
                continue
            cursor = cursor / part
            if cursor.is_symlink():
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "client worktree path traverses a symbolic link",
                )
        try:
            cursor.relative_to(Path("/workspace"))
        except ValueError as error:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "client worktree path resolves outside the configured workspace",
            ) from error
        if not relative.parts or any(part in {"", ".", ".."} for part in relative.parts):
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "client worktree path must name a workspace checkout",
            )
        # A registered linked worktree may live outside the repository's
        # immediate workspace directory (for example, under a campaign
        # directory). The Environment owner verifies that the exact checkout
        # is registered for the requested repository; this boundary only
        # admits an existing Git checkout path inside the configured workspace.
        marker = workspace_root / relative / ".git"
        try:
            marker_stat = marker.lstat()
        except OSError as marker_error:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "client worktree path must identify a Git checkout",
            ) from marker_error
        if not (stat.S_ISDIR(marker_stat.st_mode) or stat.S_ISREG(marker_stat.st_mode)):
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "client worktree Git marker is invalid",
            )
        cursor = workspace_root
        for part in relative.parts:
            cursor = cursor / part
            if cursor.is_symlink():
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "client worktree path traverses a symbolic link",
                )
        host_path = (workspace_root / relative).resolve(strict=False)
        if host_path != workspace_root and workspace_root not in host_path.parents:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "client worktree path resolves outside the configured workspace",
            )
        return host_path

    def _map_retirement_repository(self, value: str) -> Path:
        """Resolve one immediate configured checkout for retirement operations.

        Read-only inventory may name any immediate configured repository.
        Mutation admission separately requires that this is the project's
        exact grant root before Environment sees the operation.
        """
        if not isinstance(value, str) or not value or "\x00" in value:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE", "retirement repository is invalid"
            )
        supplied = Path(value)
        if supplied.is_absolute():
            try:
                relative = supplied.relative_to("/workspace")
            except ValueError as error:
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "retirement repository must be inside the mapped workspace",
                ) from error
        else:
            relative = supplied
        if len(relative.parts) != 1 or relative.name in ("", ".", ".."):
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "retirement inventory accepts one immediate workspace repository",
            )

        workspace_root = self.config.workspace_root.expanduser().resolve(strict=True)
        candidate = workspace_root / relative.name
        if candidate.is_symlink():
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "retirement repository must not be a symbolic link",
            )
        try:
            repository = candidate.resolve(strict=True)
        except OSError as error:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_MISSING",
                "retirement repository is unavailable in the configured workspace",
            ) from error
        if repository.parent != workspace_root or not repository.is_dir():
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "retirement repository must be an immediate workspace directory",
            )
        marker = repository / ".git"
        if not (marker.is_dir() or marker.is_file()):
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "retirement target is not a Git checkout",
            )
        return repository

    def _translate_argv(self, argv: Any, cwd: Path, record: _GrantRecord) -> list[str]:
        if (not isinstance(argv, list) or len(argv) > 256
                or not all(isinstance(item, str)
                           and len(item.encode("utf-8")) <= MAX_ARGUMENT_BYTES
                           and "\x00" not in item
                           for item in argv)):
            raise ControlError("ENVIRONMENT_RPC_INVALID_REQUEST", "Environment argv is invalid")
        if any(item == "--state-dir" or item.startswith("--state-dir=")
               or item.startswith("--state-") or item == "--persistence"
               or item.startswith("--persistence=") or item.startswith("--persist")
               or item == "--execution-root" or item.startswith("--execution-root=")
               or item == "--sandbox-root" or item.startswith("--sandbox-root=")
               for item in argv):
            raise ControlError("ENVIRONMENT_AUTHORITY_DENIED",
                               "Environment RPC fixes canonical persistence configuration")
        command = argv[0] if argv else None
        if command not in ALLOWED_COMMANDS:
            raise ControlError(
                "ENVIRONMENT_OPERATION_UNAVAILABLE",
                "Environment operation is not exposed by Control",
                details={
                    "operation": command,
                    "status": "unknown",
                    "next": "use an exposed Environment operation or extend the Control operation contract",
                },
            )
        if command == "reconcile" and (
            len(argv) != 2 or not re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", argv[1])
        ):
            raise ControlError("ENVIRONMENT_RPC_INVALID_REQUEST",
                               "reconcile requires exactly one selected session")
        if command == "store":
            if (len(argv) != 4 or argv[1] != "--session"
                    or not argv[2].startswith("ses_")
                    or argv[3] not in ("--verify", "--generation")):
                raise ControlError(
                    "ENVIRONMENT_AUTHORITY_DENIED",
                    "Control exposes only session-authorized read-only Store verification and generation queries",
                    details={"required_forms": [
                        ["store", "--session", "<authorized-session>", "--verify"],
                        ["store", "--session", "<authorized-session>", "--generation"],
                    ]},
                )
        if command == "campaign-state":
            self._authorize_campaign_state_argv(argv, record)
        if command == "updates":
            self._authorize_session_updates_argv(argv, record)
        if command == "projections":
            if _has_option(argv, "--apply"):
                self._authorize_project_projection_apply_argv(argv, record)
            else:
                self._authorize_environmental_capability_projection_argv(argv, record)
        if command == "artifact-read":
            allowed_artifacts = {
                ("mncs-compiler:native-application-build",
                 "native-application-build.json"),
                ("mncs-forge:native-application-execution",
                 "native-application-execution.json"),
                ("mncs-forge:native-application-execution",
                 "forge-execution-receipt.json"),
                ("mncs-forge:provider-artifact-execution",
                 "forge-execution-receipt.json"),
                ("mncs-forge:provider-artifact-execution",
                 "compiler-vm-task.json"),
                ("mncs-forge:compiler-vm-scheduled-work",
                 "forge-execution-receipt.json"),
                ("mncs-forge:compiler-vm-scheduled-work",
                 "compiler-vm-task.json"),
                ("mncs-system-monitor:system-resource-sample",
                 "system-resource-sample.json"),
                ("mncs-system-monitor:system-observability",
                 "system-observability-summary.json"),
                ("mncs-automation:automation-resource-headroom-evaluation",
                 "resource-headroom-decision.json"),
            }
            if (len(argv) != 5
                    or not re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", argv[1])
                    or not re.fullmatch(
                        r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}:[A-Za-z0-9][A-Za-z0-9._/-]{0,255}",
                        argv[2],
                    )
                    or not re.fullmatch(r"cap_[0-9a-f]{16}", argv[3])
                    or not _safe_relative_artifact_path(argv[4])):
                raise ControlError(
                    "ENVIRONMENT_AUTHORITY_DENIED",
                    "artifact read arguments must identify one bounded relative Store artifact",
                    details={"required": [
                        "artifact-read", "<selected-session>", "<capability>",
                        "<capability-binding-id>", "<declared-artifact-file>",
                    ], "allowed": [
                        {"capability": capability, "path": path}
                        for capability, path in sorted(allowed_artifacts)
                    ]},
                )
            environment_project = self.config.repositories.get(
                "environment", "mncs-environment"
            )
            compiler_project = self.config.repositories.get(
                "compiler", "mncs-compiler"
            )
            if record.scope != "project":
                raise ControlError(
                    "ENVIRONMENT_AUTHORITY_DENIED",
                    "capability artifact reads require a project grant",
                )
            project_repository = self._project_repository(record)
            own_project_capability = argv[2].startswith(project_repository + ":")
            canonical_artifact = (argv[2], argv[4]) in allowed_artifacts
            compiler_integration_artifact = (argv[2], argv[4]) in {
                ("mncs-forge:native-application-execution",
                 "native-application-execution.json"),
                ("mncs-forge:native-application-execution",
                 "forge-execution-receipt.json"),
            }
            if (not own_project_capability
                    and not (project_repository == environment_project
                             and canonical_artifact)
                    and not (project_repository == compiler_project
                             and compiler_integration_artifact)):
                raise ControlError(
                    "ENVIRONMENT_AUTHORITY_DENIED",
                    "project artifact reads require the project's own capability or an established Environment integration artifact",
                    details={
                        "project": project_repository,
                        "required_project_for_shared_artifacts": environment_project,
                    },
                )
            if record.bound_session_id != argv[1]:
                raise ControlError(
                    "ENVIRONMENT_AUTHORITY_DENIED",
                    "artifact reads require the session selected by this grant's authenticated continuation",
                    details={"next": "run project continuation and use its selected session"},
                )
        if command == "invoke":
            if (len(argv) < 3
                    or not re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", argv[1])):
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "capability invocation requires one Environment session identity and capability",
                )
            project_verification = self._authorize_project_verification_invocation(
                argv, record,
            )
            worktree_prepare = argv[2] == "mncs-control-mcp:workspace.worktree.prepare"
            fabric_capability_refresh = (
                argv[2] == "mncs-control-mcp:fabric-capability-refresh"
            )
            build_projects = {
                "mncs-compiler:compiler-build": "mncs-compiler",
                "mncs-vm:vm-build": "mncs-vm",
                "mncs-language:reference-build": "mncs-language",
                "mncs-vm:vm-runtime": "mncs-vm",
                "mncs-language:reference-runtime": "mncs-language",
            }
            compiler_bootstrap = argv[2] in build_projects
            native_application_build = (
                argv[2] == "mncs-compiler:native-application-build"
            )
            native_application_execution = (
                argv[2] == "mncs-forge:native-application-execution"
            )
            if (argv[2] not in ALLOWED_INVOKE_CAPABILITIES
                    and not project_verification):
                raise ControlError(
                    "ENVIRONMENT_OPERATION_UNAVAILABLE",
                    "Control does not expose this Environment capability",
                    details={
                        "operation": argv[2],
                        "status": "unknown",
                        "next": "inspect the session capability inventory and extend the Control operation contract",
                    },
                )
            resource_evaluation = (
                argv[2] == "mncs-automation:automation-resource-headroom-evaluation"
            )
            if compiler_bootstrap:
                if (len(argv) != 3 or record.scope != "project"
                        or record.bound_session_id != argv[1]
                        or self._project_repository(record) not in {build_projects[argv[2]], "mncs-environment"}):
                    raise ControlError(
                        "ENVIRONMENT_AUTHORITY_DENIED",
                        "Toolchain build requires its selected project session and fixed invocation",
                    )
            elif worktree_prepare:
                self._authorize_worktree_prepare_invocation(argv, record)
            elif fabric_capability_refresh:
                self._authorize_fabric_capability_refresh_invocation(argv, record)
            elif resource_evaluation:
                self._authorize_resource_headroom_invocation(argv, record)
            elif native_application_build:
                self._authorize_native_application_build_invocation(argv, record)
            elif native_application_execution:
                self._authorize_native_application_execution_invocation(argv, record)
            elif argv[2] in {
                "mncs-forge:provider-artifact-execution",
                "mncs-system-monitor:system-resource-sample",
                "mncs-forge:compiler-vm-scheduled-work",
            }:
                self._authorize_compiler_loop_invocation(argv, record)
            elif not project_verification and len(argv) != 3:
                raise ControlError(
                    "ENVIRONMENT_AUTHORITY_DENIED",
                    "Control exposes this capability only with its session-bound declared invocation",
                    details={"required": [
                        "invoke", "<authorized-session>", argv[2],
                    ]},
                )
            elif (not project_verification
                  and argv[2] == "mncs-system-monitor:system-observability"
                  and record.bound_session_id != argv[1]):
                raise ControlError(
                    "ENVIRONMENT_AUTHORITY_DENIED",
                    "System Monitor observability requires the session selected by this grant's authenticated continuation",
                    details={"next": "run project continuation and use its selected session"},
                )
            if (not project_verification and not native_application_build
                    and not native_application_execution and not worktree_prepare
                    and not fabric_capability_refresh and not compiler_bootstrap):
                environment_project = self.config.repositories.get(
                    "environment", "mncs-environment"
                )
                if record.scope != "project":
                    raise ControlError(
                        "ENVIRONMENT_AUTHORITY_DENIED",
                        "this Environment capability is exposed only through the Environment project grant",
                        details={"required_project": environment_project},
                    )
                selected_project = self._project_repository(record)
                if selected_project != environment_project:
                    raise ControlError(
                        "ENVIRONMENT_AUTHORITY_DENIED",
                        "this Environment capability is exposed only through the Environment project grant",
                        details={"required_project": environment_project},
                    )
        translated = list(argv)

        if command == "scope-grant":
            self._authorize_scope_grant_argv(translated, cwd, record)
        if command == "claim-recover":
            self._authorize_claim_recovery_argv(translated, cwd, record)

        def map_path_option(
            option: str, *, allow_workspace_worktree: bool = False,
        ) -> None:
            index = 0
            while index < len(translated):
                item = translated[index]
                if item == option:
                    if index + 1 >= len(translated):
                        raise ControlError(
                            "ENVIRONMENT_RPC_INVALID_REQUEST", f"{option} needs a value"
                        )
                    translated[index + 1] = str(
                        self._map_client_path(
                            translated[index + 1], record, cwd,
                            allow_workspace_worktree=allow_workspace_worktree,
                        )
                    )
                    index += 2
                    continue
                prefix = option + "="
                if item.startswith(prefix):
                    value = item[len(prefix):]
                    translated[index] = prefix + str(
                        self._map_client_path(
                            value, record, cwd,
                            allow_workspace_worktree=allow_workspace_worktree,
                        )
                    )
                index += 1

        if command == "enter":
            for option in ("--definition", "--workspace"):
                map_path_option(option)
            has_workspace = any(item == "--workspace" or item.startswith("--workspace=")
                                for item in translated)
            has_definition = any(
                item == "--definition" or item.startswith("--definition=")
                for item in translated
            )
            if record.scope == "project" and not has_definition:
                # Project grants have a repository-scoped Environment
                # definition. Keep that choice owner-controlled and explicit
                # when invoking Environment, so its default discovery cannot
                # fall through to the broader workspace definition.
                repository = self._project_repository_identity(record.host_root)
                selected_checkout = self._registered_project_checkout(
                    record, repository, cwd,
                )
                definition_root = (
                    Path(selected_checkout["path"])
                    if isinstance(selected_checkout, dict)
                    else record.host_root
                )
                project_definition = (
                    definition_root / ".mncs" / "project-environment.json"
                )
                if project_definition.exists() or project_definition.is_symlink():
                    if project_definition.is_symlink() or not project_definition.is_file():
                        raise ControlError(
                            "ENVIRONMENT_WORKSPACE_ESCAPE",
                            "project Environment definition must be a regular file",
                        )
                    try:
                        resolved_definition = project_definition.resolve(strict=True)
                    except OSError as error:
                        raise ControlError(
                            "ENVIRONMENT_WORKSPACE_MISSING",
                            "project Environment definition is unavailable",
                        ) from error
                    if (resolved_definition != record.host_root
                            and record.host_root not in resolved_definition.parents):
                        raise ControlError(
                            "ENVIRONMENT_WORKSPACE_ESCAPE",
                            "project Environment definition exceeds the execution grant",
                        )
                    translated.extend(["--definition", str(resolved_definition)])
            if not has_workspace:
                definition_path = next(
                    (
                        Path(translated[index + 1])
                        for index, item in enumerate(translated[:-1])
                        if item == "--definition"
                    ),
                    next(
                        (
                            Path(item.split("=", 1)[1])
                            for item in translated
                            if item.startswith("--definition=")
                        ),
                        None,
                    ),
                )
                if definition_path is None:
                    current = cwd
                    while current == record.host_root or record.host_root in current.parents:
                        candidate = current / ".mncs" / "environment.json"
                        if candidate.is_symlink():
                            raise ControlError(
                                "ENVIRONMENT_WORKSPACE_ESCAPE",
                                "discovered Environment definition must be a regular file",
                            )
                        if candidate.is_file():
                            definition_path = candidate.resolve(strict=True)
                            if (
                                definition_path != record.host_root
                                and record.host_root not in definition_path.parents
                            ):
                                raise ControlError(
                                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                                    "discovered Environment definition exceeds the execution grant",
                                    details={
                                        "next": "select a definition inside the authorized workspace"
                                    },
                                )
                            break
                        if (current / ".git").exists() or current == record.host_root:
                            break
                        current = current.parent

                if definition_path is not None:
                    try:
                        definition = json.loads(definition_path.read_text(encoding="utf-8"))
                    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                        definition = None
                    scope = definition.get("workspace_scope") if isinstance(definition, dict) else None
                    provider_owned = bool(
                        isinstance(definition, dict) and definition.get("workspace_provider")
                    ) or (isinstance(scope, dict) and scope.get("kind") == "campaign")
                    declared_root = (
                        definition.get("workspace_root", ".")
                        if isinstance(definition, dict)
                        else None
                    )
                    if not provider_owned and isinstance(declared_root, str) and declared_root:
                        candidate_root = Path(declared_root)
                        if not candidate_root.is_absolute():
                            candidate_root = definition_path.parent / candidate_root
                        resolved_root = candidate_root.resolve(strict=False)
                        if (
                            resolved_root != record.host_root
                            and record.host_root not in resolved_root.parents
                        ):
                            raise ControlError(
                                "ENVIRONMENT_WORKSPACE_ESCAPE",
                                "configured Environment workspace root exceeds the execution grant",
                                details={
                                    "next": "use an authorized workspace-scoped execution or select a definition inside this project"
                                },
                            )
                    if record.scope == "project":
                        # A project sandbox cannot name its host workspace
                        # parent. Control supplies that path only when the
                        # selected Environment definition itself names exactly
                        # this granted project. Environment then performs its
                        # normal durable principal/campaign/context selection,
                        # whether or not the caller already knows campaign_id.
                        repositories = (
                            scope.get("repositories")
                            if isinstance(scope, dict)
                            else None
                        )
                        if not self._project_entry_scope_is_authorized(
                            definition, definition_path, repositories, record,
                            self.config.repositories,
                            owner_grants=self.config.environment_scope_grants,
                            campaign_id=self._single_option_value(
                                translated, "--campaign-id",
                            ),
                        ):
                            raise ControlError(
                                "ENVIRONMENT_AUTHORITY_DENIED",
                                "project-scoped Environment entry may select only its granted repository, explicitly owner-granted writable siblings, and declared protected toolchains",
                                details={"repository": record.host_root.name},
                            )
                        if definition.get("workspace_root", ".") not in (None, "", "."):
                            raise ControlError(
                                "ENVIRONMENT_AUTHORITY_DENIED",
                                "project-scoped Environment entry cannot override the owner-mapped workspace root",
                                details={"repository": record.host_root.name},
                            )
                        if definition_path is not None and not any(
                            item == "--definition" or item.startswith("--definition=")
                            for item in translated
                        ):
                            # The CLI would otherwise search from its explicit
                            # workspace argument (the Projects root), skipping
                            # the project-local definition found from the
                            # granted checkout. Pass the exact owner-validated
                            # file so entry selects the intended local scope.
                            translated.extend(["--definition", str(definition_path)])
                        configured_root = Path(self.config.workspace_root).expanduser().resolve()
                        project_root = record.host_root.expanduser().resolve(strict=True)
                        if project_root.parent != configured_root:
                            raise ControlError(
                                "ENVIRONMENT_WORKSPACE_ESCAPE",
                                "project grant is not an immediate child of the configured workspace",
                            )
                        entry_workspace = configured_root
                        if (isinstance(scope, dict)
                                and scope.get("kind") == "campaign"):
                            # A project campaign definition may live in an
                            # isolated directory inside the granted checkout.
                            # The authorizer above proves that this root
                            # contains only the granted repository, so keep
                            # discovery inside that campaign instead of
                            # widening it to every workspace checkout.
                            entry_workspace = definition_path.parent.resolve(strict=True)
                        translated.extend(["--workspace", str(entry_workspace)])
        elif command == "claims":
            for option in ("--worktree",):
                map_path_option(option, allow_workspace_worktree=True)
        elif command == "retire":
            has_inventory = any(item == "--inventory"
                                or item.startswith("--inventory=") for item in argv)
            has_prune = any(item == "--prune" or item.startswith("--prune=")
                            for item in argv)
            has_targets = any(
                item in {"--branch", "--worktree"}
                or item.startswith("--branch=") or item.startswith("--worktree=")
                for item in argv
            )
            has_dry_run = "--dry-run" in argv
            if (argv.count("--dry-run") > 1
                    or any(item.startswith("--dry-run=") for item in argv)):
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "--dry-run is a flag and may appear at most once",
                )
            canonical_values: list[str] = []
            repository_values: list[str] = []
            branch_values: list[str] = []
            worktree_values: list[str] = []
            if has_inventory:
                mutation_targets = has_prune or has_targets
                if (argv.count("--inventory") != 1 or not has_dry_run or mutation_targets
                        or any(item.startswith("--inventory=") for item in argv)):
                    raise ControlError(
                        "ENVIRONMENT_AUTHORITY_DENIED",
                        "retirement inventory remains read-only and requires --dry-run",
                        details={"required": ["--inventory", "--dry-run"]},
                    )
                allowed = {"--repository", "--canonical", "--inventory", "--dry-run"}
            else:
                if has_prune:
                    raise ControlError(
                        "ENVIRONMENT_AUTHORITY_DENIED",
                        "Control does not expose worktree metadata pruning",
                    )
                if not has_targets:
                    raise ControlError(
                        "ENVIRONMENT_RPC_INVALID_REQUEST",
                        "retirement requires one or more branch or worktree targets",
                    )
                if record.scope != "project":
                    raise ControlError(
                        "ENVIRONMENT_AUTHORITY_DENIED",
                        "retirement mutations require an exact project grant",
                    )
                allowed = {"--repository", "--canonical", "--branch", "--worktree", "--dry-run"}

            index = 2
            if (len(argv) < 2
                    or not re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", argv[1])):
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "retirement requires one Environment session identity",
                )
            while index < len(argv):
                item = argv[index]
                if item in {"--dry-run", "--inventory"}:
                    index += 1
                    continue
                option = item.split("=", 1)[0] if item.startswith("--") else ""
                if option in {"--dry-run", "--inventory"}:
                    raise ControlError(
                        "ENVIRONMENT_RPC_INVALID_REQUEST",
                        f"{option} does not accept a value",
                    )
                if option not in allowed:
                    raise ControlError(
                        "ENVIRONMENT_AUTHORITY_DENIED",
                        "retirement arguments exceed the exposed operation contract",
                    )
                if "=" in item:
                    value = item.split("=", 1)[1]
                    index += 1
                else:
                    if index + 1 >= len(argv):
                        raise ControlError(
                            "ENVIRONMENT_RPC_INVALID_REQUEST", f"{option} needs a value"
                        )
                    value = argv[index + 1]
                    index += 2
                if not value or value.startswith("--") or "\x00" in value:
                    raise ControlError(
                        "ENVIRONMENT_RPC_INVALID_REQUEST", f"{option} has an invalid value"
                    )
                {
                    "--repository": repository_values,
                    "--canonical": canonical_values,
                    "--branch": branch_values,
                    "--worktree": worktree_values,
                }[option].append(value)

            if len(repository_values) != 1 or len(canonical_values) > 1:
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "retirement requires one repository and at most one canonical ref",
                )
            if len(branch_values) + len(worktree_values) > 16:
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "retirement target count exceeds the bounded limit of 16",
                )
            if any(value.startswith("-") for value in branch_values + worktree_values):
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "retirement target values cannot be command options",
                )

            canonical = canonical_values[0] if canonical_values else "origin/main"
            if canonical not in {"origin/main", "origin/master", "main", "master"}:
                raise ControlError(
                    "ENVIRONMENT_AUTHORITY_DENIED",
                    "retirement canonical ref is not exposed",
                )

            repository = self._map_retirement_repository(repository_values[0])
            if not has_inventory:
                scoped_repository = record.host_root.expanduser().resolve(strict=True)
                if repository != scoped_repository:
                    raise ControlError(
                        "ENVIRONMENT_AUTHORITY_DENIED",
                        "retirement mutation must target the repository granted to this execution",
                        details={"repository": scoped_repository.name},
                    )
                map_path_option("--worktree")
                worktree_paths: list[Path] = []
                index = 0
                while index < len(translated):
                    item = translated[index]
                    if item == "--worktree" and index + 1 < len(translated):
                        worktree_paths.append(Path(translated[index + 1]).resolve(strict=False))
                        index += 2
                        continue
                    if item.startswith("--worktree="):
                        worktree_paths.append(
                            Path(item.split("=", 1)[1]).resolve(strict=False)
                        )
                    index += 1
                for path in worktree_paths:
                    if path != scoped_repository and scoped_repository not in path.parents:
                        raise ControlError(
                            "ENVIRONMENT_WORKSPACE_ESCAPE",
                            "retirement worktree must remain inside the granted project",
                        )

            index = 0
            while index < len(translated):
                item = translated[index]
                if item == "--repository":
                    translated[index + 1] = str(repository)
                    index += 2
                    continue
                if item.startswith("--repository="):
                    translated[index] = "--repository=" + str(repository)
                index += 1
        return translated

    @staticmethod
    def _project_entry_scope_is_authorized(
        definition: Any,
        definition_path: Path | None,
        repositories: Any,
        record: _GrantRecord,
        repository_directories: Any = None,
        *,
        owner_grants: Any = None,
        campaign_id: str | None = None,
        project_root: Path | None = None,
    ) -> bool:
        """Allow one selected project's checkout and exact declared dependencies.

        Extra protected roots remain read-only dependencies declared either as
        test/provider toolchains or consumed provider contracts in the
        project's own manifest. Extra writable roots require both explicit
        Work Intent membership and an exact repository grant for the selected
        campaign. Explicit campaign roots inside the granted checkout are
        allowed only when they contain that checkout alone.
        """
        try:
            authorized_project_root = (
                project_root if project_root is not None else record.host_root
            ).expanduser().resolve(strict=True)
            repository = project_repository_identity(
                authorized_project_root,
                repository_directories=repository_directories,
            )
        except (ControlError, OSError):
            return False
        if not isinstance(definition, dict) or not isinstance(definition_path, Path):
            return False
        try:
            resolved_definition_path = definition_path.resolve(strict=False)
            resolved_definition_path.relative_to(authorized_project_root)
        except (OSError, ValueError):
            return False
        scope = definition.get("workspace_scope")
        intent = definition.get("intent")
        if isinstance(scope, dict) and scope.get("kind") == "campaign":
            return EnvironmentRPCServer._project_campaign_root_is_authorized(
                definition,
                definition_path,
                repository,
                authorized_project_root,
                repository_directories,
            )
        if repositories == [repository]:
            return True
        if not isinstance(scope, dict) or not isinstance(intent, dict):
            return False
        if (
            not isinstance(repositories, list)
            or len(repositories) > 32
            or any(not isinstance(item, str) or not item for item in repositories)
        ):
            return False
        if len(set(repositories)) != len(repositories):
            return False
        if (
            not isinstance(scope, dict)
            or scope.get("kind") != "workspace"
            or not isinstance(intent, dict)
        ):
            return False
        selected = set(repositories)
        extras = selected - {repository}
        if repository not in selected or not extras:
            return False
        intent_repositories = intent.get("repositories")
        if (
            not isinstance(intent_repositories, list)
            or not intent_repositories
            or len(set(item for item in intent_repositories if isinstance(item, str)))
            != len(intent_repositories)
            or any(not isinstance(item, str) or not item for item in intent_repositories)
            or repository not in intent_repositories
        ):
            return False
        writable_extras = set(intent_repositories) - {repository}
        protected = intent.get("protected_repositories")
        if (
            not isinstance(protected, list)
            or any(not isinstance(item, str) or not item for item in protected)
            or len(set(protected)) != len(protected)
            or writable_extras & set(protected)
            or writable_extras | set(protected) != extras
        ):
            return False

        if writable_extras:
            campaign_approvals = (
                owner_grants.get(campaign_id)
                if isinstance(owner_grants, dict) and isinstance(campaign_id, str)
                else None
            )
            if not isinstance(campaign_approvals, dict) or not writable_extras <= set(
                campaign_approvals
            ):
                return False

        manifest_path = authorized_project_root / ".mncs" / "project.json"
        if manifest_path.is_symlink() or not manifest_path.is_file():
            return False
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return False
        contracts = manifest.get("contracts", {}) if isinstance(manifest, dict) else {}
        if not isinstance(contracts, dict):
            return False
        provides, tests = contracts.get("provides", []), contracts.get("tests", [])
        consumes = contracts.get("consumes", [])
        if (not isinstance(provides, list) or not isinstance(tests, list)
                or not isinstance(consumes, list)):
            return False
        invocations = [row.get("invocation") for row in provides if isinstance(row, dict)]
        invocations.extend(row.get("command") for row in tests if isinstance(row, dict))
        declared_toolchains: set[str] = set()
        for invocation in invocations:
            if not isinstance(invocation, dict):
                continue
            candidates: list[Any] = []
            if "toolchain" in invocation:
                candidates.append(invocation["toolchain"])
            toolchains = invocation.get("toolchains")
            if isinstance(toolchains, dict):
                candidates.extend(toolchains.values())
            for candidate in candidates:
                if not isinstance(candidate, dict):
                    continue
                toolchain_repository = candidate.get("repository")
                if isinstance(toolchain_repository, str) and toolchain_repository:
                    declared_toolchains.add(toolchain_repository)
        declared_toolchains.discard(repository)
        declared_consumed_providers: set[str] = set()
        contract_identities = [
            row.get("contract")
            for row in consumes
            if isinstance(row, dict) and isinstance(row.get("contract"), str)
        ]
        for dependency in extras:
            if any(
                identity.startswith(dependency + separator)
                for identity in contract_identities
                for separator in (":", ".")
            ):
                declared_consumed_providers.add(dependency)
        return set(protected) <= declared_toolchains | declared_consumed_providers

    @staticmethod
    def _single_option_value(argv: list[str], option: str) -> str | None:
        """Return one unambiguous option value from a validated argv vector."""
        values: list[str] = []
        index = 0
        while index < len(argv):
            item = argv[index]
            if item == option:
                if index + 1 >= len(argv):
                    return None
                values.append(argv[index + 1])
                index += 2
                continue
            if item.startswith(option + "="):
                values.append(item[len(option) + 1 :])
            index += 1
        return values[0] if len(values) == 1 and values[0] else None

    @staticmethod
    def _project_campaign_root_is_authorized(
        definition: dict[str, Any],
        definition_path: Path,
        repository: str,
        host_root: Path,
        repository_directories: Any = None,
    ) -> bool:
        """Keep explicit campaign entry inside one granted checkout.

        Campaign scopes without a repository list normally discover beneath
        their definition's directory. A project grant may use that form only
        when the intent names exactly the granted repository and the scoped
        directory contains exactly one immediate Git checkout with that
        repository's alias.
        """
        scope = definition.get("workspace_scope")
        intent = definition.get("intent")
        if (not isinstance(scope, dict)
                or scope.get("kind") != "campaign"
                or scope.get("selection") != "explicit"
                or set(scope) - {"kind", "selection", "max_directories"}
                or not isinstance(intent, dict)
                or intent.get("repositories") != [repository]
                or definition.get("workspace_provider")
                or definition.get("managed_checkouts") is not None
                or definition.get("workspace_root", ".") not in (None, "", ".")):
            return False

        max_directories = scope.get("max_directories", 1)
        if (type(max_directories) is not int
                or max_directories < 1
                or max_directories > 4):
            return False

        protected = intent.get("protected_repositories", [])
        if (not isinstance(protected, list)
                or len(set(item for item in protected if isinstance(item, str)))
                != len(protected)
                or any(not isinstance(item, str) or not item
                       or item in (".", "..") or Path(item).name != item
                       or "/" in item or "\\" in item
                       for item in protected)):
            return False

        project_root = host_root.expanduser().resolve(strict=True)
        if definition_path.is_symlink() or definition_path.parent.is_symlink():
            return False
        campaign_root = definition_path.parent.resolve(strict=True)
        try:
            campaign_root.relative_to(project_root)
        except ValueError:
            return False
        if campaign_root == project_root or (campaign_root / ".git").exists():
            return False

        try:
            checkouts = [
                child for child in campaign_root.iterdir()
                if child.is_dir() and not child.is_symlink()
                and (child / ".git").exists()
            ]
        except OSError:
            return False
        if len(checkouts) != 1:
            return False
        checkout = checkouts[0]
        if (checkout / ".git").is_symlink():
            return False
        try:
            checkout.resolve(strict=True).relative_to(project_root)
        except (OSError, ValueError):
            return False
        try:
            checkout_identity = project_repository_identity(
                checkout, require_manifest=checkout.name != repository,
                repository_directories=repository_directories,
            )
        except ControlError:
            return False
        return (
            checkout_identity == repository
            and checkout.resolve(strict=True).parent == campaign_root
        )

    def _validated_project_entry_context(
        self,
        record: _GrantRecord,
        repository: str,
        definition_id: Any,
        workspace_root: Any,
        definition_source: Any,
    ) -> tuple[str, str] | None:
        """Return an entry context only when its root is owner-mapped.

        Standard entries use the configured workspace root. An explicit
        single-repository campaign may use its nested root after Control
        revalidates the exact Environment definition and checkout inventory.
        This lets the subsequent lifecycle operation remain bound to the
        context Environment just entered without broadening the project grant.
        """
        if (not isinstance(definition_id, str)
                or not re.fullmatch(r"env_[0-9a-f]{16}", definition_id)
                or not isinstance(workspace_root, str)
                or not workspace_root):
            return None
        try:
            configured_root = Path(self.config.workspace_root).expanduser().resolve(
                strict=True
            )
        except OSError:
            return None
        if workspace_root == str(configured_root):
            return definition_id, workspace_root
        if record.scope != "project" or not isinstance(definition_source, str):
            return None

        source_path = Path(definition_source).expanduser()
        if not source_path.is_absolute():
            return None
        try:
            source_stat = source_path.lstat()
            if not stat.S_ISREG(source_stat.st_mode):
                return None
            definition_path = source_path.resolve(strict=True)
            project_root = record.host_root.expanduser().resolve(strict=True)
            definition_path.relative_to(project_root)
            if source_path.parent.is_symlink():
                return None
            definition = json.loads(definition_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return None
        if not isinstance(definition, dict):
            return None
        try:
            authorized_campaign_root = self._project_campaign_root_is_authorized(
                definition, definition_path, repository, project_root,
                self.config.repositories,
            )
        except (OSError, RuntimeError, TypeError, ValueError):
            return None
        if not authorized_campaign_root:
            return None

        try:
            campaign_root = definition_path.parent.resolve(strict=True)
            identity_loader = getattr(self.environment_service, "_pkg", None)
            package = identity_loader() if callable(identity_loader) else None
            identity_function = getattr(
                getattr(package, "identity", None), "environment_id", None,
            )
            if (workspace_root != str(campaign_root)
                    or not callable(identity_function)
                    or identity_function(definition) != definition_id):
                return None
        except Exception:
            # Entry is already durable. Failure to validate an optional
            # selection projection must leave the execution unbound, not turn
            # that successful entry into an ambiguous tool result.
            return None
        return definition_id, workspace_root

    def _authorize_worktree_prepare_invocation(
        self, argv: list[str], record: _GrantRecord,
    ) -> None:
        """Route the already exposed typed provider contract, without shell argv.

        Environment checks effect-repository rights before dispatch; GitService
        owns registered-checkout, branch, cleanliness and ref safety.
        """
        if (record.scope != "project"
                or self._project_repository(record) != "mncs-control-mcp"
                or record.bound_session_id != argv[1]):
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "worktree preparation requires the selected Control project session",
            )
        if (len(argv) != 11 or argv[3] != "--effect-repository"
                or argv[5:8] != ["--", "prepare", "--workspace-root"]
                or argv[9] != "--requests-json"
                or argv[8] != str(self.config.workspace_root.expanduser().resolve())):
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "worktree preparation requires its fixed workspace and typed request",
            )
        try:
            requests = json.loads(argv[10])
        except (TypeError, ValueError) as error:
            raise ControlError("ENVIRONMENT_RPC_INVALID_REQUEST", "invalid worktree request") from error
        if (not isinstance(requests, list) or len(requests) != 1
                or not isinstance(requests[0], dict)
                or set(requests[0]) != {"repository", "name", "branch", "source_ref"}
                or any(not isinstance(value, str) or not value or len(value) > 256
                       for value in requests[0].values())
                or requests[0]["repository"] != argv[4]
                or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", argv[4]) is None):
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED", "worktree request must match its exact effect repository",
            )

    def _authorize_fabric_capability_refresh_invocation(
        self, argv: list[str], record: _GrantRecord,
    ) -> None:
        """Admit the fixed Control-owned observation provider for one session.

        Environment resolves the binding and checks invoke authority. Control
        keeps the transport narrow: a project grant, its exact selected
        session, and no caller arguments beyond the capability identity.
        """
        if (record.scope != "project"
                or len(argv) != 3
                or record.bound_session_id != argv[1]):
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "Fabric capability refresh requires one selected project session and fixed invocation",
            )

    def _authorize_project_verification_invocation(
        self, argv: list[str], record: _GrantRecord,
    ) -> bool:
        """Allow one repository's own fixed verification capabilities.

        The stable CLI bridge must let a project run its declared bounded
        checks without adding every new verification name to Control's
        deployment allowlist. The capability remains bound to the selected
        session and the project grant; Environment resolves the descriptor,
        effects, and writable repository authority before it starts a provider.
        Raw argv and cross-project providers are deliberately excluded.
        """
        if record.scope != "project" or len(argv) < 3:
            return False
        repository = self._project_repository(record)
        if repository == "mncs-test" and argv[2] == "mncs-test:canonical-vm-tests":
            if len(argv) != 3:
                raise ControlError(
                    "ENVIRONMENT_AUTHORITY_DENIED",
                    "the canonical Test VM capability uses only its declared invocation",
                    details={"capability": argv[2]},
                )
            if record.bound_session_id != argv[1]:
                raise ControlError(
                    "ENVIRONMENT_AUTHORITY_DENIED",
                    "canonical Test VM invocation requires the session selected by this grant's authenticated continuation",
                    details={"next": "run project continuation and use its selected session"},
                )
            return True
        capability = argv[2]
        prefixes = (
            f"{repository}:verification-executor/",
            f"{repository}:test/",
        )
        prefix = next((candidate for candidate in prefixes
                       if capability.startswith(candidate)), None)
        if prefix is None:
            return False
        name = capability[len(prefix):]
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,159}", name):
            return False
        if len(argv) != 3:
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "project verification invokes only its fixed declared arguments",
                details={"capability": capability},
            )
        if record.bound_session_id != argv[1]:
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "project verification requires the session selected by this grant's authenticated continuation",
                details={"next": "run project continuation and use its selected session"},
            )
        return True

    def _authorize_compiler_loop_invocation(
        self, argv: list[str], record: _GrantRecord,
    ) -> None:
        """Expose only the selected session's exact typed Compiler evidence flow."""
        capability = argv[2]
        if record.bound_session_id != argv[1]:
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "Compiler integration invocation requires the session selected by this grant's authenticated continuation",
                details={"next": "run project continuation and use its selected session"},
            )
        if capability == "mncs-forge:provider-artifact-execution":
            allowed = len(argv) == 3
        elif (capability == "mncs-system-monitor:system-resource-sample"
              and len(argv) == 3):
            allowed = True
        elif capability == "mncs-system-monitor:system-resource-sample":
            expected = [
                "invoke", argv[1], capability, "--input-artifact", "forge-receipt",
                "mncs-forge:provider-artifact-execution",
            ]
            allowed = (
                len(argv) == 8
                and argv[:6] == expected
                and re.fullmatch(r"cap_[0-9a-f]{16}", argv[6]) is not None
                and argv[7] == "forge-execution-receipt.json"
            )
        elif capability == "mncs-forge:compiler-vm-scheduled-work":
            expected = [
                "invoke", argv[1], capability, "--input-artifact", "automation-decision",
                "mncs-automation:automation-resource-headroom-evaluation",
            ]
            allowed = (
                len(argv) == 13
                and argv[:6] == expected
                and re.fullmatch(r"cap_[0-9a-f]{16}", argv[6]) is not None
                and argv[7] == "resource-headroom-decision.json"
                and argv[8:10] == ["--input-artifact", "forge-receipt"]
                and argv[10] == "mncs-forge:provider-artifact-execution"
                and re.fullmatch(r"cap_[0-9a-f]{16}", argv[11]) is not None
                and argv[12] == "forge-execution-receipt.json"
            )
        else:
            allowed = False
        if not allowed:
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "Compiler integration invocation exceeds its typed artifact contract",
                details={"capability": capability},
            )

    def _authorize_native_application_build_invocation(
        self, argv: list[str], record: _GrantRecord,
    ) -> None:
        """Expose Compiler's bounded request-file contract to its own session."""
        environment_project = self.config.repositories.get(
            "environment", "mncs-environment"
        )
        compiler_project = self.config.repositories.get(
            "compiler", "mncs-compiler"
        )
        allowed = (
            record.scope == "project"
            and self._project_repository(record) in {
                environment_project, compiler_project,
            }
            and record.bound_session_id == argv[1]
            and len(argv) == 6
            and argv[:5] == [
                "invoke", argv[1], "mncs-compiler:native-application-build",
                "--", "--request-file",
            ]
            and _safe_relative_request_file_path(argv[5])
            and argv[5].endswith(".json")
        )
        if not allowed:
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "Compiler application build requires one selected Environment or Compiler session and a relative JSON request path",
                details={"capability": "mncs-compiler:native-application-build"},
            )

    def _authorize_native_application_execution_invocation(
        self, argv: list[str], record: _GrantRecord,
    ) -> None:
        """Admit the exact Store build artifact and one bounded typed VM call."""
        environment_project = self.config.repositories.get(
            "environment", "mncs-environment"
        )
        compiler_project = self.config.repositories.get(
            "compiler", "mncs-compiler"
        )
        prefix = [
            "invoke", argv[1] if len(argv) > 1 else "",
            "mncs-forge:native-application-execution",
            "--effect-repository", compiler_project,
            "--input-artifact", "native-application-build",
            "mncs-compiler:native-application-build",
        ]
        encoded_call = argv[12] if len(argv) > 12 else ""
        canonical_call = False
        if len(encoded_call.encode("utf-8")) <= 32768:
            try:
                call = json.loads(encoded_call)
                canonical = canonical_native_application_call(call)
                canonical_call = canonical == encoded_call
            except (TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError):
                canonical_call = False
        allowed = (
            record.scope == "project"
            and self._project_repository(record) in {
                environment_project, compiler_project,
            }
            and record.bound_session_id == argv[1]
            and len(argv) == 13
            and argv[:8] == prefix
            and re.fullmatch(r"cap_[0-9a-f]{16}", argv[8]) is not None
            and argv[9] == "native-application-build.json"
            and argv[10:12] == ["--", "--call-json"]
            and canonical_call
        )
        if not allowed:
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "Forge native application execution requires the exact Compiler build artifact and bounded typed arguments",
                details={"capability": "mncs-forge:native-application-execution"},
            )

    def _authorize_resource_headroom_invocation(
        self, argv: list[str], record: _GrantRecord,
    ) -> None:
        """Admit one typed Monitor-artifact to Automation evaluation request."""
        if record.bound_session_id != argv[1]:
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "resource-headroom evaluation requires the session selected by this grant's authenticated continuation",
                details={"next": "run project continuation and use its selected session"},
            )
        required_prefix = [
            "invoke",
            argv[1] if len(argv) > 1 else "",
            "mncs-automation:automation-resource-headroom-evaluation",
            "--input-artifact",
            "monitor-sample",
            "mncs-system-monitor:system-resource-sample",
        ]
        if (len(argv) != 25 or argv[:6] != required_prefix
                or re.fullmatch(r"cap_[0-9a-f]{16}", argv[6]) is None
                or argv[7] != "system-resource-sample.json"
                or argv[8] != "--"):
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "resource-headroom evaluation requires the bounded System Monitor Store artifact",
                details={"required": [
                    "invoke", "<selected-session>",
                    "mncs-automation:automation-resource-headroom-evaluation",
                    "--input-artifact monitor-sample",
                    "mncs-system-monitor:system-resource-sample",
                    "<capability-binding-id> system-resource-sample.json",
                    "--", "<bounded resource-evaluation parameters>",
                ]},
            )

        option_names = [
            "--input-name",
            "--measurement-execution",
            "--measurement-subject-identity",
            "--intent-identity",
            "--requested-memory-bytes",
            "--measurement-scale-percent",
            "--minimum-host-headroom-bytes",
            "--max-age-ms",
        ]
        values = argv[10::2]
        if argv[9::2] != option_names or len(values) != len(option_names):
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "resource-headroom evaluation arguments exceed the typed operation contract",
            )
        (input_name, measurement_execution, subject_identity, intent_identity,
         requested_memory, scale_percent, minimum_headroom, max_age) = values
        identity_pattern = r"[A-Za-z0-9][A-Za-z0-9._:-]{0,159}"
        if (input_name != "monitor-sample"
                or re.fullmatch(identity_pattern, measurement_execution) is None
                or re.fullmatch(identity_pattern, subject_identity) is None
                or re.fullmatch(identity_pattern, intent_identity) is None):
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "resource-headroom identities are malformed",
            )
        number_pattern = r"(?:0|[1-9][0-9]{0,18})"
        numeric_values: list[int] = []
        for value in (requested_memory, scale_percent, minimum_headroom, max_age):
            if re.fullmatch(number_pattern, value) is None:
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "resource-headroom numeric parameters must be bounded unsigned integers",
                )
            numeric_values.append(int(value))
        requested_bytes, scale, host_reserve, maximum_age = numeric_values
        if (not 0 < requested_bytes <= 2**63 - 1
                or not 100 <= scale <= 500
                or not 0 <= host_reserve <= 2**63 - 1
                or not 0 <= maximum_age <= 86_400_000):
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "resource-headroom numeric parameters exceed their declared bounds",
            )

    def _authorize_campaign_state_argv(
        self, argv: list[str], record: _GrantRecord,
    ) -> None:
        """Expose only a bounded page read for the authenticated Environment session."""
        if (len(argv) < 2
                or not re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", argv[1])):
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "campaign-state requires one Environment session identity",
            )
        if record.scope != "project":
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "campaign-state paging requires an authenticated project grant",
            )
        if record.bound_session_id != argv[1]:
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "campaign-state paging requires the session selected by this project's authenticated continuation",
                details={
                    "session_id": argv[1],
                    "selected_session_id": record.bound_session_id,
                    "next": "run project continuation and read only its selected session",
                },
            )

        seen: set[str] = set()
        index = 2
        while index < len(argv):
            option = argv[index]
            if option not in {"--evidence-offset", "--evidence-limit"}:
                raise ControlError(
                    "ENVIRONMENT_AUTHORITY_DENIED",
                    "campaign-state exposes only bounded evidence page arguments",
                    details={"allowed": ["--evidence-offset", "--evidence-limit"]},
                )
            key = option.removeprefix("--evidence-")
            if key in seen or index + 1 >= len(argv):
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    f"{option} must be supplied once with an integer value",
                )
            raw_value = argv[index + 1]
            if not re.fullmatch(r"[0-9]{1,10}", raw_value):
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    f"{option} must be a nonnegative integer",
                )
            value = int(raw_value)
            if key == "limit" and not 1 <= value <= MAX_CAMPAIGN_EVIDENCE_PAGE:
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    f"--evidence-limit must be between 1 and {MAX_CAMPAIGN_EVIDENCE_PAGE}",
                )
            seen.add(key)
            index += 2

    def _authorize_session_updates_argv(
        self, argv: list[str], record: _GrantRecord,
    ) -> None:
        """Expose only a cursor-bounded read of this grant's selected session."""
        if (len(argv) < 2
                or not re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", argv[1])):
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "updates requires one Environment session identity",
            )
        if record.scope != "project":
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "session updates require an authenticated project grant",
            )
        if record.bound_session_id != argv[1]:
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "session updates are limited to the session selected by this project's authenticated continuation",
                details={
                    "session_id": argv[1],
                    "selected_session_id": record.bound_session_id,
                    "next": "run project continuation and inspect only its selected session",
                },
            )

        seen: set[str] = set()
        index = 2
        while index < len(argv):
            option = argv[index]
            if option != "--since":
                raise ControlError(
                    "ENVIRONMENT_AUTHORITY_DENIED",
                    "session updates expose only a read-only cursor argument",
                    details={"allowed": ["--since"]},
                )
            if option in seen or index + 1 >= len(argv):
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "--since must be supplied once with an integer value",
                )
            raw_value = argv[index + 1]
            if not re.fullmatch(r"[0-9]{1,10}", raw_value):
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "--since must be a nonnegative integer",
                )
            if int(raw_value) > 2**31 - 1:
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "--since exceeds the supported range",
                )
            seen.add(option)
            index += 2

    def _authorize_project_projection_apply_argv(
        self, argv: list[str], record: _GrantRecord,
    ) -> None:
        """Expose one exact projection application for the selected project session."""
        if (len(argv) != 4
                or argv[0] != "projections"
                or not re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", argv[1])
                or argv[2] != "--apply"
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}", argv[3])):
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "projection application requires one exact projection identity and no other arguments",
            )
        if record.scope != "project":
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "projection application requires an authenticated project grant",
            )
        if record.bound_session_id != argv[1]:
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "projection application requires this project's selected session",
                details={
                    "session_id": argv[1],
                    "selected_session_id": record.bound_session_id,
                    "next": "run project continuation and select its exact session",
                },
            )

    def _authorize_environmental_capability_projection_argv(
        self, argv: list[str], record: _GrantRecord,
    ) -> None:
        """Expose only the bounded read-only environmental-capability view."""
        if (len(argv) < 2
                or not re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", argv[1])):
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "environmental-capability projection requires one Environment session identity",
            )
        if record.scope != "project":
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "environmental-capability projection requires an authenticated project grant",
            )
        if record.bound_session_id != argv[1]:
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "environmental-capability projection requires this project's selected session",
                details={
                    "session_id": argv[1],
                    "selected_session_id": record.bound_session_id,
                    "next": "run project continuation and query only its selected session",
                },
            )

        allowed = {
            "--interpret", "--history-pages", "--evidence-offset", "--evidence-limit",
            "--session-event-before-sequence", "--session-event-limit",
        }
        seen: set[str] = set()
        interpretation = None
        index = 2
        while index < len(argv):
            option = argv[index]
            if option not in allowed:
                raise ControlError(
                    "ENVIRONMENT_AUTHORITY_DENIED",
                    "environmental-capability projection exposes only its bounded read arguments",
                    details={"allowed": sorted(allowed)},
                )
            if option in seen or index + 1 >= len(argv):
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    f"{option} must be supplied once with a value",
                )
            raw_value = argv[index + 1]
            if option == "--interpret":
                if raw_value != "environmental-capability":
                    raise ControlError(
                        "ENVIRONMENT_AUTHORITY_DENIED",
                        "Control exposes only the environmental-capability interpretation",
                    )
                interpretation = raw_value
            else:
                if not re.fullmatch(r"[0-9]{1,10}", raw_value):
                    raise ControlError(
                        "ENVIRONMENT_RPC_INVALID_REQUEST",
                        f"{option} must be a nonnegative integer",
                    )
                value = int(raw_value)
                if (option == "--history-pages"
                        and not 1 <= value <= MAX_ENVIRONMENTAL_PROJECTION_HISTORY_PAGES):
                    raise ControlError(
                        "ENVIRONMENT_RPC_INVALID_REQUEST",
                        f"--history-pages must be between 1 and {MAX_ENVIRONMENTAL_PROJECTION_HISTORY_PAGES}",
                    )
                if (option == "--evidence-offset"
                        and value > 2**31 - 1):
                    raise ControlError(
                        "ENVIRONMENT_RPC_INVALID_REQUEST",
                        "--evidence-offset exceeds the supported range",
                    )
                if (option == "--session-event-before-sequence"
                        and not 1 <= value <= 2**31 - 1):
                    raise ControlError(
                        "ENVIRONMENT_RPC_INVALID_REQUEST",
                        "--session-event-before-sequence exceeds the supported range",
                    )
                if (option == "--evidence-limit"
                        and not 1 <= value <= MAX_ENVIRONMENTAL_PROJECTION_EVIDENCE_PAGE):
                    raise ControlError(
                        "ENVIRONMENT_RPC_INVALID_REQUEST",
                        f"--evidence-limit must be between 1 and {MAX_ENVIRONMENTAL_PROJECTION_EVIDENCE_PAGE}",
                    )
                if (option == "--session-event-limit"
                        and not 1 <= value <= MAX_ENVIRONMENTAL_PROJECTION_SESSION_EVENT_PAGE):
                    raise ControlError(
                        "ENVIRONMENT_RPC_INVALID_REQUEST",
                        "--session-event-limit must be between 1 and "
                        f"{MAX_ENVIRONMENTAL_PROJECTION_SESSION_EVENT_PAGE}",
                    )
            seen.add(option)
            index += 2
        if interpretation != "environmental-capability":
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "Control exposes only the environmental-capability interpretation",
            )

    def _perform_claim_recovery(
        self,
        recovery_request: dict[str, str | int],
        *,
        record: _GrantRecord,
        request_id: str,
        current_request_id: str | None = None,
    ) -> dict[str, Any]:
        """Fence the exact former owner, attest host liveness, then call Environment."""
        session_id = str(recovery_request["session_id"])
        owner_session_id = str(recovery_request["owner_session_id"])
        repository = str(recovery_request["repository"])
        source_scope = recovery_request.get("owner_scope")
        source_checkout = (
            str(source_scope.get("checkout"))
            if isinstance(source_scope, dict)
            and source_scope.get("kind") == "worktree"
            and isinstance(source_scope.get("checkout"), str)
            else None
        )
        claim_id = str(recovery_request["claim_id"])
        expected_version = int(recovery_request["expected_version"])
        campaign_id = str(recovery_request["campaign_id"])
        recovery_basis = str(recovery_request.get(
            "recovery_basis", "operator-approved-config",
        ))
        approval_reference = recovery_request.get("approval_reference")
        allow_persistent_codex_daemon = (
            recovery_basis == "operator-approved-config"
            and isinstance(approval_reference, str)
            and bool(approval_reference.strip())
        )
        approved_recovery_shell_markers = (
            (
                "claim-recover",
                session_id,
                campaign_id,
                claim_id,
                owner_session_id,
                str(expected_version),
            )
            if allow_persistent_codex_daemon else None
        )
        owner_consumer_id = str(recovery_request["owner_consumer_id"])
        liveness_request_id = current_request_id or request_id

        with self._lock:
            old_lock = self._session_locks.setdefault(owner_session_id, threading.RLock())
            if owner_session_id in self._fenced_sessions:
                raise ControlError(
                    "ENVIRONMENT_CLAIM_RECOVERY_ACTIVE",
                    "this former owner already has a recovery transition in progress",
                )
            self._fenced_sessions.add(owner_session_id)
        begin_repository_fence = getattr(
            self.process_manager, "begin_claim_recovery", None,
        )
        if not callable(begin_repository_fence):
            with self._lock:
                self._fenced_sessions.discard(owner_session_id)
            raise ControlError(
                "ENVIRONMENT_OWNER_LIVENESS_UNKNOWN",
                "Control cannot fence new project jobs during claim recovery",
            )
        try:
            if source_checkout is None:
                begin_repository_fence(repository)
            else:
                begin_repository_fence(repository, checkout=source_checkout)
        except ControlError:
            with self._lock:
                self._fenced_sessions.discard(owner_session_id)
            raise
        if not old_lock.acquire(blocking=False):
            self.process_manager.end_claim_recovery(repository)
            with self._lock:
                self._fenced_sessions.discard(owner_session_id)
            raise ControlError(
                "ENVIRONMENT_OWNER_EXECUTION_ACTIVE",
                "a former-owner Environment request is still active; claim recovery was refused",
                details={"owner_session_id": owner_session_id},
            )

        try:
            pkg = self.environment_service._pkg()
            store = self.environment_service._store(pkg)
            try:
                requester_snapshot = store.load_snapshot(session_id)
                owner_snapshot = store.load_snapshot(owner_session_id)
                latest = pkg.claims.active_claims(store.read_claims()).get(claim_id)
                if not isinstance(requester_snapshot, dict) or not isinstance(owner_snapshot, dict):
                    raise ControlError(
                        "ENVIRONMENT_SESSION_MISSING",
                        "the requester or former-owner Environment snapshot is unavailable",
                    )
                if ((requester_snapshot.get("campaign") or {}).get("identity") != campaign_id
                        or requester_snapshot.get("authenticated_principal_id") != record.principal_id):
                    raise ControlError(
                        "ENVIRONMENT_AUTHORITY_DENIED",
                        "the recovery requester no longer matches the authenticated campaign principal",
                    )
                owner_scope = latest.get("scope") if isinstance(latest, dict) else None
                target_scope = recovery_request.get("target_scope", owner_scope)
                if (not isinstance(latest, dict)
                        or latest.get("status") != "held"
                        or latest.get("version") != expected_version
                        or latest.get("repository") != repository
                        or latest.get("session_id") != owner_session_id
                        or latest.get("consumer_id") != owner_consumer_id
                        or not isinstance(owner_scope, dict)
                        or owner_scope != recovery_request.get("owner_scope", owner_scope)
                        or not isinstance(target_scope, dict)
                        or pkg.claims.scopes_conflict(owner_scope, target_scope) is None):
                    raise ControlError(
                        "ENVIRONMENT_CLAIM_CONFLICT",
                        "canonical Store no longer contains the exact overlapping held claim generation",
                        details={"claim_id": claim_id, "expected_version": expected_version},
                    )
                if (recovery_basis == "same-principal-host-liveness"
                        and owner_snapshot.get("authenticated_principal_id")
                        != record.principal_id):
                    raise ControlError(
                        "ENVIRONMENT_AUTHORITY_DENIED",
                        "automatic claim recovery is limited to the same authenticated operator",
                    )
                if not pkg.claims._alive(latest):
                    raise ControlError(
                        "ENVIRONMENT_CLAIM_CONFLICT",
                        "the claim lease is no longer active",
                    )
            finally:
                store.close()

            before = self._recovery_liveness_snapshot(
                owner_session_id=owner_session_id,
                repository=repository,
                current_request_id=liveness_request_id,
                current_grant_id=record.grant_id,
                checkout=source_checkout,
                allow_persistent_codex_daemon=allow_persistent_codex_daemon,
                approved_recovery_shell_markers=approved_recovery_shell_markers,
            )
            if not before["process_complete"] or not before["services_complete"]:
                raise ControlError(
                    "ENVIRONMENT_OWNER_LIVENESS_UNKNOWN",
                    "Control could not complete its host-side process and user-service inspection",
                    details={"host_process_view": before["process_complete"],
                             "user_service_view": before["services_complete"],
                             "process_diagnostics": before.get(
                                 "process_diagnostics", {}
                             ),
                             "next": (
                                 "repair the incomplete host process or user-service observation, then retry the same claim acquisition"
                             )},
                )
            if (before["jobs"] or before["active_requests"]
                    or before["processes"] or before["services"]):
                raise ControlError(
                    "ENVIRONMENT_OWNER_EXECUTION_ACTIVE",
                    "host-side inspection found former-owner or repository execution that cannot be safely fenced",
                    details={
                        "owner_session_id": owner_session_id,
                        "active_jobs": before["jobs"],
                        "active_owner_requests": before["active_requests"],
                        "matching_processes": before["processes"],
                        "matching_user_services": before["services"],
                        "recovery_basis": recovery_basis,
                        "persistent_agent_exemption_enabled": (
                            allow_persistent_codex_daemon
                        ),
                        "approved_persistent_agent_hosts": len(
                            before.get("process_diagnostics", {}).get(
                                "operator_approved_resident_agent_hosts", [],
                            )
                        ),
                        "approved_persistent_agent_host_rejections": (
                            before.get("process_diagnostics", {}).get(
                                "operator_approved_resident_agent_host_rejections", [],
                            )
                        ),
                    },
                )

            revoked = self._revoke_owner_session_grants(owner_session_id)
            after = self._recovery_liveness_snapshot(
                owner_session_id=owner_session_id,
                repository=repository,
                current_request_id=liveness_request_id,
                current_grant_id=record.grant_id,
                checkout=source_checkout,
                allow_persistent_codex_daemon=allow_persistent_codex_daemon,
                approved_recovery_shell_markers=approved_recovery_shell_markers,
            )
            if (not after["process_complete"] or not after["services_complete"]
                    or after["jobs"] or after["grants"] or after["active_requests"]
                    or after["processes"] or after["services"]):
                raise ControlError(
                    "ENVIRONMENT_OWNER_LIVENESS_UNKNOWN",
                    "Control could not prove the former owner stayed fenced after grant revocation",
                    details={
                        "active_jobs": after["jobs"],
                        "remaining_owner_grants": len(after["grants"]),
                        "active_owner_requests": after["active_requests"],
                        "matching_processes": after["processes"],
                        "matching_user_services": after["services"],
                    },
                )

            host_observation: dict[str, Any] = {
                "schema_version": "mncs.control.host-execution-liveness/3",
                "observed_at": datetime.now(UTC).isoformat(timespec="seconds"),
                "host_boot_id": str(after["host_boot_id"]),
                "control_owner_pid": os.getpid(),
                "control_owner_start_ticks": self._proc_start_ticks(os.getpid()),
                "process_view": "host-procfs",
                "processes_examined": int(after["processes_examined"]),
                "same_uid_processes_examined": int(after["same_uid_processes_examined"]),
                "user_units_examined": int(after["user_units_examined"]),
                "active_jobs": len(after["jobs"]),
                "active_owner_grants": len(after["grants"]),
                "revoked_owner_grants": revoked,
                "active_owner_requests": int(after["active_requests"]),
                "current_request_processes_excluded": after[
                    "current_request_processes_excluded"
                ],
                "matching_processes": after["processes"],
                "matching_user_services": after["services"],
                "resident_services": after["resident_services"],
                "operator_approved_resident_agent_hosts": after[
                    "process_diagnostics"
                ].get("operator_approved_resident_agent_hosts", []),
                "complete": True,
            }
            if not isinstance(host_observation["control_owner_start_ticks"], str):
                raise ControlError(
                    "ENVIRONMENT_OWNER_LIVENESS_UNKNOWN",
                    "Control host process identity could not be established",
                )
            authorization: dict[str, Any] = {
                "schema_version": "mncs.environment.control-owner-claim-recovery/3",
                "campaign_id": campaign_id,
                "requester_session_id": session_id,
                "requester_principal_id": record.principal_id,
                "recovery_basis": recovery_basis,
                "operator_approval_reference": approval_reference,
                "claim_id": claim_id,
                "repository": repository,
                "expected_claim_version": expected_version,
                "owner_session_id": owner_session_id,
                "owner_consumer_id": owner_consumer_id,
                "owner_scope": owner_scope,
                "target_scope": target_scope,
                "host_observation": host_observation,
                "host_observation_digest": self._digest_object(host_observation),
            }
            authorization["authorization_id"] = self._digest_object({
                key: authorization[key]
                for key in (
                    "schema_version", "campaign_id", "requester_session_id",
                    "requester_principal_id", "recovery_basis",
                    "operator_approval_reference", "owner_scope", "target_scope",
                    "claim_id", "repository", "expected_claim_version",
                    "owner_session_id", "owner_consumer_id",
                )
            })
            result = self.environment_service.recover_claim(
                session_id=session_id,
                claim_id=claim_id,
                repository=repository,
                owner_session_id=owner_session_id,
                expected_version=expected_version,
                authorization=authorization,
                request_id=request_id,
                reason=str(recovery_request["reason"]),
            )
            return {
                **result,
                "host_liveness": host_observation,
                "revoked_owner_grants": revoked,
            }
        finally:
            old_lock.release()
            self.process_manager.end_claim_recovery(repository)
            with self._lock:
                self._fenced_sessions.discard(owner_session_id)

    @staticmethod
    def _digest_object(value: Any) -> str:
        return hashlib.sha256(json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")).hexdigest()

    def _authorize_claim_recovery_argv(
        self, argv: list[str], cwd: Path, record: _GrantRecord,
    ) -> dict[str, str | int]:
        """Admit only the exact owner-approved claim generation in Control config."""
        required = {
            "--campaign-id", "--claim-id", "--repository",
            "--owner-session-id", "--expected-version",
            "--approval-reference", "--reason",
        }
        selected = self._session_argument(argv)
        if selected is None:
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "claim recovery requires one Environment session identity",
            )
        session_position, session_id = selected
        normalized_argv = list(argv)
        normalized_argv.pop(session_position)
        normalized_argv.insert(1, session_id)
        if (not isinstance(argv, list) or not argv
                or normalized_argv[0] != "claim-recover"):
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "claim recovery requires one exact selected-session transition",
            )
        values: dict[str, str] = {}
        index = 2
        while index < len(normalized_argv):
            item = normalized_argv[index]
            if item.startswith("--") and "=" in item:
                option, value = item.split("=", 1)
                index += 1
            elif item in required and index + 1 < len(normalized_argv):
                option, value = item, normalized_argv[index + 1]
                index += 2
            else:
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "claim recovery arguments must use the bounded owner operation form",
                )
            if (option not in required or option in values
                    or not value or value.startswith("--") or "\x00" in value):
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    f"{option} has an invalid value",
                )
            values[option] = value
        if set(values) != required:
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "claim recovery requires every bounded owner operation field exactly once",
            )
        campaign_id = values["--campaign-id"]
        claim_id = values["--claim-id"]
        repository = values["--repository"]
        owner_session_id = values["--owner-session-id"]
        try:
            expected_version = int(values["--expected-version"])
        except ValueError as error:
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST", "claim recovery version is invalid"
            ) from error
        claim_id_pattern = re.compile(
            rf"claim:{re.escape(repository)}(?::(?:paths|worktree|project):[0-9a-f]{{12}})?"
        )
        if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,159}", campaign_id)
                or not claim_id_pattern.fullmatch(claim_id)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}", repository)
                or not re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", owner_session_id)
                or expected_version < 1):
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST", "claim recovery identity or generation is invalid"
            )
        environment_name = self.config.repositories.get("environment", "mncs-environment")
        workspace_root = Path(self.config.workspace_root).expanduser().resolve(strict=True)
        environment_root = workspace_root / environment_name
        project_root = record.host_root.resolve(strict=True)
        working_directory = cwd.resolve(strict=True)
        if (record.scope != "project" or project_root != environment_root
                or (working_directory != project_root
                    and project_root not in working_directory.parents)):
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "claim recovery is available only through the Environment project grant",
            )
        if record.bound_session_id != session_id:
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "claim recovery must use the session selected by this authenticated continuation",
            )
        approved = self.config.environment_claim_recovery_grants.get(campaign_id, {}).get(claim_id)
        expected = {
            "repository": repository,
            "claim_version": expected_version,
            "owner_session_id": owner_session_id,
            "requester_session_id": session_id,
            "approval_reference": values["--approval-reference"],
        }
        if not isinstance(approved, dict) or any(
            approved.get(key) != value for key, value in expected.items()
        ):
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "Control has no exact operator-approved recovery grant for this claim generation",
                details={"campaign_id": campaign_id, "claim_id": claim_id,
                         "repository": repository, "version": expected_version},
            )
        self._authorize_session(session_id, record.principal_id)
        pkg = self.environment_service._pkg()
        store = self.environment_service._store(pkg)
        try:
            snapshot = store.load_snapshot(session_id)
        finally:
            store.close()
        if ((snapshot.get("campaign") or {}).get("identity") != campaign_id
                or snapshot.get("authenticated_principal_id") != record.principal_id):
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "claim recovery campaign does not match the authenticated Environment session",
            )
        return {
            "session_id": session_id,
            "campaign_id": campaign_id,
            "claim_id": claim_id,
            "repository": repository,
            "owner_session_id": owner_session_id,
            "expected_version": expected_version,
            "approval_reference": values["--approval-reference"],
            "reason": values["--reason"],
            "owner_consumer_id": str(approved["owner_consumer_id"]),
        }

    def _prepare_verification_checkout(
        self, argv: list[str], cwd: Path, record: _GrantRecord,
    ) -> tuple[list[str], dict[str, Any]]:
        """Prepare one isolated checkout for the selected project's bound verification."""
        if (len(argv) != 3 or not re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", argv[1])
                or record.scope != "project" or record.host_root != cwd
                or record.bound_session_id != argv[1] or self.git_service is None
                or not self._authorize_project_verification_invocation(
                    ["invoke", argv[1], argv[2]], record,
                )):
            raise ControlError("ENVIRONMENT_AUTHORITY_DENIED",
                               "prepare-checkout requires an exact selected project verification")
        _, sid, capability = argv
        self._authorize_session(sid, record.principal_id)
        repo = self._project_repository(record, cwd=cwd)
        root = self.config.workspace_root.resolve(strict=True)
        if (cwd != root / repo or cwd.is_symlink()
                or self._configured_project_root(root, repo) != cwd):
            raise ControlError("ENVIRONMENT_WORKSPACE_ESCAPE", "verification requires the registered root")
        service = self.environment_service
        pkg = service._pkg()
        store = service._store(pkg)
        try:
            session = pkg.sessions.Session.open(
                state_dir=service.state_dir, session_id=sid, backend="store", store=store,
            )
            snap = session.snapshot
            if (snap.get("session_id") != sid
                    or snap.get("authenticated_principal_id") != record.principal_id
                    or snap.get("lifecycle") not in {"active", "checkpointed"}
                    or (snap.get("workspace") or {}).get("root") != str(root)):
                raise ControlError("ENVIRONMENT_AUTHORITY_DENIED", "session is not active in this workspace")
            campaign = (snap.get("campaign") or {}).get("identity")
            authority = session.effective_authority()
            revision = authority.get("revision")
            bindings = [item for item in snap.get("bindings", [])
                        if isinstance(item, dict) and item.get("capability") == capability]
            allowed = authority.get("invocable", [])
            if (not isinstance(campaign, str)
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,159}", campaign)
                    or not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{64}", revision)
                    or repo not in authority.get("writable", [])
                    or repo in authority.get("protected_repositories", [])
                    or {"write", "invoke"} & set(authority.get("denied", []))
                    or not isinstance(allowed, list) or not {"*", capability}.intersection(allowed)
                    or len(bindings) != 1
                    or any(g.get("repository") == repo for g in authority.get("scope_grants", []))
                    or repo in self.config.environment_scope_grants.get(campaign, {})):
                raise ControlError("ENVIRONMENT_AUTHORITY_DENIED",
                                   "need one bound verification and existing unbound writable scope")
            selected = (snap.get("selected_checkouts") or {}).get(repo)
            if (not isinstance(selected, dict) or selected.get("clean") is not True
                    or selected.get("repository") != repo or selected.get("path") != str(cwd)
                    or selected.get("branch") != "main" or selected.get("version_control") != "git"
                    or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", selected.get("head") or "")):
                raise ControlError("WORKTREE_CONFLICT", "verification requires selected clean main")
            head = selected["head"]
            try:
                primary = pkg.workspace.verify_registered_checkout(
                    cwd, repository=repo, workspace_root=root, expected_repository_root=cwd,
                    expected_branch="main", expected_head=head,
                )
            except Exception as error:
                raise ControlError("WORKTREE_CONFLICT", "selected primary checkout changed") from error
            for field_name in ("checkout_identity", "git_common_directory_identity", "manifest_identity"):
                if not primary.get(field_name) or primary[field_name] != selected.get(field_name):
                    raise ControlError("WORKTREE_CONFLICT", "selected primary checkout identity changed")
            # Bind the namespace to the owner, not a client-supplied path or ref.
            key = hashlib.sha256(json.dumps([record.principal_id, sid, campaign, repo]).encode()).hexdigest()[:24]
            name = "verify-" + key
            branch = "verification/" + key
            target = root / name
            scope = {"kind": "worktree", "repository": repo, "branch": branch,
                     "checkout": str(target), "paths": None, "exclusive": False}
            for claim in pkg.claims.active_claims(service._read_latest_claims(pkg, store)).values():
                if claim.get("repository") != repo:
                    continue
                existing = pkg.claims.normalize_scope(claim.get("scope"), repo)
                if pkg.claims.scopes_conflict(scope, existing) is not None:
                    raise ControlError("WORKTREE_CONFLICT", "active claim overlaps the proposed checkout")
        finally:
            store.close()

        # A failed Store CAS must not create another tree or adopt an unrelated
        # existing path. Reuse only this owner's pending exact registration.
        with self._lock:
            pending = self._pending_verifications.get(key)
        git = self.git_service
        if pending is None:
            prepared = git.worktree_prepare(
                repo, name=name, branch=branch, source_ref="origin/main", expected_main=head,
            )
            if (prepared.get("clean") is not True or prepared.get("branch") != branch
                    or prepared.get("head") != head or prepared.get("authoritative_head") != head
                    or prepared.get("path") != name):
                raise ControlError("WORKTREE_CONFLICT", "prepared checkout differs from the selected revision")
        else:
            git.refresh_verification_main(repo, cwd)

        approval = f"campaign-writable-checkout:{campaign}:{repo}:{sid}"
        grant = ["scope-grant", sid, "--campaign-id", campaign, "--repository", repo,
                 "--expected-authority-revision", revision, "--approval-reference", approval,
                 "--workspace-checkout", name]
        self._authorize_scope_grant_argv(grant, cwd, record)
        facts = json.loads(grant[grant.index("--owner-authorized-checkout-json") + 1])
        if ("--campaign-writable-checkout" not in grant or facts.get("path") != str(target)
                or facts.get("repository") != repo or facts.get("repository_root") != str(cwd)
                or facts.get("head") != head or facts.get("branch") != branch
                or facts.get("git_common_directory_identity") != primary["git_common_directory_identity"]
                or not facts.get("checkout_identity") or (pending is not None and pending != facts)):
            raise ControlError("WORKTREE_CONFLICT", "registered checkout identity changed")
        for path in (cwd, target):
            options = ["--ignored"] if path == target else []
            status = git._host_git(path, ["status", "--porcelain=v1", "--untracked-files=all", *options])
            if status.returncode or status.stdout.strip():
                raise ControlError("WORKTREE_CONFLICT", "verification checkout is dirty or unreadable")
        if (git._host_git(cwd, ["symbolic-ref", "-q", "HEAD"]).stdout.strip() != "refs/heads/main"
                or git._host_git(cwd, ["rev-parse", "--verify", "refs/remotes/origin/main"]).stdout.strip() != head
                or git._host_git(cwd, ["rev-parse", "--verify", "HEAD"]).stdout.strip() != head):
            raise ControlError("WORKTREE_CONFLICT", "published main changed during preparation")
        with self._lock:
            self._pending_verifications[key] = facts
            while len(self._pending_verifications) > 256:
                self._pending_verifications.popitem(last=False)
        def action(operation: str, **arguments: Any) -> dict[str, Any]:
            return {"project": repo, "operation": operation,
                    "arguments": {"session_id": sid, **arguments}}

        return grant, {
            "repository": repo, "workspace_checkout": name, "branch": branch, "head": head,
            "checkout_identity": facts["checkout_identity"],
            "verify": action("verify", capability=capability),
            "cleanup_after_complete": {
                "path": str(target), "branch": branch, "expected_head": head,
                "checkout_identity": facts["checkout_identity"],
                "requires": "completed session, no claims, same registered identity, branch and head, "
                            "clean including untracked and ignored files, merged into main; never force",
            },
            "reservation": key,
        }

    def _authorize_scope_grant_argv(
        self, argv: list[str], cwd: Path, record: _GrantRecord,
    ) -> None:
        """Gate one Environment session's repository-scope admission.

        The Control-owned approval file grants exactly a campaign/repository
        pair. A repository already writable in the selected campaign may also
        bind one exact registered checkout in that same repository, because
        this changes checkout selection without expanding repository authority.
        Environment independently checks the session, rights, Git identity,
        current write scope, claims, and Store-CAS before recording the grant.
        """
        required = {
            "--campaign-id", "--repository", "--expected-authority-revision",
        }
        optional = {
            "--approval-reference",
            "--checkout", "--workspace-checkout",
            "--owner-authorized-checkout-json",
        }
        values: dict[str, str] = {}
        selected = self._session_argument(argv)
        if selected is None:
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "scope admission requires one Environment session identity",
            )
        session_position, session_id = selected
        normalized_argv = list(argv)
        normalized_argv.pop(session_position)
        normalized_argv.insert(1, session_id)
        if not normalized_argv or normalized_argv[0] != "scope-grant":
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "scope admission requires one Environment session identity",
            )
        index = 2  # command plus the parsed Environment session identity
        while index < len(normalized_argv):
            item = normalized_argv[index]
            if item.startswith("--") and "=" in item:
                option, value = item.split("=", 1)
            elif item in required | optional and index + 1 < len(normalized_argv):
                option, value = item, normalized_argv[index + 1]
                index += 1
            else:
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "scope admission arguments are incomplete or contain unsupported options",
                )
            if (option not in required | optional or option in values
                    or not value or "\x00" in value):
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "scope admission arguments are invalid or repeated",
                )
            values[option] = value
            index += 1
        if not required.issubset(values):
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "scope admission requires campaign, repository, authority revision, and approval reference",
            )
        checkout_selectors = {
            "--checkout", "--workspace-checkout",
            "--owner-authorized-checkout-json",
        }.intersection(values)
        if len(checkout_selectors) > 1:
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "scope admission accepts only one checkout selector",
            )

        workspace_root = Path(self.config.workspace_root).expanduser().resolve(strict=True)
        project_root = record.host_root.resolve(strict=True)
        working_directory = cwd.resolve(strict=True)
        if record.scope != "project":
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "repository scope admission requires a project grant",
            )
        caller_repository = self._project_repository(record, cwd=working_directory)
        caller_identity, configured_caller_root = resolve_workspace_project_identity(
            workspace_root,
            caller_repository,
            repository_directories=self.config.repositories,
        )
        if (caller_identity.casefold() != caller_repository.casefold()
                or project_root != configured_caller_root):
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "repository scope admission project identity does not match its configured checkout",
            )
        if (working_directory != project_root
                and project_root not in working_directory.parents):
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "repository scope admission working directory exceeds its project grant",
            )

        campaign_id = values["--campaign-id"]
        repository_name = values["--repository"]
        authority_revision = values["--expected-authority-revision"]
        supplied_approval_reference = values.get("--approval-reference")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}", repository_name):
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST", "scope admission repository identity is invalid"
            )
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,159}", campaign_id):
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST", "scope admission campaign identity is invalid"
            )
        if not re.fullmatch(r"[0-9a-f]{64}", authority_revision):
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST", "scope admission authority revision is invalid"
            )
        approved = self.config.environment_scope_grants.get(campaign_id, {})
        owner_approval_reference = approved.get(repository_name)
        campaign_writable_checkout = False
        if owner_approval_reference is not None:
            if (supplied_approval_reference is not None
                    and supplied_approval_reference != owner_approval_reference):
                raise ControlError(
                    "ENVIRONMENT_AUTHORITY_DENIED",
                    "scope grant approval reference does not match the exact configured owner grant",
                    details={"campaign_id": campaign_id, "repository": repository_name},
                )
            approval_reference = owner_approval_reference
        else:
            has_checkout_selector = bool(checkout_selectors)
            checkout_binding_reference = (
                f"campaign-writable-checkout:{campaign_id}:{repository_name}:{session_id}"
            )
            if (supplied_approval_reference is not None
                    and supplied_approval_reference != checkout_binding_reference):
                raise ControlError(
                    "ENVIRONMENT_AUTHORITY_DENIED",
                    "scope grant approval reference does not match the exact campaign-writable checkout binding",
                    details={"campaign_id": campaign_id, "repository": repository_name},
                )
            if repository_name != caller_repository or not has_checkout_selector:
                raise ControlError(
                    "ENVIRONMENT_AUTHORITY_DENIED",
                    "expanding this session needs an exact owner grant; independent repository work uses project entry with its own Work Intent",
                    details={
                        "campaign_id": campaign_id, "repository": repository_name,
                        "next_operation": {
                            "operation": "enter", "project": repository_name,
                            "arguments": {"campaign_id": campaign_id},
                        },
                        "next": (
                            "enter the target project's owner-controlled Environment definition; "
                            "entry independently validates its authority, rights, checkout and claims"
                        ),
                    },
                )
            # This marker is only accepted when Environment independently
            # proves the repository is already writable in the selected
            # session. It identifies a checkout binding, not a user approval.
            approval_reference = checkout_binding_reference
            campaign_writable_checkout = True
        target_directory = self.config.repositories.get(
            repository_name, repository_name,
        )
        if (isinstance(target_directory, str)
                and target_directory
                and Path(target_directory).name == target_directory
                and target_directory not in {".", ".."}
                and "/" not in target_directory
                and "\\" not in target_directory
                and (workspace_root / target_directory).is_symlink()):
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "scope admission target cannot be a symbolic link",
            )
        try:
            target_identity, resolved_target = resolve_workspace_project_identity(
                workspace_root,
                repository_name,
                repository_directories=self.config.repositories,
            )
        except ControlError as error:
            if (error.code == "ENVIRONMENT_PROJECT_UNKNOWN"
                    and isinstance(error.details, dict)
                    and error.details.get("matches") == 0):
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_MISSING",
                    "scope admission target is unavailable",
                    details={"repository": repository_name},
                ) from error
            raise
        if (target_identity.casefold() != repository_name.casefold()
                or resolved_target.parent != workspace_root
                or not ((resolved_target / ".git").is_dir()
                        or (resolved_target / ".git").is_file())):
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "scope admission target must be an immediate configured Git checkout",
            )
        checkout_option = (
            "--workspace-checkout" if "--workspace-checkout" in values
            else "--checkout" if "--checkout" in values else None
        )
        owner_checkout_option = "--owner-authorized-checkout-json" in values
        if checkout_option is not None or owner_checkout_option:
            if owner_checkout_option:
                try:
                    owner_checkout = json.loads(
                        values["--owner-authorized-checkout-json"]
                    )
                except (TypeError, json.JSONDecodeError) as error:
                    raise ControlError(
                        "ENVIRONMENT_RPC_INVALID_REQUEST",
                        "owner-authorized checkout selector is invalid",
                    ) from error
                if (not isinstance(owner_checkout, dict)
                        or set(owner_checkout) != {"path", "repository_root"}
                        or any(not isinstance(item, str) or not item
                               or "\x00" in item
                               for item in owner_checkout.values())):
                    raise ControlError(
                        "ENVIRONMENT_RPC_INVALID_REQUEST",
                        "owner-authorized checkout selector is malformed",
                    )
                virtual_repository_root = f"/workspace/{repository_name}"
                virtual_checkout = owner_checkout["path"]
                if owner_checkout["repository_root"] != virtual_repository_root:
                    raise ControlError(
                        "ENVIRONMENT_WORKSPACE_ESCAPE",
                        "owner-authorized repository root does not match the configured repository",
                    )
                virtual_prefix = "/workspace/"
                relative_checkout = (
                    virtual_checkout[len(virtual_prefix):]
                    if virtual_checkout.startswith(virtual_prefix) else ""
                )
                if not relative_checkout:
                    raise ControlError(
                        "ENVIRONMENT_WORKSPACE_ESCAPE",
                        "owner-authorized checkout must remain inside the configured workspace",
                    )
                checkout_root = workspace_root
            else:
                relative_checkout = values[checkout_option]
                checkout_root = (
                    workspace_root if checkout_option == "--workspace-checkout"
                    else resolved_target
                )
            if (Path(relative_checkout).is_absolute()
                    or "\\" in relative_checkout
                    or "\x00" in relative_checkout
                    or any(part in {"", ".", ".."}
                           for part in relative_checkout.split("/"))):
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "scope admission checkout must be a safe workspace-relative path",
                )
            requested_checkout = checkout_root.joinpath(*relative_checkout.split("/"))
            absolute_checkout = Path(os.path.abspath(requested_checkout))
            try:
                resolved_checkout = requested_checkout.resolve(strict=True)
                resolved_checkout.relative_to(checkout_root)
            except (OSError, ValueError) as error:
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "scope admission checkout must remain inside its selected workspace root",
                ) from error
            if absolute_checkout != resolved_checkout:
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "scope admission checkout path cannot traverse a symbolic link",
                )
            package_loader = getattr(self.environment_service, "_pkg", None)
            package = package_loader() if callable(package_loader) else None
            workspace_module = getattr(package, "workspace", None)
            verify_registered = getattr(
                workspace_module, "verify_registered_checkout", None,
            )
            if not callable(verify_registered):
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_UNKNOWN",
                    "registered-worktree verification is unavailable for scope admission",
                )
            try:
                checkout_facts = verify_registered(
                    resolved_checkout,
                    repository=repository_name,
                    workspace_root=workspace_root,
                    expected_repository_root=resolved_target,
                )
            except Exception as error:
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_UNKNOWN",
                    "scope admission checkout is not the configured repository's registered MNCS worktree",
                    details={"repository": repository_name,
                             "path": str(resolved_checkout)},
                ) from error
            encoded_facts = json.dumps(
                checkout_facts, ensure_ascii=False, sort_keys=True,
                separators=(",", ":"),
            )
            forwarded: list[str] = []
            argument_index = 0
            while argument_index < len(argv):
                item = argv[argument_index]
                if item in {
                    "--checkout", "--workspace-checkout",
                    "--owner-authorized-checkout-json",
                }:
                    argument_index += 2
                    continue
                if (item.startswith("--checkout=")
                        or item.startswith("--workspace-checkout=")
                        or item.startswith("--owner-authorized-checkout-json=")):
                    argument_index += 1
                    continue
                forwarded.append(item)
                argument_index += 1
            argv[:] = forwarded
            if "--approval-reference" not in values:
                argv.extend(["--approval-reference", approval_reference])
            argv.extend(["--owner-authorized-checkout-json", encoded_facts])
        elif "--approval-reference" not in values:
            argv.extend(["--approval-reference", approval_reference])
        if campaign_writable_checkout:
            argv.append("--campaign-writable-checkout")

    def _authorize_session(self, session_id: str, principal_id: str) -> dict[str, Any]:
        pkg = self.environment_service._pkg()
        store = self.environment_service._store(pkg)
        try:
            snapshot = store.load_snapshot(session_id)
        finally:
            store.close()
        if not isinstance(snapshot, dict):
            raise ControlError("ENVIRONMENT_SESSION_UNKNOWN", "Environment session is not present in canonical Store")
        if snapshot.get("authenticated_principal_id") != principal_id:
            raise ControlError("ENVIRONMENT_AUTHORITY_DENIED",
                               "session has no matching authenticated continuation principal",
                               details={"session_id": session_id,
                                        "next": "request an explicit handoff from the recorded owner"})

        return snapshot

    @staticmethod
    def _proc_start_ticks(pid: int) -> str | None:
        try:
            stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
            fields = stat_text.rsplit(")", 1)[1].split()
            return fields[19]
        except (OSError, IndexError):
            return None

    @staticmethod
    def _host_boot_id() -> str | None:
        try:
            return Path("/proc/sys/kernel/random/boot_id").read_text(
                encoding="ascii",
            ).strip()
        except OSError:
            return None

    @staticmethod
    def _looks_like_codex_process(executable: str | None, argv: list[str]) -> bool:
        names = {"codex", "codex-cli"}
        if executable and Path(executable).name.casefold() in names:
            return True
        return any(Path(argument).name.casefold() in names for argument in argv[:4])

    def _is_persistent_environment_bridge_process(
        self, pid: int, expected_start_ticks: str,
    ) -> bool:
        """Recognize the long-lived local Environment MCP adapter process.

        The adapter remains alive across agent conversations. Its idle process
        is not an executing writer: active Environment requests and spawned
        jobs are checked separately, and recovery revokes its old session
        grants before fencing the claim owner.
        """
        if self._proc_start_ticks(pid) != expected_start_ticks:
            return False
        try:
            raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        except OSError:
            return False
        argv = [part.decode("utf-8", errors="replace")
                for part in raw.split(b"\x00") if part]
        return any(
            argv[index] == "-m"
            and argv[index + 1] == "mncs_control_mcp.local_environment_mcp"
            for index in range(len(argv) - 1)
        )

    def _is_managed_codex_app_server(
        self, pid: int, expected_start_ticks: str, *,
        repository_root: Path, selected_checkout: Path | None,
    ) -> bool:
        """Identify only the detached Codex app-server shared across sessions.

        This process hosts multiple conversations and persists after an
        Environment session ends. It is not itself a repository writer; live
        Environment clients, their children, project jobs, and user services
        remain independently visible to claim-recovery liveness checks.
        """
        return self._managed_codex_app_server_rejection_reason(
            pid, expected_start_ticks,
            repository_root=repository_root,
            selected_checkout=selected_checkout,
        ) is None

    def _managed_codex_app_server_rejection_reason(
        self, pid: int, expected_start_ticks: str, *,
        repository_root: Path, selected_checkout: Path | None,
    ) -> str | None:
        """Return a bounded reason when an audited process is not the daemon."""
        if self._proc_start_ticks(pid) != expected_start_ticks:
            return "process_start_identity_changed"
        entry = Path("/proc") / str(pid)
        try:
            argv = [
                part.decode("utf-8", errors="replace")
                for part in (entry / "cmdline").read_bytes().split(b"\x00")
                if part
            ]
            status = (entry / "status").read_text(encoding="utf-8")
            parent_pid = int(next(
                line.split()[1] for line in status.splitlines()
                if line.startswith("PPid:")
            ))
            parent = Path("/proc") / str(parent_pid)
            parent_status = (parent / "status").read_text(encoding="utf-8")
            parent_comm = (parent / "comm").read_text(encoding="utf-8").strip()
            parent_uid = int(next(
                line.split()[1] for line in parent_status.splitlines()
                if line.startswith("Uid:")
            ))
        except (OSError, StopIteration, ValueError, IndexError):
            return "process_metadata_unavailable"
        if (parent_pid <= 1
                or parent_uid != os.getuid()
                or parent_comm.casefold() != "systemd"
                or not argv
                or Path(argv[0]).name.casefold() != "codex"
                or len(argv) < 4
                or argv[1] != "app-server"
                or "--managed-daemon" not in argv
                or "--listen" not in argv
                or "unix://" not in argv):
            if (parent_pid <= 1 or parent_uid != os.getuid()
                    or parent_comm.casefold() != "systemd"):
                return "parent_not_same_uid_systemd"
            return "codex_app_server_signature_mismatch"

        # ProtectHome=read-only in the Control service can make the kernel's
        # /proc/<pid>/cwd and /proc/<pid>/exe links unreadable for a user-owned
        # Codex app-server whose files are under the home directory. The
        # authenticated audit already supplies its PID and start identity;
        # use the absolute argv[0] as the executable path only when the exe
        # link cannot be read. Keep a readable cwd as an exclusion check, but
        # do not misclassify this protected daemon as unknown solely because
        # either optional link is hidden in the service mount namespace.
        try:
            executable = Path(os.readlink(entry / "exe")).resolve(strict=False)
        except OSError:
            executable_arg = Path(argv[0])
            if not executable_arg.is_absolute():
                return "process_metadata_unavailable"
            executable = executable_arg.resolve(strict=False)
        try:
            cwd = Path(os.readlink(entry / "cwd")).resolve(strict=False)
        except OSError:
            cwd = None

        if executable.name.casefold() != "codex":
            return "codex_app_server_signature_mismatch"

        protected_roots = [repository_root]
        if selected_checkout is not None:
            protected_roots.append(selected_checkout)
        for protected_root in protected_roots:
            if ((cwd is not None
                 and (cwd == protected_root or protected_root in cwd.parents))
                    or executable == protected_root
                    or protected_root in executable.parents):
                return "codex_app_server_inside_repository_scope"
        return None

    @staticmethod
    def _looks_like_codex_launcher_wrapper(
        executable: str | None, argv: list[str],
    ) -> bool:
        executable_name = (
            Path(executable).name.casefold() if executable
            else Path(argv[0]).name.casefold() if argv else ""
        )
        return (
            (executable_name in {"node", "nodejs"}
             or executable_name.startswith("node-"))
            and len(argv) > 1
            and Path(argv[1]).name.casefold() in {"codex", "codex.js"}
        )

    def _current_request_process_identity(self, peer_pid: int) -> dict[str, object] | None:
        """Anchor exclusion at this request's verified Codex execution root."""
        peer_start = self._proc_start_ticks(peer_pid)
        if peer_start is None:
            return None
        selected = {"pid": peer_pid, "start_ticks": peer_start}
        codex_identity: dict[str, object] | None = None
        current_pid = peer_pid
        visited = {peer_pid}
        for _ in range(8):
            try:
                status_lines = Path(f"/proc/{current_pid}/status").read_text(
                    encoding="utf-8",
                ).splitlines()
                parent_pid = int(next(
                    line.split()[1] for line in status_lines
                    if line.startswith("PPid:")
                ))
                if parent_pid <= 1 or parent_pid in visited:
                    break
                visited.add(parent_pid)
                parent = Path(f"/proc/{parent_pid}")
                parent_status = (parent / "status").read_text(encoding="utf-8").splitlines()
                parent_uid = int(next(
                    line.split()[1] for line in parent_status
                    if line.startswith("Uid:")
                ))
                if parent_uid != os.getuid():
                    break
                try:
                    executable = os.readlink(parent / "exe")
                except OSError:
                    # Hardened Codex executions can hide /proc/<pid>/exe while
                    # leaving the bounded argv view available to their owner.
                    executable = None
                try:
                    argv = [item.decode("utf-8", errors="replace")
                            for item in (parent / "cmdline").read_bytes().split(b"\x00")
                            if item]
                except OSError:
                    argv = []
                parent_start = self._proc_start_ticks(parent_pid)
                if self._looks_like_codex_launcher_wrapper(executable, argv):
                    if parent_start is None:
                        return None
                    if codex_identity is not None:
                        # Include the per-execution Node shim above the CLI.
                        # Its descendants are this request tree; stop before
                        # the shared Codex app-server parent.
                        return {"pid": parent_pid, "start_ticks": parent_start}
                if (codex_identity is None
                        and self._looks_like_codex_process(executable, argv)):
                    if parent_start is None:
                        return None
                    codex_identity = {"pid": parent_pid, "start_ticks": parent_start}
                current_pid = parent_pid
            except (OSError, StopIteration, ValueError, IndexError):
                break
        return codex_identity or selected

    @staticmethod
    def _peer_process_cwd(pid: int) -> Path:
        return Path(f"/proc/{pid}/cwd").resolve(strict=True)

    def _host_process_inventory(
        self, *, owner_session_id: str, repository: str,
        checkout: str | None = None, current_grant_id: str,
        tracked_job_roots: list[dict[str, object]] | None = None,
        current_peer_identity: dict[str, object] | None = None,
        allow_persistent_codex_daemon: bool = False,
        approved_recovery_shell_markers: tuple[str, ...] | None = None,
    ) -> tuple[list[dict[str, object]], list[dict[str, object]],
               list[dict[str, object]], int, int, str | None, bool,
               dict[str, object]]:
        """Inspect the Control host's same-UID process view for retained work."""
        proc_root = Path("/proc")
        try:
            entries = list(proc_root.iterdir())
            boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(
                encoding="ascii"
            ).strip()
        except OSError:
            return [], [], [], 0, 0, None, False, {
                "request_process_tree_complete": False,
                "tracked_job_process_tree_complete": False,
                "tracked_job_processes_excluded": [],
                "incomplete_reasons": [{"reason": "host_procfs_unavailable", "count": 1}],
            }
        if approved_recovery_shell_markers:
            request_inventory = self._current_request_process_inventory(
                current_grant_id, entries, current_peer_identity,
                approved_recovery_shell_markers,
            )
        else:
            request_inventory = self._current_request_process_inventory(
                current_grant_id, entries, current_peer_identity,
            )
        (excluded_pids, excluded_processes, exclusion_complete,
         exclusion_reasons) = request_inventory
        (tracked_excluded_pids, tracked_excluded_processes,
         tracked_exclusion_complete, tracked_exclusion_reasons) = (
            self._process_tree_exclusions(
                tracked_job_roots or [], entries,
                reason_prefix="tracked_job_process",
            )
        )
        excluded_pids.update(tracked_excluded_pids)
        (audited_processes, audit_complete, audit_row_count,
         audited_execution_contexts) = self._audited_session_processes(
            owner_session_id=owner_session_id,
            repository=repository,
            current_peer_identity=current_peer_identity,
            host_boot_id=boot_id,
            entries=entries,
        )
        workspace_root = self.config.workspace_root.resolve(strict=False)
        sandbox_workspace_root = Path("/workspace")

        def host_workspace_path(path: Path) -> Path:
            """Translate the documented sandbox alias back to its host path."""
            if workspace_root == sandbox_workspace_root:
                return path
            try:
                relative = path.relative_to(sandbox_workspace_root)
            except ValueError:
                return path
            if ".." in relative.parts:
                return path
            return workspace_root / relative

        def sandbox_alias(path: Path) -> Path | None:
            if workspace_root == sandbox_workspace_root:
                return None
            try:
                relative = path.relative_to(workspace_root)
            except ValueError:
                return None
            if ".." in relative.parts:
                return None
            return sandbox_workspace_root / relative

        def path_markers(path: Path) -> list[bytes]:
            markers = [str(path).encode("utf-8")]
            alias = sandbox_alias(path)
            if alias is not None:
                markers.append(str(alias).encode("utf-8"))
            return markers

        repository_root = host_workspace_path(
            self.config.workspace_root / repository
        ).resolve()
        scope_root = (
            host_workspace_path(Path(checkout)).resolve(strict=False)
            if checkout else None
        )
        owner_marker = owner_session_id.encode("ascii", errors="ignore")
        repository_markers = path_markers(repository_root)
        scope_markers = path_markers(scope_root) if scope_root else []
        module_name = (
            "mncs_" + repository.removeprefix("mncs-").replace("-", "_") + ".server"
        )
        matches: list[dict[str, object]] = []
        resident_services: list[dict[str, object]] = []
        same_uid_examined = 0
        complete = True
        incomplete_counts: dict[str, int] = {}
        unreadable_matches: list[dict[str, object]] = []
        unreadable_match_count = 0

        def mark_incomplete(reason: str) -> None:
            nonlocal complete
            complete = False
            incomplete_counts[reason] = incomplete_counts.get(reason, 0) + 1

        if not re.fullmatch(r"[0-9a-f-]{36}", boot_id):
            mark_incomplete("host_boot_identity_unavailable")
        for reason in exclusion_reasons:
            incomplete_counts[reason] = incomplete_counts.get(reason, 0) + 1
        if not exclusion_complete:
            mark_incomplete("current_request_process_tree_incomplete")
        for reason in tracked_exclusion_reasons:
            incomplete_counts[reason] = incomplete_counts.get(reason, 0) + 1
        if not tracked_exclusion_complete:
            mark_incomplete("tracked_job_process_tree_incomplete")
        if not audit_complete:
            mark_incomplete("owner_execution_audit_unavailable")
        for entry in entries:
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid == os.getpid():
                continue
            if pid in excluded_pids:
                continue
            try:
                status = (entry / "status").read_text(encoding="utf-8")
                uid_line = next(line for line in status.splitlines() if line.startswith("Uid:"))
                process_uid = int(uid_line.split()[1])
                if process_uid != os.getuid():
                    continue
                same_uid_examined += 1
                state_line = next(
                    (line for line in status.splitlines() if line.startswith("State:")), ""
                )
                if "zombie" in state_line.lower():
                    continue
                cmdline = (entry / "cmdline").read_bytes()
                try:
                    environment = (entry / "environ").read_bytes()
                    environment_readable = True
                except PermissionError:
                    # Sandboxed browser and user services can be non-dumpable
                    # even to the Control UID. Their command, cwd, and image
                    # still identify whether they could be repository work.
                    environment = b""
                    environment_readable = False
                try:
                    cwd = os.readlink(entry / "cwd")
                except OSError:
                    cwd = None
                try:
                    executable = os.readlink(entry / "exe")
                except OSError:
                    executable = None
                comm = (entry / "comm").read_text(encoding="utf-8").strip()[:80]
                start_ticks = self._proc_start_ticks(pid)
            except (OSError, StopIteration, ValueError):
                # Processes can exit between the host inventory reads. An
                # unreadable same-user process is otherwise an unknown owner.
                if entry.exists():
                    mark_incomplete("same_uid_process_observation_unreadable")
                continue
            argv = [item.decode("utf-8", errors="replace")
                    for item in cmdline.split(b"\x00") if item]
            try:
                ppid = int(next(
                    line.split()[1] for line in status.splitlines()
                    if line.startswith("PPid:")
                ))
            except (StopIteration, ValueError, IndexError):
                ppid = 0
            reason = None
            if owner_marker and owner_marker in environment:
                reason = "former-session-environment"
            elif scope_markers and any(
                    marker in cmdline or marker in environment
                    for marker in scope_markers):
                reason = "selected-worktree-command-or-environment"
            elif scope_root is not None and cwd is not None:
                try:
                    host_workspace_path(Path(cwd)).resolve().relative_to(scope_root)
                    reason = "selected-worktree-working-directory"
                except (OSError, ValueError):
                    pass
                if reason is None and executable is not None:
                    try:
                        host_workspace_path(Path(executable)).resolve().relative_to(
                            scope_root,
                        )
                        reason = "selected-worktree-executable"
                    except (OSError, ValueError):
                        pass
                if reason is None and any(
                        marker in cmdline for marker in repository_markers):
                    # Shared repository-root commands are ambiguous; another
                    # distinct linked worktree is known disjoint below.
                    try:
                        host_workspace_path(Path(cwd or "")).resolve().relative_to(
                            repository_root / ".worktrees",
                        )
                    except (OSError, ValueError):
                        mark_incomplete("shared_repository_root_process_ambiguous")
            elif any(marker in cmdline or marker in environment
                     for marker in repository_markers):
                reason = "repository-command-or-environment"
            elif cwd is not None:
                try:
                    host_workspace_path(Path(cwd)).resolve().relative_to(repository_root)
                    reason = "repository-working-directory"
                except (OSError, ValueError):
                    pass
            if reason is None and executable is not None:
                try:
                    host_workspace_path(Path(executable)).resolve().relative_to(
                        repository_root,
                    )
                    reason = "repository-executable"
                except (OSError, ValueError):
                    pass
            repository_server = (
                "-m" in argv
                and module_name in argv
                and bool(argv)
                and argv[0].startswith(repository_root.as_posix() + "/")
                and ppid > 1
            )
            if (repository_server and reason is not None
                    and reason != "former-session-environment"):
                # The long-lived MCP provider is an integration service, not
                # the former Environment claim holder. Forge executions run
                # in separate, tracked transient units and remain blockers.
                resident_services.append({
                    "pid": pid,
                    "ppid": ppid,
                    "start_ticks": start_ticks or "unavailable",
                    "module": module_name,
                    "environment_readable": environment_readable,
                })
                if not environment_readable:
                    continue
                if owner_marker not in environment:
                    continue
            if reason and start_ticks is not None:
                matches.append({
                    "pid": pid,
                    "ppid": ppid,
                    "start_ticks": start_ticks,
                    "comm": comm,
                    "reason": reason,
                })
            if reason is not None and start_ticks is None:
                mark_incomplete("matching_process_start_identity_unavailable")
            process_identity_is_audited = (
                start_ticks is not None
                and (pid, start_ticks) in audited_execution_contexts
            )
            if (reason is not None and not environment_readable
                    and not repository_server and not process_identity_is_audited):
                # A repository-associated process with hidden session context
                # cannot be proved unrelated to the displaced owner. Exact
                # identities in Control's authenticated session audit and the
                # verified launch chain are already positive owner evidence.
                mark_incomplete("matching_process_context_unreadable")
                unreadable_match_count += 1
                if len(unreadable_matches) < 8:
                    unreadable_matches.append({
                        "pid": pid,
                        "ppid": ppid,
                        "start_ticks": start_ticks or "unavailable",
                        "comm": comm,
                        "executable": Path(executable).name
                        if executable is not None else "unavailable",
                        "reason": reason,
                    })
        matched_identities = {
            (item.get("pid"), item.get("start_ticks")) for item in matches
        }
        persistent_agent_hosts: list[dict[str, object]] = []
        persistent_agent_host_rejections: dict[str, int] = {}
        for item in audited_processes:
            identity = (item.get("pid"), item.get("start_ticks"))
            if identity in matched_identities:
                continue
            if (allow_persistent_codex_daemon
                    and type(item.get("pid")) is int
                    and isinstance(item.get("start_ticks"), str)
                    and self._is_managed_codex_app_server(
                        int(item["pid"]), str(item["start_ticks"]),
                        repository_root=repository_root,
                        selected_checkout=scope_root,
                    )):
                persistent_agent_hosts.append({
                    "pid": int(item["pid"]),
                    "start_ticks": str(item["start_ticks"]),
                    "process_kind": "managed-codex-app-server",
                })
                continue
            if (allow_persistent_codex_daemon
                    and type(item.get("pid")) is int
                    and isinstance(item.get("start_ticks"), str)):
                rejection = self._managed_codex_app_server_rejection_reason(
                    int(item["pid"]), str(item["start_ticks"]),
                    repository_root=repository_root,
                    selected_checkout=scope_root,
                )
                if rejection is not None:
                    persistent_agent_host_rejections[rejection] = (
                        persistent_agent_host_rejections.get(rejection, 0) + 1
                    )
            matches.append(item)
        matches.sort(key=lambda item: int(item["pid"]))
        process_diagnostics: dict[str, object] = {
            "request_process_tree_complete": exclusion_complete,
            "current_request_process_root": current_peer_identity,
            "current_request_processes_excluded": excluded_processes,
            "tracked_job_process_tree_complete": tracked_exclusion_complete,
            "tracked_job_processes_excluded": tracked_excluded_processes,
            "unreadable_match_count": unreadable_match_count,
            "unreadable_matches": unreadable_matches,
            "owner_execution_audit_complete": audit_complete,
            "owner_execution_audit_rows": audit_row_count,
            "operator_approved_resident_agent_hosts": persistent_agent_hosts,
            "incomplete_reasons": [
                {"reason": reason, "count": count}
                for reason, count in sorted(incomplete_counts.items())
            ],
        }
        if persistent_agent_host_rejections:
            process_diagnostics[
                "operator_approved_resident_agent_host_rejections"
            ] = [
                {"reason": reason, "count": count}
                for reason, count in sorted(
                    persistent_agent_host_rejections.items(),
                )
            ]
        return (matches, resident_services, excluded_processes,
                len([item for item in entries if item.name.isdigit()]),
                same_uid_examined, boot_id, complete, process_diagnostics)

    def _current_request_process_inventory(
        self, current_grant_id: str, entries: list[Path],
        peer_identity: dict[str, object] | None = None,
        approved_recovery_shell_markers: tuple[str, ...] | None = None,
    ) -> tuple[set[int], list[dict[str, object]], bool, list[str]]:
        """Identify the exact active terminal request tree by its host grant."""
        identities_method = getattr(
            self.process_manager, "claim_recovery_request_root_identities", None,
        )
        roots_method = getattr(
            self.process_manager, "claim_recovery_request_roots", None,
        )
        if callable(identities_method):
            identities = identities_method(current_grant_id)
        elif callable(roots_method):
            roots = set(roots_method(current_grant_id))
            identities = [
                {"pid": pid, "start_ticks": None} for pid in roots
            ]
        else:
            identities = []
        if peer_identity is not None:
            identities = [*identities, peer_identity]
        if (not callable(identities_method) and not callable(roots_method)
                and peer_identity is None):
            return set(), [], False, ["current_request_roots_unavailable"]
        excluded, processes, complete, reasons = self._process_tree_exclusions(
            identities, entries, reason_prefix="request_process",
        )
        launcher = self._current_request_shell_launcher(
            peer_identity, entries,
            approved_recovery_shell_markers=approved_recovery_shell_markers,
        )
        if launcher is not None:
            launcher_pid = int(launcher["pid"])
            excluded.add(launcher_pid)
            if not any(item.get("pid") == launcher_pid for item in processes):
                processes.append(launcher)
                processes.sort(key=lambda item: int(item["pid"]))
        return excluded, processes, complete, reasons

    def _current_request_shell_launcher(
        self, peer_identity: dict[str, object] | None,
        entries: list[Path],
        *, approved_recovery_shell_markers: tuple[str, ...] | None = None,
    ) -> dict[str, object] | None:
        """Identify a one-shot shell that directly launched the active MCP peer.

        Local Codex CLI requests can reach the Environment socket through a
        child process of ``bash -c codex ...``. An explicitly approved claim
        recovery can also arrive through a one-shot shell that invokes the
        exact ``mncs-env claim-recover`` request. The shell is a launcher for
        this request, but its command line may mention a repository path and
        its environment may be unreadable to Control. Excluding only this
        exact parent process avoids treating it as a competing repository
        writer; its other children remain visible to liveness checks.
        """
        if (not isinstance(peer_identity, dict)
                or type(peer_identity.get("pid")) is not int
                or not isinstance(peer_identity.get("start_ticks"), str)):
            return None
        entries_by_pid = {
            int(entry.name): entry for entry in entries if entry.name.isdigit()
        }
        peer_pid = int(peer_identity["pid"])
        peer_entry = entries_by_pid.get(peer_pid)
        if peer_entry is None:
            return None
        try:
            if self._proc_start_ticks(peer_pid) != peer_identity["start_ticks"]:
                return None
            child_entry = peer_entry
            seen = {peer_pid}
            for _depth in range(8):
                child_status = (child_entry / "status").read_text(encoding="utf-8")
                parent_pid = int(next(
                    line.split()[1] for line in child_status.splitlines()
                    if line.startswith("PPid:")
                ))
                if parent_pid <= 1 or parent_pid in seen:
                    return None
                seen.add(parent_pid)
                parent_entry = entries_by_pid.get(parent_pid)
                if parent_entry is None:
                    return None
                parent_status = (parent_entry / "status").read_text(
                    encoding="utf-8",
                )
                parent_uid = int(next(
                    line.split()[1] for line in parent_status.splitlines()
                    if line.startswith("Uid:")
                ))
                if parent_uid != os.getuid():
                    return None
                parent_comm = (parent_entry / "comm").read_text(
                    encoding="utf-8",
                ).strip()
                if parent_comm in {"bash", "dash", "fish", "ksh", "sh", "zsh"}:
                    child_cmdline = (child_entry / "cmdline").read_bytes()
                    parent_cmdline = (parent_entry / "cmdline").read_bytes()
                    child_argv = [item.decode("utf-8", errors="replace")
                                  for item in child_cmdline.split(b"\x00") if item]
                    parent_argv = [item.decode("utf-8", errors="replace")
                                   for item in parent_cmdline.split(b"\x00") if item]
                    if child_argv and len(parent_argv) >= 3:
                        command_index = next((
                            index + 1 for index, item in enumerate(
                                parent_argv[1:], start=1,
                            )
                            if item.startswith("-") and "c" in item[1:]
                            and index + 1 < len(parent_argv)
                        ), None)
                        if command_index is not None:
                            command_argv = shlex.split(
                                parent_argv[command_index],
                            )
                            command_name = (
                                Path(command_argv[0]).name.casefold()
                                if command_argv else ""
                            )
                            child_name = Path(child_argv[0]).name.casefold() if child_argv else ""
                            child_executable = None
                            try:
                                child_executable = os.readlink(child_entry / "exe")
                            except OSError:
                                pass
                            codex_wrapper = self._looks_like_codex_launcher_wrapper(
                                child_executable, child_argv,
                            )
                            same_invocation = (
                                bool(command_name)
                                and command_name == child_name
                            )
                            if (not same_invocation and codex_wrapper
                                    and command_name in {"codex", "codex.js"}):
                                same_invocation = True
                            if (not same_invocation
                                    and approved_recovery_shell_markers):
                                approved_command = (
                                    "claim-recover" in command_argv
                                    and any(
                                        Path(item).name.casefold() == "mncs-env"
                                        for item in command_argv
                                    )
                                    and all(
                                        marker in command_argv
                                        and marker in child_argv
                                        for marker in approved_recovery_shell_markers
                                    )
                                )
                                same_invocation = approved_command
                            if same_invocation:
                                start_ticks = self._proc_start_ticks(parent_pid)
                                if start_ticks is not None:
                                    return {
                                        "pid": parent_pid,
                                        "start_ticks": start_ticks,
                                    }
                child_entry = parent_entry
        except (OSError, StopIteration, ValueError, IndexError):
            return None
        return None

    def _verified_launcher_ancestry(
        self, peer_identity: dict[str, object], launcher: dict[str, object],
        entries: list[Path],
    ) -> set[tuple[int, str]]:
        """Return exact same-user processes between a verified client and shell."""
        if (type(peer_identity.get("pid")) is not int
                or not isinstance(peer_identity.get("start_ticks"), str)
                or type(launcher.get("pid")) is not int
                or not isinstance(launcher.get("start_ticks"), str)):
            return set()
        entries_by_pid = {
            int(entry.name): entry for entry in entries if entry.name.isdigit()
        }
        peer_pid = int(peer_identity["pid"])
        launcher_pid = int(launcher["pid"])
        if (self._proc_start_ticks(peer_pid) != peer_identity["start_ticks"]
                or self._proc_start_ticks(launcher_pid) != launcher["start_ticks"]):
            return set()
        chain: set[tuple[int, str]] = set()
        current_pid = peer_pid
        seen = {peer_pid}
        for _depth in range(8):
            current_entry = entries_by_pid.get(current_pid)
            if current_entry is None:
                return set()
            try:
                status = (current_entry / "status").read_text(encoding="utf-8")
                parent_pid = int(next(
                    line.split()[1] for line in status.splitlines()
                    if line.startswith("PPid:")
                ))
            except (OSError, StopIteration, ValueError, IndexError):
                return set()
            if parent_pid == launcher_pid:
                return chain | {
                    (launcher_pid, str(launcher["start_ticks"])),
                }
            if parent_pid <= 1 or parent_pid in seen:
                return set()
            seen.add(parent_pid)
            parent_entry = entries_by_pid.get(parent_pid)
            if parent_entry is None:
                return set()
            try:
                parent_status = (parent_entry / "status").read_text(
                    encoding="utf-8",
                )
                parent_uid = int(next(
                    line.split()[1] for line in parent_status.splitlines()
                    if line.startswith("Uid:")
                ))
            except (OSError, StopIteration, ValueError, IndexError):
                return set()
            if parent_uid != os.getuid():
                return set()
            parent_start = self._proc_start_ticks(parent_pid)
            if parent_start is None:
                return set()
            chain.add((parent_pid, parent_start))
            current_pid = parent_pid
        return set()

    def _process_tree_exclusions(
        self,
        identities: list[dict[str, object]],
        entries: list[Path],
        *,
        reason_prefix: str,
    ) -> tuple[set[int], list[dict[str, object]], bool, list[str]]:
        """Exclude only verified descendants of host-tracked process roots."""
        root_start_ticks: dict[int, str | None] = {}
        for item in identities:
            if not isinstance(item, dict) or type(item.get("pid")) is not int:
                return set(), [], False, [f"{reason_prefix}_root_identity_invalid"]
            start_ticks = item.get("start_ticks")
            if start_ticks is not None and not isinstance(start_ticks, str):
                return set(), [], False, [f"{reason_prefix}_root_identity_invalid"]
            root_start_ticks[item["pid"]] = start_ticks
        roots = set(root_start_ticks)
        if not roots:
            return set(), [], True, []
        parents: dict[int, int] = {}
        complete = True
        reasons: list[str] = []
        present = {int(entry.name): entry for entry in entries if entry.name.isdigit()}
        for pid, entry in present.items():
            try:
                status = (entry / "status").read_text(encoding="utf-8")
                uid_line = next(
                    line for line in status.splitlines() if line.startswith("Uid:")
                )
                if int(uid_line.split()[1]) != os.getuid():
                    continue
                parent_line = next(
                    line for line in status.splitlines() if line.startswith("PPid:")
                )
                parents[pid] = int(parent_line.split()[1])
            except (OSError, StopIteration, ValueError, IndexError):
                if entry.exists():
                    complete = False
                    reasons.append(f"{reason_prefix}_parent_observation_unreadable")
        missing_roots = [pid for pid in roots if pid in present and pid not in parents]
        if missing_roots:
            complete = False
            reasons.append(f"{reason_prefix}_root_unreadable")
        excluded: set[int] = set()
        for pid in roots.intersection(parents):
            expected_ticks = root_start_ticks.get(pid)
            if expected_ticks is None:
                complete = False
                reasons.append(f"{reason_prefix}_root_identity_unavailable")
                continue
            observed_ticks = self._proc_start_ticks(pid)
            if observed_ticks != expected_ticks:
                complete = False
                reasons.append(f"{reason_prefix}_root_identity_changed")
                continue
            excluded.add(pid)
        while True:
            descendants = {
                pid for pid, parent in parents.items()
                if parent in excluded and pid not in excluded
            }
            if not descendants:
                break
            excluded.update(descendants)
        identities: list[dict[str, object]] = []
        for pid in sorted(excluded):
            start_ticks = self._proc_start_ticks(pid)
            if start_ticks is None:
                complete = False
                reasons.append(f"{reason_prefix}_start_identity_unavailable")
                continue
            identities.append({"pid": pid, "start_ticks": start_ticks})
        return excluded, identities, complete, reasons

    def _matching_user_services(
        self, *, owner_session_id: str, repository: str,
        checkout: str | None = None,
    ) -> tuple[list[str], int, bool]:
        """Find live user services by identity or their declared checkout.

        The Control owner runs in a private mount namespace. In that namespace,
        Linux denies ``readlink(/proc/<pid>/cwd)`` for some same-UID processes
        whose working directory is under the host home mount. systemd still
        owns the service's declared WorkingDirectory, so inspect that bounded
        metadata as a second host-side liveness source.
        """
        try:
            completed = subprocess.run(
                ["systemctl", "--user", "show", "--type=service",
                 "--state=running", "--no-pager", "-p", "Id",
                 "-p", "ActiveState", "-p", "MainPID",
                 "-p", "WorkingDirectory"],
                capture_output=True, text=True, timeout=4, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return [], 0, False
        if completed.returncode != 0:
            return [], 0, False
        workspace_root = self.config.workspace_root.expanduser().resolve(
            strict=False,
        )
        sandbox_workspace = Path("/workspace")

        def host_path(value: str) -> Path | None:
            # systemd may prefix a configured working directory to indicate
            # how it handles a missing path. Those prefixes are metadata, not
            # part of the path to compare.
            if value.startswith(("!", "-")) and len(value) > 1:
                value = value[1:]
            path = Path(value)
            if not path.is_absolute():
                return None
            if workspace_root != sandbox_workspace:
                try:
                    relative = path.relative_to(sandbox_workspace)
                except ValueError:
                    pass
                else:
                    if ".." not in relative.parts:
                        path = workspace_root / relative
            return path.resolve(strict=False)

        selected_checkout = host_path(checkout) if checkout else None
        units: list[dict[str, str]] = []
        for block in completed.stdout.split("\n\n"):
            fields = dict(
                line.partition("=")[::2]
                for line in block.splitlines()
                if "=" in line
            )
            unit_id = fields.get("Id", "")
            if not unit_id:
                continue
            units.append(fields)

        matches: list[str] = []
        for fields in units:
            unit_id = fields.get("Id", "")
            if fields.get("ActiveState") != "active":
                continue
            try:
                main_pid = int(fields.get("MainPID", "0"))
            except ValueError:
                main_pid = 0
            if main_pid <= 0:
                continue
            matched = owner_session_id in unit_id
            working_directory = fields.get("WorkingDirectory", "")
            unit_cwd = host_path(working_directory) if working_directory else None
            if selected_checkout is not None and unit_cwd is not None:
                matched = matched or (
                    unit_cwd == selected_checkout
                    or selected_checkout in unit_cwd.parents
                )
            elif selected_checkout is None:
                matched = matched or repository.lower() in unit_id.lower()
            if matched:
                matches.append(unit_id[:240])
        return matches, len(units), True

    def _agent_process_identity(
        self, peer_pid: int, *, expected_peer_start_ticks: str | None = None,
    ) -> dict[str, object] | None:
        """Resolve the closest live Codex execution process for an authenticated client."""
        peer_ticks = self._proc_start_ticks(peer_pid)
        if (peer_ticks is None
                or (expected_peer_start_ticks is not None
                    and peer_ticks != expected_peer_start_ticks)):
            return None
        current_pid = peer_pid
        seen: set[int] = set()
        fallback: dict[str, object] | None = None
        for _depth in range(10):
            if current_pid <= 1 or current_pid in seen:
                break
            seen.add(current_pid)
            entry = Path("/proc") / str(current_pid)
            try:
                status = (entry / "status").read_text(encoding="utf-8")
                uid = int(next(
                    line.split()[1] for line in status.splitlines()
                    if line.startswith("Uid:")
                ))
                if uid != os.getuid():
                    break
                parent_pid = int(next(
                    line.split()[1] for line in status.splitlines()
                    if line.startswith("PPid:")
                ))
                comm = (entry / "comm").read_text(encoding="utf-8").strip()
                start_ticks = self._proc_start_ticks(current_pid)
                if start_ticks is None:
                    break
                if current_pid == peer_pid:
                    fallback = {
                        "pid": current_pid,
                        "start_ticks": start_ticks,
                        "comm": comm,
                    }
                executable_name = ""
                try:
                    executable_name = Path(os.readlink(entry / "exe")).name
                except OSError:
                    pass
                if current_pid != peer_pid and (
                    comm == "codex" or executable_name == "codex"
                ):
                    return {
                        "pid": current_pid,
                        "start_ticks": start_ticks,
                        "comm": comm,
                    }
                current_pid = parent_pid
            except (OSError, StopIteration, ValueError, IndexError):
                break
        return fallback

    def _process_started_at(self, pid: int) -> datetime | None:
        """Convert a live PID's kernel start ticks to host UTC for legacy audit rows."""
        start_ticks = self._proc_start_ticks(pid)
        if start_ticks is None:
            return None
        try:
            boot_time = int(next(
                line.split()[1] for line in Path("/proc/stat").read_text(
                    encoding="ascii",
                ).splitlines()
                if line.startswith("btime ")
            ))
            ticks_per_second = os.sysconf("SC_CLK_TCK")
            return datetime.fromtimestamp(
                boot_time + int(start_ticks) / ticks_per_second,
                tz=UTC,
            )
        except (OSError, StopIteration, ValueError, IndexError, OverflowError):
            return None

    def _audited_session_processes(
        self, *, owner_session_id: str, repository: str,
        current_peer_identity: dict[str, object] | None,
        host_boot_id: str | None,
        entries: list[Path] | None = None,
    ) -> tuple[list[dict[str, object]], bool, int, set[tuple[int, str]]]:
        """Use Control's authenticated audit PIDs when procfs hides a client's cwd."""
        if self.audit_log is None:
            return [], True, 0, set()
        reader = getattr(self.audit_log, "environment_session_processes", None)
        if not callable(reader):
            return [], False, 0, set()
        try:
            rows = reader(owner_session_id, repository)
        except (OSError, ValueError):
            return [], False, 0, set()
        if not isinstance(rows, list) or not rows:
            return [], True, 0, set()

        current_peer_pid = (
            current_peer_identity.get("pid")
            if isinstance(current_peer_identity, dict)
            and type(current_peer_identity.get("pid")) is int
            else None
        )
        current_peer_ticks = (
            current_peer_identity.get("start_ticks")
            if isinstance(current_peer_identity, dict)
            and isinstance(current_peer_identity.get("start_ticks"), str)
            else None
        )
        current_agent = (
            self._agent_process_identity(
                current_peer_pid,
                expected_peer_start_ticks=current_peer_ticks,
            ) if current_peer_pid is not None else None
        )
        current_ids = {
            (current_peer_pid, current_peer_ticks),
            (current_agent.get("pid"), current_agent.get("start_ticks"))
            if current_agent else (None, None),
        }
        observations: dict[tuple[int, str], dict[str, object]] = {}
        execution_contexts: set[tuple[int, str]] = set()

        def recognize_agent_execution(pid: object, start_ticks: object) -> None:
            if (type(pid) is not int or pid <= 1
                    or not isinstance(start_ticks, str) or not start_ticks
                    or self._proc_start_ticks(pid) != start_ticks):
                return
            identity = {"pid": pid, "start_ticks": start_ticks}
            execution_contexts.add((pid, start_ticks))
            if entries is None:
                return
            launcher = self._current_request_shell_launcher(identity, entries)
            if launcher is not None:
                execution_contexts.update(
                    self._verified_launcher_ancestry(identity, launcher, entries)
                )

        def observe(pid: object, start_ticks: object, role: str) -> None:
            if (type(pid) is not int or pid <= 1
                    or not isinstance(start_ticks, str) or not start_ticks
                    or (pid, start_ticks) in current_ids
                    or self._proc_start_ticks(pid) != start_ticks):
                return
            key = (pid, start_ticks)
            if key in observations:
                return
            try:
                status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
                parent_pid = int(next(
                    line.split()[1] for line in status.splitlines()
                    if line.startswith("PPid:")
                ))
                comm = Path(f"/proc/{pid}/comm").read_text(
                    encoding="utf-8",
                ).strip()
            except (OSError, StopIteration, ValueError, IndexError):
                parent_pid, comm = 1, role
            observations[key] = {
                "pid": pid,
                "ppid": max(parent_pid, 1),
                "start_ticks": start_ticks,
                "comm": comm or role,
                "reason": "former-session-authenticated-client",
            }

        for row in rows:
            if not isinstance(row, dict):
                continue
            row_boot_id = row.get("client_host_boot_id")
            if (isinstance(row_boot_id, str) and row_boot_id
                    and row_boot_id != host_boot_id):
                continue
            row_has_identity = (
                isinstance(row.get("client_agent_start_ticks"), str)
                and type(row.get("client_agent_pid")) is int
            )
            if row_has_identity:
                recognize_agent_execution(
                    row.get("client_agent_pid"),
                    row.get("client_agent_start_ticks"),
                )
                observe(
                    row.get("client_agent_pid"),
                    row.get("client_agent_start_ticks"),
                    "codex",
                )
            client_pid = row.get("client_pid")
            client_ticks = row.get("client_start_ticks")
            if (type(client_pid) is not int or client_pid <= 1
                    or (isinstance(row_boot_id, str) and row_boot_id
                        and row_boot_id != host_boot_id)):
                continue
            if not isinstance(client_ticks, str) or not client_ticks:
                client_ticks = self._proc_start_ticks(client_pid)
                timestamp = row.get("timestamp")
                try:
                    observed_at = datetime.fromisoformat(
                        str(timestamp).replace("Z", "+00:00"),
                    )
                except (TypeError, ValueError):
                    continue
                process_started_at = self._process_started_at(client_pid)
                if (client_ticks is None or process_started_at is None
                        or process_started_at > observed_at):
                    continue
            if not self._is_persistent_environment_bridge_process(
                client_pid, client_ticks,
            ):
                observe(client_pid, client_ticks, "mncs-environment")
            if not row_has_identity:
                agent = self._agent_process_identity(
                    client_pid, expected_peer_start_ticks=client_ticks,
                )
                if agent is not None:
                    timestamp = row.get("timestamp")
                    try:
                        observed_at = datetime.fromisoformat(
                            str(timestamp).replace("Z", "+00:00"),
                        )
                    except (TypeError, ValueError):
                        continue
                    agent_started_at = self._process_started_at(
                        int(agent["pid"]),
                    )
                    if (agent_started_at is not None
                            and agent_started_at <= observed_at):
                        recognize_agent_execution(
                            agent.get("pid"), agent.get("start_ticks"),
                        )
                        observe(agent.get("pid"), agent.get("start_ticks"), "codex")
        return list(observations.values()), True, len(rows), execution_contexts

    def _recovery_liveness_snapshot(
        self, *, owner_session_id: str, repository: str, current_request_id: str,
        current_grant_id: str, checkout: str | None = None,
        allow_persistent_codex_daemon: bool = False,
        approved_recovery_shell_markers: tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        if self.process_manager is None:
            raise ControlError(
                "ENVIRONMENT_OWNER_LIVENESS_UNKNOWN",
                "Control process manager is unavailable for host-side recovery inspection",
            )
        with self._lock:
            grants = [record for record in self._grants.values()
                      if record.bound_session_id == owner_session_id]
            grant_sessions = {
                record.grant_id: record.bound_session_id
                for record in self._grants.values()
            }
        jobs = self.process_manager.claim_recovery_job_candidates(
            repository,
            owner_session_id=owner_session_id,
            current_grant_id=current_grant_id,
            environment_project=self.config.repositories.get(
                "environment", "mncs-environment",
            ),
            grant_sessions=grant_sessions,
            checkout=checkout,
        )
        tracked_job_roots = [
            {"pid": item.get("pid"), "start_ticks": item.get("start_ticks")}
            for item in jobs
            if type(item.get("pid")) is int
        ]
        with self._request_condition:
            active_requests = sum(
                1 for request_id, session_id in self._active_request_sessions.items()
                if session_id == owner_session_id and request_id != current_request_id
            )
            current_peer_identity = self._active_request_peer_ids.get(
                current_request_id,
            )
        (processes, resident_services, excluded_request_processes,
         process_count, same_uid_count, boot_id, process_complete,
         process_diagnostics) = (
            self._host_process_inventory(
                owner_session_id=owner_session_id, repository=repository,
                checkout=checkout, current_grant_id=current_grant_id,
                tracked_job_roots=tracked_job_roots,
                current_peer_identity=current_peer_identity,
                allow_persistent_codex_daemon=allow_persistent_codex_daemon,
                approved_recovery_shell_markers=approved_recovery_shell_markers,
            )
        )
        services, service_count, services_complete = self._matching_user_services(
            owner_session_id=owner_session_id, repository=repository,
            checkout=checkout,
        )
        return {
            "jobs": jobs,
            "grants": grants,
            "active_requests": active_requests,
            "processes": processes,
            "resident_services": resident_services,
            "current_request_processes_excluded": excluded_request_processes,
            "processes_examined": process_count,
            "same_uid_processes_examined": same_uid_count,
            "host_boot_id": boot_id,
            "process_complete": process_complete,
            "process_diagnostics": process_diagnostics,
            "services": services,
            "user_units_examined": service_count,
            "services_complete": services_complete,
        }

    def _revoke_owner_session_grants(self, owner_session_id: str) -> int:
        with self._lock:
            selected = [
                (token_digest, record)
                for token_digest, record in self._grants.items()
                if record.bound_session_id == owner_session_id
            ]
            for token_digest, _record in selected:
                self._grants.pop(token_digest, None)
        for _token_digest, record in selected:
            record.token_file.unlink(missing_ok=True)
        return len(selected)

    def _authorize_handoff_accept(
        self,
        session_id: str,
        handoff_id: str,
        principal_id: str,
        consumer_id: str,
        consumer_kind: str,
    ) -> None:
        """Admit a receiver only for a current owner-issued transfer.

        A handoff identity and consumer label are not credentials. The
        canonical record must bind this authenticated principal and consumer,
        and its source must still be the session owner.
        """
        pkg = self.environment_service._pkg()
        store = self.environment_service._store(pkg)
        try:
            snapshot = store.load_snapshot(session_id)
            handoff = store.load_handoff(session_id, handoff_id)
        finally:
            store.close()
        if not isinstance(snapshot, dict) or not isinstance(handoff, dict):
            raise ControlError("ENVIRONMENT_AUTHORITY_DENIED",
                               "no current handoff authorizes this continuation")
        source_principal = snapshot.get("authenticated_principal_id")
        pending_id = snapshot.get("pending_handoff_id")
        snapshot_handoffs = snapshot.get("handoffs")
        legacy_pending = (
            "pending_handoff_id" not in snapshot
            and isinstance(snapshot_handoffs, list)
            and snapshot_handoffs[-1:] == [handoff_id]
        )
        if (
            handoff.get("identity") != handoff_id
            or handoff.get("session_id") != session_id
            or not isinstance(snapshot_handoffs, list)
            or handoff_id not in snapshot_handoffs
            or not isinstance(source_principal, str)
            or not source_principal
            or handoff.get("from_authenticated_principal_id") != source_principal
            or handoff.get("from_consumer") != snapshot.get("consumer_id")
            or handoff.get("to_authenticated_principal_id") != principal_id
            or handoff.get("to_consumer") != consumer_id
            or handoff.get("to_consumer_kind", "agent") != consumer_kind
            or snapshot.get("lifecycle") != "handed_off"
            or (pending_id != handoff_id and not legacy_pending)
        ):
            raise ControlError("ENVIRONMENT_AUTHORITY_DENIED",
                               "no current handoff authorizes this continuation")

    @staticmethod
    def _accept_positionals(argv: list[str], command_index: int = 0) -> list[str]:
        """Extract accept's positionals even when common options come first."""
        result: list[str] = []
        skip_value = False
        value_options = {"--consumer", "--consumer-kind"}
        for item in argv[command_index + 1:]:
            if skip_value:
                skip_value = False
                continue
            if item in value_options:
                skip_value = True
                continue
            if any(item.startswith(option + "=") for option in value_options):
                continue
            if not item.startswith("-"):
                result.append(item)
        return result

    def _reserve_rpc(self, key, principal, digest, mutation):
        if len(self._active_requests) >= limits()["outstanding"]:
            raise ControlError("ENVIRONMENT_RPC_BUSY", "active operation budget exhausted")
        self._request_records.reserve(key, principal, digest, mutation)
        self._active_requests.add(key)

    def _dispatch_structured(
        self,
        request: dict[str, Any],
        *,
        grant: _GrantRecord,
        request_id: str,
        peer_uid: int,
        peer_pid: int | None,
    ) -> dict[str, Any]:
        """Typed structured RPC v2 (`mncs.environment.rpc/2`) without CLI argv translation."""
        operation = request.get("operation")
        if not isinstance(operation, str) or not operation:
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "structured RPC request requires a non-empty operation name",
            )
        params = request.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "structured RPC params must be a JSON object",
            )
        allowed_ops = frozenset({
            "status",
            "principal_info",
            "claims",
            "inspect",
            "continuation",
            "preflight",
            "invoke_dry_run",
            "check_effect",
        })
        if operation not in allowed_ops:
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                f"unsupported structured RPC operation {operation!r}",
                details={"supported_operations": sorted(allowed_ops)},
            )
        client_principal_id = grant.client_principal_id or grant.principal_id
        if grant.client_principal_id and self.principal_registry.is_revoked(grant.client_principal_id):
            raise ControlError(
                "EFFECT_ADMISSION_DENIED",
                f"client principal {grant.client_principal_id} or its ancestor is revoked",
            )
        content_digest = hashlib.sha256(json.dumps(
            {
                "protocol": STRUCTURED_RPC_PROTOCOL,
                "operation": operation,
                "params": params,
                "principal_id": grant.principal_id,
                "client_principal_id": client_principal_id,
                "host_root": str(grant.host_root),
                "scope": grant.scope,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()).hexdigest()
        with self._request_condition:
            while request_id in self._active_requests:
                finished = self._request_condition.wait(timeout=250.0)
                if request_id not in self._active_requests:
                    break
                if not finished:
                    raise ControlError(
                        "ENVIRONMENT_PUBLICATION_AMBIGUOUS",
                        "matching structured Environment RPC request is still in flight",
                    )
            prior = self._request_records.lookup(request_id)
            if prior is not None:
                prior_principal, prior_digest, cached_response = prior
                if prior_principal != client_principal_id or prior_digest != content_digest:
                    raise ControlError(
                        "ENVIRONMENT_RPC_REQUEST_CONFLICT",
                        "request identity is already bound to another structured operation",
                    )
                self._request_records.move_to_end(request_id)
                return cached_response
            self._reserve_rpc(request_id, client_principal_id, content_digest, False)
        try:
            payload: dict[str, Any]
            if operation == "status":
                payload = {
                    **self.status(),
                    "grant_id": grant.grant_id,
                    "scope": grant.scope,
                    "host_root": str(grant.host_root),
                    "client_principal_id": client_principal_id,
                }
            elif operation == "principal_info":
                rec = self.principal_registry.get(client_principal_id)
                payload = {
                    "principal_id": client_principal_id,
                    "operator_principal_id": grant.principal_id,
                    "delegated_from": rec.delegated_from if rec else grant.principal_id,
                    "allowed_projects": sorted(rec.allowed_projects) if rec and rec.allowed_projects is not None else None,
                    "allowed_actions": sorted(rec.allowed_actions) if rec else [],
                    "allow_workspace_scope": rec.allow_workspace_scope if rec else False,
                    "allow_network": rec.allow_network if rec else False,
                    "delegation_depth": rec.delegation_depth if rec else 0,
                    "revoked": self.principal_registry.is_revoked(client_principal_id),
                }
            elif operation == "claims":
                payload = self.environment_service.list_claims()
            elif operation == "inspect":
                session_id = params.get("session_id")
                if not isinstance(session_id, str) or not session_id:
                    raise ControlError("ENVIRONMENT_RPC_INVALID_REQUEST", "inspect requires session_id")
                if grant.bound_session_id and session_id != grant.bound_session_id:
                    raise ControlError(
                        "ENVIRONMENT_AUTHORITY_DENIED",
                        "session_id does not match grant bound_session_id",
                    )
                self._authorize_session(session_id, grant.principal_id)
                payload = self.environment_service.inspect(session_id)
            elif operation == "continuation":
                repository = params.get("repository") or (
                    grant.host_root.name if grant.scope == "project" else None
                )
                if not isinstance(repository, str) or not repository:
                    raise ControlError("ENVIRONMENT_RPC_INVALID_REQUEST", "continuation requires repository")
                if grant.scope == "project" and repository.casefold() != grant.host_root.name.casefold():
                    raise ControlError(
                        "ENVIRONMENT_AUTHORITY_DENIED",
                        f"repository {repository!r} outside project grant scope {grant.host_root.name!r}",
                    )
                payload = self.environment_service.campaign_continuation(
                    repository=repository,
                    campaign_id=params.get("campaign_id"),
                    task_identity=params.get("task_identity"),
                    working_checkout=params.get("working_checkout"),
                )
            elif operation in {"preflight", "invoke_dry_run"}:
                session_id = params.get("session_id")
                capability_id = params.get("capability_id")
                if not isinstance(session_id, str) or not session_id:
                    raise ControlError("ENVIRONMENT_RPC_INVALID_REQUEST", f"{operation} requires session_id")
                if not isinstance(capability_id, str) or not capability_id:
                    raise ControlError("ENVIRONMENT_RPC_INVALID_REQUEST", f"{operation} requires capability_id")
                if grant.bound_session_id and session_id != grant.bound_session_id:
                    raise ControlError(
                        "ENVIRONMENT_AUTHORITY_DENIED",
                        "session_id does not match grant bound_session_id",
                    )
                self._authorize_session(session_id, grant.principal_id)
                raw_target = params.get("effect_target")
                if raw_target is None and params.get("effect_repository"):
                    raw_target = {"repository": params["effect_repository"]}
                pkg = self.environment_service._pkg()
                sessions_mod = self.environment_service._sessions()
                store = self.environment_service._store(pkg)
                try:
                    session = self.environment_service._open_session(sessions_mod, store, session_id)
                    if operation == "preflight":
                        payload = session.capability_preflight(
                            capability_id,
                            effect_target=raw_target,
                        )
                    else:
                        payload = session.invoke(
                            capability_id,
                            list(params.get("arguments") or []),
                            effect_target=raw_target,
                            dry_run=True,
                        )
                finally:
                    if hasattr(store, "close"):
                        store.close()
            elif operation == "check_effect":
                tool_name = params.get("tool")
                if not isinstance(tool_name, str) or not tool_name:
                    raise ControlError("ENVIRONMENT_RPC_INVALID_REQUEST", "check_effect requires tool")
                if self.effect_admission is None:
                    gate = EffectAdmissionGate(
                        registry=self.principal_registry,
                        workspace_root=Path(self.config.workspace_root),
                        environment_rpc=self,
                    )
                else:
                    gate = self.effect_admission
                receipt = gate.admit(
                    tool_name,
                    args_metadata=params.get("metadata") if isinstance(params.get("metadata"), dict) else None,
                    call_kwargs=params.get("kwargs") if isinstance(params.get("kwargs"), dict) else None,
                    principal_id=client_principal_id,
                    session_id=params.get("session_id") if isinstance(params.get("session_id"), str) else None,
                )
                payload = receipt.as_dict()
            else:  # pragma: no cover
                raise ControlError("ENVIRONMENT_RPC_INVALID_REQUEST", f"unknown operation {operation!r}")

            response = {
                "ok": True,
                "protocol": STRUCTURED_RPC_PROTOCOL,
                "operation": operation,
                "principal_id": client_principal_id,
                "operator_principal_id": grant.principal_id,
                "result": payload,
            }
            with self._request_condition:
                self._request_records.remember(request_id, client_principal_id, content_digest, response)
            return response
        finally:
            with self._request_condition:
                self._active_requests.discard(request_id)
                self._request_condition.notify_all()

    def dispatch(
        self, request: dict[str, Any], *, peer_uid: int,
        peer_pid: int | None = None,
    ) -> dict[str, Any]:
        try:
            grant = (
                self._grant(request, peer_uid, peer_pid)
                if peer_pid is not None else self._grant(request, peer_uid)
            )
            request_id = request.get("request_id")
            if not isinstance(request_id, str) or not request_id.startswith("req_") or len(request_id) > 80:
                raise ControlError("ENVIRONMENT_RPC_INVALID_REQUEST", "stable request identity is invalid")
            if request.get("protocol") == STRUCTURED_RPC_PROTOCOL:
                return self._dispatch_structured(
                    request,
                    grant=grant,
                    request_id=request_id,
                    peer_uid=peer_uid,
                    peer_pid=peer_pid,
                )
            if grant.client_principal_id and self.principal_registry.is_revoked(grant.client_principal_id):
                raise ControlError(
                    "EFFECT_ADMISSION_DENIED",
                    f"client principal {grant.client_principal_id} or its ancestor is revoked",
                )
            argv = request.get("argv")
            request_session_id = self._request_session(
                argv, bound_session_id=grant.bound_session_id,
            )
            content_digest = hashlib.sha256(json.dumps(
                {"argv": request.get("argv"), "cwd": request.get("cwd"),
                 "principal_id": grant.principal_id,
                 "host_root": str(grant.host_root),
                 "sandbox_root": grant.sandbox_root,
                 "scope": grant.scope},
                sort_keys=True, separators=(",", ":"),
            ).encode()).hexdigest()
            with self._request_condition:
                while request_id in self._active_requests:
                    finished = self._request_condition.wait(timeout=250.0)
                    if request_id not in self._active_requests:
                        break
                    if not finished:
                        raise ControlError(
                            "ENVIRONMENT_PUBLICATION_AMBIGUOUS",
                            "matching Environment request is still being reconciled",
                        )
                prior = self._request_records.lookup(request_id)
                if prior is not None:
                    prior_principal, prior_digest, response = prior
                    if prior_principal != grant.principal_id or prior_digest != content_digest:
                        raise ControlError("ENVIRONMENT_RPC_REQUEST_CONFLICT",
                                           "request identity is already bound to another operation")
                    self._request_records.move_to_end(request_id)
                    prior_argv = request.get("argv")
                    if (isinstance(prior_argv, list) and prior_argv
                            and prior_argv[0] == "artifact-read"):
                        with grant.selection_lock:
                            if (len(prior_argv) < 2
                                    or grant.bound_session_id != prior_argv[1]):
                                raise ControlError(
                                    "ENVIRONMENT_AUTHORITY_DENIED",
                                    "cached artifact read no longer matches this grant's selected session",
                                    details={"next": "select the session again through Environment continuation"},
                                )
                            self._authorize_session(prior_argv[1], grant.principal_id)
                            return response
                    return response
                mutation = self._read_only_operation_identity(argv) is None or (
                    isinstance(argv, list) and argv and argv[0] == "claims"
                    and _has_option(argv, "--release-claim"))
                self._reserve_rpc(request_id, grant.principal_id, content_digest, mutation)
                if peer_pid is not None:
                    self._active_request_peer_ids[request_id] = (
                        self._current_request_process_identity(peer_pid)
                        or {"pid": peer_pid, "start_ticks": None}
                    )
                if request_session_id is not None:
                    self._active_request_sessions[request_id] = request_session_id
            operation_started_at = time.monotonic()
            session_id = request_session_id
            lock = None
            if session_id:
                with self._lock:
                    lock = self._session_locks.setdefault(session_id, threading.RLock())
            try:
                command = argv[0] if isinstance(argv, list) and argv else None
                selection_lock = (
                    grant.selection_lock
                    if (
                        command in {"enter", "continuation", "campaign-bind", "artifact-read", "retire", "accept"}
                        or _requires_selected_session_for_mutation(command or "", argv)
                    ) else None
                )
                if selection_lock is not None:
                    with selection_lock:
                        if lock is None:
                            self._deny_fenced_session(session_id)
                            response = (
                                self._dispatch_once(
                                    request, peer_uid=peer_uid, peer_pid=peer_pid,
                                ) if peer_pid is not None else self._dispatch_once(
                                    request, peer_uid=peer_uid,
                                )
                            )
                        else:
                            with lock:
                                self._deny_fenced_session(session_id)
                                response = (
                                    self._dispatch_once(
                                        request, peer_uid=peer_uid, peer_pid=peer_pid,
                                    ) if peer_pid is not None else self._dispatch_once(
                                        request, peer_uid=peer_uid,
                                    )
                                )
                elif lock is None:
                    self._deny_fenced_session(session_id)
                    response = (
                        self._dispatch_once(
                            request, peer_uid=peer_uid, peer_pid=peer_pid,
                        ) if peer_pid is not None else self._dispatch_once(
                            request, peer_uid=peer_uid,
                        )
                    )
                else:
                    with lock:
                        self._deny_fenced_session(session_id)
                        response = (
                            self._dispatch_once(
                                request, peer_uid=peer_uid, peer_pid=peer_pid,
                            ) if peer_pid is not None else self._dispatch_once(
                                request, peer_uid=peer_uid,
                            )
                        )
            except ControlError as error:
                response = {"ok": False, "error": {
                    "code": error.code, "message": error.message,
                    "details": error.details,
                }}
            except (OSError, ValueError, UnicodeDecodeError, ConnectionError) as error:
                response = {"ok": False, "error": {
                    "code": "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "message": str(error),
                }}
            except Exception as error:  # keep request waiters from becoming stuck
                store_code = getattr(getattr(error, "code", None), "name", None)
                store_code = store_code or getattr(error, "code", None)
                if type(error).__name__ == "StoreIntegrityFailure" or store_code in {
                    "INTEGRITY_FAILURE", "RECOVERY_REQUIRED", "store-integrity-failure",
                }:
                    error_code = "ENVIRONMENT_STORE_CORRUPTION"
                elif store_code == "direct-filesystem-read-only":
                    error_code = "ENVIRONMENT_DIRECT_READ_ONLY"
                elif store_code in {"CONFLICT", "STALE_GENERATION", "IDENTITY_CONFLICT"}:
                    error_code = "ENVIRONMENT_PUBLICATION_CONFLICT"
                elif type(error).__name__ == "StoreUnavailable":
                    error_code = "ENVIRONMENT_PERSISTENCE_UNAVAILABLE"
                else:
                    error_code = "ENVIRONMENT_RPC_FAILED"
                response = {"ok": False, "error": {
                    "code": error_code,
                    "message": f"{type(error).__name__}: {error}",
                }}
            self._record_read_operation_activity(
                grant=grant,
                session_id=request_session_id,
                operation=self._read_only_operation_identity(argv),
                operation_elapsed_ms=max(
                    0.0, (time.monotonic() - operation_started_at) * 1000.0,
                ),
                request_id=request_id,
                operation_digest=content_digest,
                peer_pid=peer_pid,
                response=response,
            )
            with self._request_condition:
                self._request_records.remember(request_id, grant.principal_id, content_digest, response)
                self._active_requests.discard(request_id)
                self._active_request_sessions.pop(request_id, None)
                self._active_request_peer_ids.pop(request_id, None)
                self._request_condition.notify_all()
            return response
        except ControlError as error:
            return {"ok": False, "error": {
                "code": error.code, "message": error.message,
                "details": error.details,
            }}

    def _deny_fenced_session(self, session_id: str | None) -> None:
        if session_id is None:
            return
        with self._lock:
            fenced = session_id in self._fenced_sessions
        if fenced:
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "Environment session is being fenced by an owner-approved claim recovery",
                details={"session_id": session_id},
            )

    def _auto_recover_same_operator_claim(
        self, argv: list[str], *, record: _GrantRecord, request_id: str,
    ) -> dict[str, Any] | None:
        """Recover one exact conflicting scope when its same-operator owner is gone.

        This is part of ordinary claim acquisition. It is limited to a single
        overlapping claim for the authenticated principal, the selected
        session's writable repository, and a complete Control host-liveness
        observation. Foreign owners and ambiguous overlap remain protected.
        """
        if not argv or argv[0] != "claims" or len(argv) < 3:
            return
        if record.scope != "project":
            return
        acquire_indexes = [
            index for index, item in enumerate(argv)
            if item == "--acquire" and index + 1 < len(argv)
        ]
        acquire_values = [
            item.partition("=")[2] for item in argv
            if item.startswith("--acquire=")
        ]
        if len(acquire_indexes) + len(acquire_values) != 1:
            return
        repository = (
            argv[acquire_indexes[0] + 1]
            if acquire_indexes else acquire_values[0]
        )
        selected = self._session_argument(argv)
        if (selected is None
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}", repository)):
            return
        session_id = selected[1]
        if self._project_repository(record) != repository:
            return
        # Keep explicit custom scopes and recovery policies on their existing
        # paths; this routine handles only the ordinary selected-checkout lease.
        if any(item == "--scope" or item.startswith("--scope=") for item in argv):
            return
        basis_values: list[str] = []
        for index, item in enumerate(argv):
            if item == "--basis" and index + 1 < len(argv):
                basis_values.append(argv[index + 1])
            elif item.startswith("--basis="):
                basis_values.append(item.partition("=")[2])
        if basis_values and basis_values != ["explicit-claim"]:
            return

        package_loader = getattr(self.environment_service, "_pkg", None)
        store_factory = getattr(self.environment_service, "_store", None)
        if not callable(package_loader) or not callable(store_factory):
            return
        pkg = package_loader()
        store = store_factory(pkg)
        try:
            requester_snapshot = store.load_snapshot(session_id)
            if (not isinstance(requester_snapshot, dict)
                    or requester_snapshot.get("authenticated_principal_id")
                    != record.principal_id):
                return
            requester = pkg.sessions.Session(store, session_id)
            authority = requester.effective_authority()
            if (repository in authority.get("protected_repositories", [])
                    or repository not in authority.get("writable", [])):
                return
            worktree_values: list[str] = []
            branch_values: list[str] = []
            path_values: list[str] = []
            paths_option_seen = False
            for index, item in enumerate(argv):
                if item == "--worktree" and index + 1 < len(argv):
                    worktree_values.append(argv[index + 1])
                elif item.startswith("--worktree="):
                    worktree_values.append(item.partition("=")[2])
                elif item == "--branch" and index + 1 < len(argv):
                    branch_values.append(argv[index + 1])
                elif item.startswith("--branch="):
                    branch_values.append(item.partition("=")[2])
                elif item == "--paths":
                    if paths_option_seen:
                        return
                    paths_option_seen = True
                    path_index = index + 1
                    while path_index < len(argv) and not argv[path_index].startswith("--"):
                        path_values.append(argv[path_index])
                        path_index += 1
                elif item.startswith("--paths="):
                    if paths_option_seen:
                        return
                    paths_option_seen = True
                    path_values.append(item.partition("=")[2])
            if len(worktree_values) > 1 or len(branch_values) > 1:
                return
            if paths_option_seen and (
                not path_values or len(path_values) > 64
                or any(not value for value in path_values)
            ):
                # An empty or malformed path request must never widen into a
                # whole-worktree recovery candidate.
                return

            if worktree_values:
                # An explicit claim target is authoritative for overlap
                # detection only after Environment's Git verifier confirms
                # its repository, registered worktree, and workspace
                # identity. This keeps recovery scoped to the requested
                # checkout when the selected session also knows other
                # independent worktrees of the same repository.
                checkout = Path(worktree_values[0])
                if not checkout.is_absolute():
                    return
                verify_checkout = getattr(
                    getattr(pkg, "workspace", None),
                    "verify_registered_checkout", None,
                )
                if not callable(verify_checkout):
                    return
                try:
                    facts = verify_checkout(
                        checkout,
                        repository=repository,
                        workspace_root=self.config.workspace_root,
                        expected_repository_root=record.host_root,
                    )
                except Exception:
                    return
                verified_path = facts.get("path") if isinstance(facts, dict) else None
                verified_branch = facts.get("branch") if isinstance(facts, dict) else None
                if not isinstance(verified_path, str):
                    return
                if branch_values and branch_values[0] != verified_branch:
                    return
                target_scope = pkg.claims.normalize_scope({
                    "kind": "worktree",
                    "checkout": verified_path,
                    "branch": verified_branch,
                    "paths": path_values if paths_option_seen else None,
                    "exclusive": False,
                }, repository)
            elif paths_option_seen:
                # Preserve the caller's exact path scope while evaluating
                # recovery. Widening it to the selected worktree makes
                # unrelated path claims look like overlaps and can strand a
                # legitimate narrow recovery.
                target_scope = pkg.claims.normalize_scope({
                    "kind": "paths",
                    "branch": branch_values[0] if branch_values else None,
                    "paths": path_values,
                    "exclusive": False,
                }, repository)
            else:
                selected = requester_snapshot.get("selected_checkouts", {}).get(repository)
                if isinstance(selected, dict) and isinstance(selected.get("path"), str):
                    checkout = Path(selected["path"])
                    if not checkout.is_absolute():
                        root = Path(str(requester_snapshot.get("workspace", {}).get("root", "")))
                        checkout = root / checkout
                    version_control = selected.get("version_control", "git")
                    if version_control == "none":
                        identity_fields = (
                            "project_identity", "content_digest", "checkout_identity",
                            "git_common_directory_identity", "manifest_identity",
                        )
                        identity = {
                            key: selected.get(key) for key in identity_fields
                        }
                        if any(
                            not isinstance(value, str) or not value
                            for value in identity.values()
                        ):
                            # A local project can only participate in exact
                            # recovery when its registration and content
                            # identity are still available. Falling back to a
                            # repository or worktree scope would either miss
                            # the claim or invent Git semantics.
                            return
                        target_scope = pkg.claims.normalize_scope({
                            "kind": "project",
                            "checkout": str(checkout.resolve(strict=True)),
                            "branch": selected.get("branch"),
                            "exclusive": False,
                            "version_control": "none",
                            **identity,
                        }, repository)
                    elif version_control == "git":
                        target_scope = pkg.claims.normalize_scope({
                            "kind": "worktree",
                            "checkout": str(checkout.resolve(strict=True)),
                            "branch": selected.get("branch"),
                            "exclusive": False,
                        }, repository)
                    else:
                        return
                else:
                    target_scope = pkg.claims.normalize_scope(None, repository)

            active = pkg.claims.active_claims(store.read_claims())
            conflicts = [
                (claim_id, claim) for claim_id, claim in active.items()
                if claim.get("session_id") != session_id
                and claim.get("repository") == repository
                and pkg.claims.scopes_conflict(target_scope, claim.get("scope", {}))
                is not None
            ]
            if len(conflicts) != 1:
                return
            claim_id, owner = conflicts[0]
            owner_session_id = owner.get("session_id")
            if not isinstance(owner_session_id, str) or not owner_session_id:
                return
            owner_snapshot = store.load_snapshot(owner_session_id)
            if (not isinstance(owner_snapshot, dict)
                    or owner_snapshot.get("authenticated_principal_id")
                    != record.principal_id):
                return
            campaign_id = (requester_snapshot.get("campaign") or {}).get("identity")
            if not isinstance(campaign_id, str) or not campaign_id:
                return
            recovery_request = {
                "session_id": session_id,
                "campaign_id": campaign_id,
                "claim_id": claim_id,
                "repository": repository,
                "owner_session_id": owner_session_id,
                "owner_consumer_id": str(owner.get("consumer_id", "")),
                "expected_version": int(owner.get("version", 0)),
                "owner_scope": dict(owner.get("scope", {})),
                "target_scope": target_scope,
                "recovery_basis": "same-principal-host-liveness",
                "approval_reference": None,
                "reason": "same operator resumed this selected scope after Control proved no owner execution remained",
            }
            recovery_request_id = "req_" + hashlib.sha256(
                f"{request_id}:{claim_id}:{owner.get('version')}:{target_scope}".encode()
            ).hexdigest()[:32]
        finally:
            close = getattr(store, "close", None)
            if callable(close):
                close()
        return self._perform_claim_recovery(
            recovery_request,
            record=record,
            request_id=recovery_request_id,
            current_request_id=request_id,
        )

    def acquire_claim(
        self, session_id: str, repository: str, *, reason: str = "",
        basis: str = "explicit-claim", ttl_hours: int = 24,
    ) -> dict[str, Any]:
        """Apply the same host-fenced orphan recovery to the typed Control tool."""
        root = Path(self.config.workspace_root).expanduser().resolve(strict=True)
        project_root = (root / repository).resolve(strict=True)
        if project_root.parent != root or not project_root.is_dir():
            raise ControlError(
                "ENVIRONMENT_PROJECT_UNKNOWN",
                "claim acquisition requires one configured project checkout",
            )
        record = _GrantRecord(
            grant_id="mcp-" + secrets.token_hex(12),
            principal_id=self.principal_id,
            host_root=project_root,
            sandbox_root=f"/workspace/{repository}",
            scope="project",
            uid=os.getuid(),
            expires_at=time.monotonic() + 30,
            token_file=self.token_root / "typed-claim-operation",
            bound_session_id=session_id,
        )
        recovered = self._auto_recover_same_operator_claim(
            ["claims", session_id, "--acquire", repository,
             "--reason", reason, "--basis", basis],
            record=record,
            request_id="req_" + secrets.token_hex(16),
        )
        if recovered is not None:
            return recovered["claim"]
        return self.environment_service.acquire_claim(
            session_id, repository, reason=reason, basis=basis,
            ttl_hours=ttl_hours,
        )

    def _dispatch_once(
        self, request: dict[str, Any], *, peer_uid: int,
        peer_pid: int | None = None,
    ) -> dict[str, Any]:
        record = (
            self._grant(request, peer_uid, peer_pid)
            if peer_pid is not None else self._grant(request, peer_uid)
        )
        client_cwd = request.get("cwd")
        if not isinstance(client_cwd, str) or not client_cwd.startswith("/"):
            raise ControlError("ENVIRONMENT_RPC_INVALID_REQUEST", "client cwd must be absolute sandbox path")
        try:
            relative = Path(client_cwd).relative_to(record.sandbox_root)
        except ValueError as error:
            raise ControlError("ENVIRONMENT_WORKSPACE_ESCAPE", "client cwd escapes its scoped sandbox root") from error
        cwd = (record.host_root / relative).resolve(strict=True)
        if cwd != record.host_root and record.host_root not in cwd.parents:
            raise ControlError("ENVIRONMENT_WORKSPACE_ESCAPE", "client cwd escapes its granted host root")
        if record.working_root is not None:
            try:
                cwd.relative_to(record.working_root)
            except ValueError as error:
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "local Environment operation must remain inside its selected working directory",
                ) from error
        if not cwd.is_dir():
            raise ControlError("ENVIRONMENT_WORKSPACE_MISSING", "client cwd is unavailable in the host namespace")
        argv = self._translate_argv(request.get("argv"), cwd, record)
        command = argv[0]
        request_id = request.get("request_id")
        if not isinstance(request_id, str) or not request_id.startswith("req_") or len(request_id) > 80:
            raise ControlError("ENVIRONMENT_RPC_INVALID_REQUEST", "stable request identity is invalid")
        preparation = None
        if command == "prepare-checkout":
            argv, preparation = self._prepare_verification_checkout(argv, cwd, record)
            command = "scope-grant"
        if command == "claim-recover":
            recovery_request = self._authorize_claim_recovery_argv(argv, cwd, record)
            result = self._perform_claim_recovery(
                recovery_request, record=record, request_id=request_id,
            )
            return {"ok": True, "result": {
                "stdout": json.dumps(result, ensure_ascii=False, sort_keys=True),
                "stderr": "",
                "exit_code": 0,
            }}
        if command == "enter":
            # Entry may establish a different Environment context. Invalidate
            # any earlier selection until its returned capsule matches again.
            record.bound_session_id = None
        if command == "continuation":
            return self._campaign_continuation(record, argv, request_id, cwd=cwd)
        if command == "campaign-bind":
            return self._campaign_task_bind(record, argv, request_id)
        if command == "retire":
            # The repository path was resolved by Control to one immediate
            # configured workspace checkout. Project grants can run read-only
            # inventory against a sibling checkout, but mutations remain
            # confined to the grant's exact repository.
            repository = next(
                Path(item.split("=", 1)[1])
                for item in argv
                if item.startswith("--repository=")
            ) if any(item.startswith("--repository=") for item in argv) else Path(
                argv[argv.index("--repository") + 1]
            )
            host_root = record.host_root.expanduser().resolve(strict=True)
            repository = repository.expanduser().resolve(strict=True)
            try:
                repository_relative = repository.relative_to(host_root)
                sandbox_repository = Path(record.sandbox_root) / repository_relative
            except ValueError as error:
                if "--inventory" not in argv:
                    raise ControlError(
                        "ENVIRONMENT_WORKSPACE_ESCAPE",
                        "retirement repository escapes its authenticated execution root",
                    ) from error
                configured_root = Path(self.config.workspace_root).expanduser().resolve(
                    strict=True
                )
                try:
                    workspace_relative = repository.relative_to(configured_root)
                except ValueError as workspace_error:
                    raise ControlError(
                        "ENVIRONMENT_WORKSPACE_ESCAPE",
                        "retirement inventory repository escapes the configured workspace",
                    ) from workspace_error
                sandbox_root = Path(record.sandbox_root)
                if (
                    record.scope != "project"
                    or host_root.parent != configured_root
                    or len(workspace_relative.parts) != 1
                    or sandbox_root.parent != Path("/workspace")
                    or sandbox_root.name != host_root.name
                ):
                    raise ControlError(
                        "ENVIRONMENT_WORKSPACE_ESCAPE",
                        "cross-project retirement inventory requires a matching immediate project grant",
                    ) from error
                sandbox_repository = sandbox_root.parent / workspace_relative
            argv.extend([
                "--execution-root", str(repository),
                "--sandbox-root", str(sandbox_repository),
            ])
        authorized_snapshot = None
        if command in {"inspect", "context", "resume", "reconcile", "health", "capabilities", "checkpoint", "handoff", "accept", "claims", "claim-recover", "complete", "retire", "store", "scope-grant", "invoke", "artifact-read", "campaign-state"}:
            try:
                command_index = argv.index(command)
                if command == "store":
                    session_id = argv[argv.index("--session") + 1]
                elif command == "accept":
                    positionals = self._accept_positionals(argv, command_index)
                    session_id = positionals[0]
                else:
                    selected = self._session_argument(argv, command_index)
                    if selected is None:
                        raise ValueError("session identity is unavailable")
                    session_id = selected[1]
            except (StopIteration, ValueError, IndexError) as error:
                raise ControlError("ENVIRONMENT_RPC_INVALID_REQUEST", "session identity is required") from error
            if command == "accept":
                try:
                    handoff_id = positionals[1]
                except IndexError as error:
                    raise ControlError("ENVIRONMENT_RPC_INVALID_REQUEST",
                                       "handoff identity is required") from error
                consumer_id = "local-agent"
                consumer_kind = "agent"
                for index, item in enumerate(argv[command_index + 1:], command_index + 1):
                    if item == "--consumer" and index + 1 < len(argv):
                        consumer_id = argv[index + 1]
                    elif item == "--consumer-kind" and index + 1 < len(argv):
                        consumer_kind = argv[index + 1]
                    elif item.startswith("--consumer="):
                        consumer_id = item.split("=", 1)[1]
                    elif item.startswith("--consumer-kind="):
                        consumer_kind = item.split("=", 1)[1]
                self._authorize_handoff_accept(
                    session_id, handoff_id, record.principal_id,
                    consumer_id, consumer_kind,
                )
            else:
                authorized_snapshot = self._authorize_session(session_id, record.principal_id)
                if (_requires_selected_session_for_mutation(command, argv)
                        and record.bound_session_id != session_id):
                    raise ControlError(
                        "ENVIRONMENT_AUTHORITY_DENIED",
                        "session mutation requires the exact session selected by Environment continuation in this execution",
                        details={
                            "session_id": session_id,
                            "selected_session_id": record.bound_session_id,
                            "next": "run project continuation in this protected execution, then target only its selected session",
                        },
                    )
            if command == "claims":
                transfer_target: str | None = None
                transfer_options = 0
                index = 0
                while index < len(argv):
                    item = argv[index]
                    if item == "--transfer-to":
                        transfer_options += 1
                        if index + 1 < len(argv):
                            transfer_target = argv[index + 1]
                        index += 2
                    elif item.startswith("--transfer-to="):
                        transfer_options += 1
                        transfer_target = item.partition("=")[2]
                        index += 1
                    else:
                        index += 1
                if transfer_options:
                    if (transfer_options != 1 or not transfer_target
                            or transfer_target.startswith("--")):
                        raise ControlError(
                            "ENVIRONMENT_RPC_INVALID_REQUEST",
                            "claim transfer needs exactly one target session",
                        )
                    self._authorize_session(transfer_target, record.principal_id)
                recovered = self._auto_recover_same_operator_claim(
                    argv, record=record, request_id=request_id,
                )
                if recovered is not None:
                    return {"ok": True, "result": {
                        "stdout": json.dumps(
                            recovered["claim"], ensure_ascii=False, sort_keys=True,
                        ),
                        "stderr": "",
                        "exit_code": 0,
                    }}
        if command in {"checkpoint", "complete"} and argv[:2] == [command, session_id]:
            from .observation import lifecycle_frame
            result = lifecycle_frame(self.environment_service, argv, record.principal_id,
                                     request_id, authorized_snapshot, record.bound_session_id)
            if result is not None:
                code, output, diagnostic = result
                limit = MAX_RESPONSE_BYTES // 2
                return {"ok": True, "result": {
                    "exit_code": code, "stdout": output[:limit],
                    "stderr": bounded_diagnostic(diagnostic, limit),
                    "request_id": request_id, "principal_id": record.principal_id,
                }}
        # Project only the snapshot authorized above. Mutation, preflight and
        # lifecycle operations continue through the full owner interface.
        if (command in {"context", "capabilities", "inspect", "claims"} and isinstance(authorized_snapshot, dict)
                and authorized_snapshot.get("session_id") == session_id
                and authorized_snapshot.get("authenticated_principal_id") == record.principal_id
                and argv[:2] == [command, session_id]):
            from .observation import attach, claim_page, page
            projected = None
            if command == "claims":
                try:
                    projected = claim_page(self.environment_service, argv)
                except (AttributeError, ImportError, KeyError, OSError, TypeError,
                        ValueError, subprocess.SubprocessError, SystemExit):
                    # Only a strictly read-only frame can enter this adapter.
                    projected = None
            if command == "capabilities" and argv[2:3] == ["--summary"]:
                try:
                    projected = page(argv[2:], authorized_snapshot)
                except (ValueError, OSError, KeyError, subprocess.SubprocessError):
                    projected = None
            section = _inspection_section(argv)
            if (command == "context" and len(argv) == 2) or section is not None:
                service = self.environment_service
                pkg = service._pkg()
                store = service._store(pkg)
                try:
                    session = pkg.sessions.Session(store, session_id,
                                                   _initial_snapshot=authorized_snapshot)
                    projected = (session.inspect(section=section) if section is not None
                                 else session.status())
                finally:
                    store.close()
            if isinstance(projected, dict):
                wire = json.dumps(projected, ensure_ascii=False, sort_keys=True, default=str)
                if len(wire.encode()) <= MAX_RESPONSE_BYTES // 2:
                    if command == "context":
                        wire = attach(wire, cwd, session_id, MAX_RESPONSE_BYTES // 2)
                    return {"ok": True, "result": {
                        "exit_code": 0, "stdout": wire, "stderr": "",
                        "request_id": request_id, "principal_id": record.principal_id,
                    }}
        # A single recorded binding query can use this request's canonical
        # snapshot. Do not cache permission decisions or handle preflight here.
        # The outer dispatcher still records the authenticated read activity.
        if (command == "capabilities" and len(argv) == 3
                and argv[1] == session_id and record.bound_session_id == session_id
                and isinstance(authorized_snapshot, dict)
                and authorized_snapshot.get("session_id") == session_id
                and authorized_snapshot.get("authenticated_principal_id") == record.principal_id
                and re.fullmatch(r"--capability=[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}", argv[2])):
            identity = argv[2].split("=", 1)[1]
            bindings = authorized_snapshot.get("bindings")
            if isinstance(bindings, list) and all(isinstance(b, dict) for b in bindings):
                matches = [b for b in bindings
                           if identity in (b.get("capability"), b.get("binding_id"))]
                if matches:
                    text = json.dumps(matches, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
                    if len(text.encode("utf-8")) <= MAX_RESPONSE_BYTES // 2:
                        return {"ok": True, "result": {
                            "exit_code": 0, "stdout": text, "stderr": "",
                            "request_id": request_id, "principal_id": record.principal_id,
                        }}
        # The isolated owner opens its own canonical Store. Authorization
        # is complete. A subsequent audit must reacquire a current handle.
        release = getattr(self.environment_service, "relinquish_store", None)
        if callable(release):
            release()
        cli_source = self.environment_service.environment_path
        rights_source = (
            getattr(self.environment_service, "rights_provenance_path", None)
            or cli_source
        )
        program = "from mncs_env.cli import main; raise SystemExit(main())"
        process_env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": str(Path.home()),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
            "PYTHONPATH": _environment_pythonpath(
                cli_source, rights_source
            ),
            "MNCS_ENV_AUTH_PRINCIPAL_ID": record.principal_id,
            "MNCS_ENV_RPC_REQUEST_ID": request_id,
            # Derived native artifacts belong to the existing owner runtime,
            # not the protected canonical Environment state parent.
            "MNCS_NATIVE_APPLICATION_CACHE_DIR": str(
                self.socket_path.parent / "native-applications"
            ),
        }
        # Only forward the Control process setting. RPC arguments cannot select policy.
        if "MNCS_RELATIONS_CONFIG" in os.environ:
            process_env["MNCS_RELATIONS_CONFIG"] = os.environ["MNCS_RELATIONS_CONFIG"]
        # A ``-c`` process normally prepends its working directory to
        # ``sys.path``. That directory is the caller's project checkout and
        # may contain a stale ``mncs_env`` package which shadows the clean
        # main checkout selected above. Keep the caller's cwd for Environment
        # path semantics, but exclude it from import resolution so PYTHONPATH
        # loads the verified source.
        host_argv = [sys.executable, "-P", "-c", program, "--state-dir",
                     str(self.environment_service.state_dir), "--persistence", "store", *argv]
        response_timeout = 240
        if command == "invoke" and isinstance(authorized_snapshot, dict):
            matches = [binding for binding in authorized_snapshot.get("bindings", [])
                       if isinstance(binding, dict) and binding.get("capability") == argv[2]]
            if len(matches) == 1:
                budget = matches[0].get("timeout_seconds") or 120
                if type(budget) is int and 1 <= budget <= 86400:
                    response_timeout = max(response_timeout, budget + 60)
        try:
            completed = subprocess.run(
                host_argv, cwd=cwd, env=process_env, capture_output=True,
                stdin=subprocess.DEVNULL,
                text=True,
                timeout=response_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise ControlError("ENVIRONMENT_PUBLICATION_AMBIGUOUS",
                               "Environment operation exceeded its response window; retry with the same request") from error
        output_limit = (
            MAX_RESPONSE_BYTES - 64 * 1024
            if command == "artifact-read"
            else MAX_RESPONSE_BYTES // 2
        )
        stdout = completed.stdout[:output_limit]
        stderr = bounded_diagnostic(completed.stderr, output_limit)
        if preparation is not None:
            reservation = preparation.pop("reservation")
            if completed.returncode == 0:
                receipt = json.loads(stdout)
                granted = receipt.get("repository_identity") or {}
                if (receipt.get("session_id") != session_id
                        or receipt.get("campaign_id") != argv[argv.index("--campaign-id") + 1]
                        or receipt.get("repository") != preparation["repository"]
                        or receipt.get("authorized_by_principal_id") != record.principal_id
                        or any(granted.get(k) != preparation[k]
                               for k in ("checkout_identity", "branch", "head"))):
                    raise ControlError("ENVIRONMENT_PUBLICATION_AMBIGUOUS",
                                       "reconcile the checkout grant before proceeding")
                with self._lock:
                    self._pending_verifications.pop(reservation, None)
                preparation.update(status="prepared", scope_grant_identity=receipt["identity"],
                                   authority_revision=receipt["authority_revision_after"])
            else:
                verify = preparation.pop("verify")
                preparation["status"] = "grant-not-confirmed"
                try:
                    diagnostic = json.loads(stderr).get("diagnostics", {})
                except (ValueError, AttributeError):
                    diagnostic = {}
                if (isinstance(diagnostic, dict)
                        and diagnostic.get("code") == "authority-scope-conflict"
                        and diagnostic.get("publication_completed") is False):
                    preparation["retry"] = {**verify, "operation": "prepare_checkout"}
            stdout = json.dumps(preparation, sort_keys=True)
        if (command == "context" and completed.returncode == 0
                and isinstance(authorized_snapshot, dict)
                and authorized_snapshot.get("authenticated_principal_id") == record.principal_id):
            from .observation import attach
            stdout = attach(stdout, cwd, session_id, output_limit)
        if command == "accept" and completed.returncode == 0:
            if not isinstance(session_id, str):
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "successful handoff acceptance did not resolve a session identity",
                )
            # The explicit handoff grant authorizes this transition. Bind the
            # newly accepted session for subsequent work in this execution.
            record.bound_session_id = session_id
        if command == "enter" and completed.returncode in {0, 5}:
            stdout = self._attach_project_continuation(
                record, stdout, cwd=cwd,
                original_stdout_bytes=len(completed.stdout.encode("utf-8")),
                output_limit=output_limit,
            )
        elif command == "enter":
            stdout, stderr = self._attach_project_entry_diagnostic(
                record, stdout, stderr, cwd=cwd,
                original_stdout_bytes=len(completed.stdout.encode("utf-8")),
                original_stderr_bytes=len(completed.stderr.encode("utf-8")),
                output_limit=output_limit,
            )
        return {"ok": True, "result": {
            "exit_code": completed.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "request_id": request_id,
            "principal_id": record.principal_id,
        }}

    def _project_repository(
        self, record: _GrantRecord, *, cwd: Path | None = None,
    ) -> str:
        """Resolve one configured project from a project grant or workspace cwd."""
        configured_root = Path(self.config.workspace_root).expanduser().resolve()
        if record.scope == "project":
            try:
                project_root = record.host_root.expanduser().resolve(strict=True)
            except OSError as error:
                raise ControlError(
                    "ENVIRONMENT_PROJECT_UNKNOWN",
                    "project-scoped continuation checkout is unavailable",
                ) from error
            if project_root.parent != configured_root or not project_root.is_dir():
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "project-scoped continuation grant does not identify an immediate configured project",
                )
            return self._project_repository_identity(project_root)

        if record.scope != "workspace" or cwd is None:
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "project continuation requires a project grant or a workspace grant with a repository cwd",
            )
        try:
            workspace_root = record.host_root.expanduser().resolve(strict=True)
            working_directory = cwd.expanduser().resolve(strict=True)
        except OSError as error:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_MISSING",
                "workspace-scoped continuation cwd is unavailable",
            ) from error
        if workspace_root != configured_root:
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "workspace-scoped continuation must use the configured workspace root",
            )
        if (working_directory != workspace_root
                and workspace_root not in working_directory.parents):
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "workspace-scoped continuation cwd escapes the configured workspace",
            )
        try:
            resolved = subprocess.run(
                ["git", "rev-parse", "--show-toplevel", "--git-common-dir"],
                cwd=working_directory, capture_output=True, text=True,
                timeout=2.0, check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise ControlError(
                "ENVIRONMENT_PROJECT_UNKNOWN",
                "workspace cwd could not be resolved to a Git checkout",
            ) from error
        except OSError:
            return self._registered_non_git_workspace_project(
                workspace_root, working_directory, cwd,
            )
        paths = resolved.stdout.splitlines()
        if resolved.returncode != 0:
            return self._registered_non_git_workspace_project(
                workspace_root, working_directory, cwd,
            )
        if len(paths) != 2:
            raise ControlError(
                "ENVIRONMENT_PROJECT_UNKNOWN",
                "workspace Git checkout returned an invalid repository identity",
            )
        try:
            checkout_root = Path(paths[0]).expanduser().resolve(strict=True)
            common_dir = Path(paths[1]).expanduser()
            if not common_dir.is_absolute():
                common_dir = checkout_root / common_dir
            common_dir = common_dir.resolve(strict=True)
        except OSError as error:
            raise ControlError(
                "ENVIRONMENT_PROJECT_UNKNOWN",
                "workspace cwd has an unavailable Git common directory",
            ) from error
        if common_dir.name != ".git":
            raise ControlError(
                "ENVIRONMENT_PROJECT_UNKNOWN",
                "workspace checkout does not have a configured project Git common directory",
            )
        project_root = common_dir.parent
        if project_root.parent != workspace_root or not project_root.is_dir():
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "workspace checkout Git common directory does not identify one immediate configured project",
            )
        if checkout_root != project_root and project_root not in checkout_root.parents:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "workspace checkout is outside its configured project Git common directory",
            )
        return self._project_repository_identity(project_root)

    def _registered_non_git_workspace_project(
        self, workspace_root: Path, working_directory: Path, requested_cwd: Path,
    ) -> str:
        """Resolve only an explicitly registered immediate local project from workspace cwd."""
        try:
            requested_path = requested_cwd.expanduser()
            if not requested_path.is_absolute():
                requested_path = Path.cwd() / requested_path
            lexical_path = Path(os.path.abspath(requested_path))
        except OSError as error:
            raise ControlError(
                "ENVIRONMENT_PROJECT_UNKNOWN",
                "workspace non-Git project cwd could not be inspected",
            ) from error
        if lexical_path != working_directory:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "workspace non-Git project cwd must not traverse a symbolic link",
            )
        try:
            relative = working_directory.relative_to(workspace_root)
        except ValueError as error:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "workspace non-Git project cwd escapes the configured workspace",
            ) from error
        if not relative.parts:
            raise ControlError(
                "ENVIRONMENT_PROJECT_UNKNOWN",
                "workspace cwd is not inside a registered non-Git project",
            )
        project_root = workspace_root / relative.parts[0]
        if project_root.parent != workspace_root or not project_root.is_dir():
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "workspace non-Git project must be one immediate real project directory",
            )

        # A failed Git lookup must not turn a malformed Git checkout, or a
        # nested checkout with broken metadata, into a non-Git project.
        candidate = working_directory
        while True:
            try:
                (candidate / ".git").lstat()
            except FileNotFoundError:
                pass
            except OSError as error:
                raise ControlError(
                    "ENVIRONMENT_PROJECT_UNKNOWN",
                    "workspace non-Git project metadata could not be inspected",
                ) from error
            else:
                raise ControlError(
                    "ENVIRONMENT_PROJECT_UNKNOWN",
                    "workspace cwd contains Git metadata and is not a non-Git project",
                )
            if candidate == project_root:
                break
            candidate = candidate.parent

        return project_repository_identity(
            project_root,
            require_manifest=True,
            repository_directories=self.config.repositories,
            require_non_git_registration=True,
        )

    def _project_repository_identity(self, project_root: Path) -> str:
        """Return the manifest identity while retaining the physical checkout path."""
        return project_repository_identity(
            project_root, repository_directories=self.config.repositories,
        )

    def _configured_project_root(
        self, workspace_root: Path, repository: str,
    ) -> Path:
        """Resolve one immediate project directory by its canonical identity."""
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}", repository):
            raise ControlError(
                "ENVIRONMENT_PROJECT_UNKNOWN",
                "configured repository identity is invalid",
            )
        configured_directory = self.config.repositories.get(repository)
        if configured_directory is not None and (
            not isinstance(configured_directory, str)
            or not configured_directory
            or Path(configured_directory).name != configured_directory
            or configured_directory in {".", ".."}
            or "/" in configured_directory or "\\" in configured_directory
        ):
            raise ControlError(
                "ENVIRONMENT_PROJECT_UNKNOWN",
                "configured repository directory alias must be one immediate directory",
            )
        directory_names = {repository.casefold()}
        if isinstance(configured_directory, str):
            directory_names.add(configured_directory.casefold())
        try:
            candidates = [
                child for child in workspace_root.iterdir()
                if child.name.casefold() in directory_names
                and not child.is_symlink()
                and child.is_dir()
            ]
        except OSError as error:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_MISSING",
                "configured project directories could not be inspected",
            ) from error
        if len(candidates) != 1:
            raise ControlError(
                "ENVIRONMENT_PROJECT_UNKNOWN",
                "repository identity does not select exactly one configured project directory",
                details={"repository": repository, "matches": len(candidates)},
            )
        try:
            root = candidates[0].resolve(strict=True)
        except OSError as error:
            raise ControlError(
                "ENVIRONMENT_PROJECT_UNKNOWN",
                "configured project directory is unavailable",
            ) from error
        if (root.parent != workspace_root
                or self._project_repository_identity(root) != repository):
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "configured project directory does not match its canonical repository identity",
                details={"repository": repository, "path": str(root)},
            )
        return root

    def _attach_project_continuation(
        self, record: _GrantRecord, stdout: str, *,
        cwd: Path,
        original_stdout_bytes: int, output_limit: int,
    ) -> str:
        """Add a read-only project capsule to a persisted Environment entry.

        The Environment entry remains the authority for session selection and
        mutation. Control adds its existing read-only continuation projection
        and binds this execution only when that projection selects the exact
        session returned by entry. Readiness-blocked entries still receive the
        capsule; the projection cannot transfer or adopt another context.
        """
        if (record.scope not in {"project", "workspace"}
                or original_stdout_bytes > output_limit):
            return stdout
        try:
            payload = json.loads(stdout)
        except (TypeError, json.JSONDecodeError):
            return stdout
        if (not isinstance(payload, dict)
                or not isinstance(payload.get("session_id"), str)):
            return stdout
        project: str | None = None
        project_checkout: dict[str, str] | None = None
        project_error: ControlError | None = None
        try:
            project = self._project_repository(record, cwd=cwd)
            project_checkout = self._registered_project_checkout(record, project, cwd)
        except ControlError as error:
            project_error = error
        continuation = payload.get("continuation")
        campaign_id = continuation.get("identity") if isinstance(continuation, dict) else None
        entry_configuration = payload.get("configuration")
        entry_definition_id = (
            entry_configuration.get("definition_id")
            if isinstance(entry_configuration, dict) else None
        )
        entry_workspace_root = payload.get("workspace_root")
        entry_definition_source = (
            entry_configuration.get("source")
            if isinstance(entry_configuration, dict) else None
        )
        project_context = (
            self._validated_project_entry_context(
                record,
                project,
                entry_definition_id,
                entry_workspace_root,
                entry_definition_source,
            )
            if project is not None else None
        )
        if project_error is not None:
            payload["control_project_continuation"] = {
                "schema_version": "mncs.control.project-entry-continuation/1",
                "campaign_id": campaign_id if isinstance(campaign_id, str) else None,
                "status": "unknown",
                "code": project_error.code,
                "next": (
                    project_error.details.get("next")
                    if isinstance(project_error.details, dict)
                    and isinstance(project_error.details.get("next"), str)
                    else "verify that the grant identifies one configured project"
                ),
            }
        elif project is None:
            payload["control_project_continuation"] = {
                "schema_version": "mncs.control.project-entry-continuation/1",
                "campaign_id": campaign_id if isinstance(campaign_id, str) else None,
                "status": "unknown",
                "code": "ENVIRONMENT_PROJECT_UNKNOWN",
                "next": "select a cwd inside one configured repository before reading its campaign capsule",
            }
        elif (getattr(self.environment_service, "authenticated_principal_id", None)
              != record.principal_id):
            payload["control_project_continuation"] = {
                "schema_version": "mncs.control.project-entry-continuation/1",
                "campaign_id": campaign_id if isinstance(campaign_id, str) else None,
                "repository": project,
                "status": "unknown",
                "code": "ENVIRONMENT_AUTHORITY_DENIED",
                "next": "verify the authenticated Control principal binding",
            }
        elif (not isinstance(campaign_id, str) or not campaign_id.strip()
                or len(campaign_id) > 160 or "\x00" in campaign_id):
            payload["control_project_continuation"] = {
                "schema_version": "mncs.control.project-entry-continuation/1",
                "repository": project,
                "status": "unknown",
                "code": "campaign-identity-unavailable",
                "next": "inspect the Environment entry continuation identity",
            }
        else:
            try:
                if project_checkout is None:
                    capsule = self.environment_service.campaign_continuation(
                        project, campaign_id,
                    )
                else:
                    capsule = self.environment_service.campaign_continuation(
                        project,
                        campaign_id,
                        working_checkout=project_checkout,
                        definition_id=(project_context[0]
                                       if project_context is not None else None),
                        workspace_root=(project_context[1]
                                        if project_context is not None else None),
                    )
                if not isinstance(capsule, dict):
                    raise TypeError("Environment returned a non-object continuation capsule")
                if project_checkout is None:
                    if project_context is None:
                        capsule = self._select_project_campaign_context(
                            capsule, record, project,
                        )
                    else:
                        capsule = self._select_project_campaign_context(
                            capsule, record, project,
                            project_context=project_context,
                            derive_project_context=False,
                        )
                else:
                    capsule = self._select_project_campaign_context(
                        capsule, record, project,
                        project_context=project_context,
                        derive_project_context=False,
                        project_checkout=project_checkout,
                    )
                payload["control_project_continuation"] = capsule
                if (
                    record.scope in {"project", "workspace"}
                    and capsule.get("status") == "ready"
                    and capsule.get("selection_basis") in {
                        "authenticated-project-environment-definition",
                        "authenticated-task-selector",
                        "authenticated-project-environment-and-checkout",
                        "authenticated-registered-checkout",
                        "authenticated-project-root-registered-worktree",
                    }
                    and capsule.get("selected_session_id") == payload.get("session_id")
                ):
                    record.bound_session_id = payload["session_id"]
            except ControlError as error:
                next_step = error.details.get("next") if isinstance(error.details, dict) else None
                payload["control_project_continuation"] = {
                    "schema_version": "mncs.control.project-entry-continuation/1",
                    "campaign_id": campaign_id,
                    "repository": project,
                    "status": "unknown",
                    "code": error.code,
                    "next": next_step if isinstance(next_step, str) else (
                        "run the project-scoped Environment continuation lookup"
                    ),
                }
            except Exception:
                # A successful Environment entry is durable already. A
                # supplementary read must not turn it into a failed or
                # ambiguous publication result.
                payload["control_project_continuation"] = {
                    "schema_version": "mncs.control.project-entry-continuation/1",
                    "campaign_id": campaign_id,
                    "repository": project,
                    "status": "unknown",
                    "code": "campaign-lookup-failed",
                    "next": "run the project-scoped Environment continuation lookup",
                }

        rendered = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        if len(rendered.encode("utf-8")) <= output_limit:
            return rendered

        payload["control_project_continuation"] = {
            "schema_version": "mncs.control.project-entry-continuation/1",
            "campaign_id": campaign_id if isinstance(campaign_id, str) else None,
            "repository": project,
            "status": "unknown",
            "code": "campaign-capsule-response-limit",
            "next": "run the project-scoped Environment continuation lookup",
        }
        rendered = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        return rendered if len(rendered.encode("utf-8")) <= output_limit else stdout

    def _attach_project_entry_diagnostic(
        self, record: _GrantRecord, stdout: str, stderr: str, *, cwd: Path,
        original_stdout_bytes: int, original_stderr_bytes: int,
        output_limit: int,
    ) -> tuple[str, str]:
        """Add bounded project choices to authenticated campaign-entry errors."""
        if (record.scope not in {"project", "workspace"}
                or original_stdout_bytes > output_limit
                or original_stderr_bytes > output_limit
                or getattr(self.environment_service, "authenticated_principal_id", None)
                != record.principal_id):
            return stdout, stderr

        for stream_name, stream_value in (("stderr", stderr), ("stdout", stdout)):
            try:
                payload = json.loads(stream_value)
            except (TypeError, json.JSONDecodeError):
                continue
            if not isinstance(payload, dict) or not isinstance(payload.get("error"), str):
                continue
            diagnostics = payload.get("diagnostics")
            if not isinstance(diagnostics, dict):
                continue
            if diagnostics.get("code") not in {
                "campaign-continuation-ambiguous",
                "campaign-context-mismatch",
                "campaign-session-active",
            }:
                continue

            try:
                repository = self._project_repository(record, cwd=cwd)
                campaign_id = diagnostics.get("campaign_id")
                capsule = self.environment_service.campaign_continuation(
                    repository,
                    campaign_id if isinstance(campaign_id, str) else None,
                )
                if not isinstance(capsule, dict):
                    raise TypeError("Environment returned a non-object continuation capsule")
                projected = self._compact_entry_continuation(capsule)
            except ControlError as error:
                next_step = error.details.get("next") if isinstance(error.details, dict) else None
                projected = {
                    "schema_version": "mncs.control.project-entry-continuation/1",
                    "status": "unknown",
                    "code": error.code,
                    "next": next_step if isinstance(next_step, str) else (
                        "run the project-scoped Environment continuation lookup"
                    ),
                }
                if record.scope == "project":
                    projected["repository"] = Path(record.host_root).name
            except Exception:
                projected = {
                    "schema_version": "mncs.control.project-entry-continuation/1",
                    "status": "unknown",
                    "code": "campaign-lookup-failed",
                    "next": "run the project-scoped Environment continuation lookup",
                }
                if record.scope == "project":
                    projected["repository"] = Path(record.host_root).name

            if "continuation" not in diagnostics:
                diagnostics["continuation"] = projected
            else:
                prior = diagnostics.get("continuations")
                prior = prior if isinstance(prior, list) else []
                diagnostics["continuations"] = [projected, *prior]
            rendered = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            if len(rendered.encode("utf-8")) > output_limit:
                diagnostics["continuation"] = {
                    "schema_version": "mncs.control.project-entry-continuation/1",
                    "repository": Path(record.host_root).name,
                    "campaign_id": diagnostics.get("campaign_id"),
                    "status": "unknown",
                    "code": "campaign-capsule-response-limit",
                    "next": "run the project-scoped Environment continuation lookup",
                }
                diagnostics.pop("continuations", None)
                rendered = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            if len(rendered.encode("utf-8")) > output_limit:
                return stdout, stderr
            return (rendered, stderr) if stream_name == "stdout" else (stdout, rendered)
        return stdout, stderr

    @staticmethod
    def _compact_entry_continuation(capsule: dict[str, Any]) -> dict[str, Any]:
        """Flatten selection capsules so the bounded CLI diagnostic retains identities."""
        session_fields = (
            "session_id", "snapshot_version", "lifecycle", "consumer_id",
            "consumer_kind", "current_campaign_consumer", "definition_id",
            "workspace_root", "project_reference", "work_intent", "repositories",
            "authorized_consumers", "campaign_session_ids",
            "repository_facts_source", "claim_ids", "claims", "checkpoint_ids",
            "campaign_state_checkpoint_id",
            "latest_checkpoint", "delivery", "unresolved_pressures", "evidence_count",
            "evidence_truncated", "campaign_charter", "live_repository_observation",
            "recorded_checkout_comparisons",
        )
        campaign_rows = capsule.get("campaigns")
        campaign_rows = campaign_rows if isinstance(campaign_rows, list) else [capsule]
        campaign_statuses: list[dict[str, Any]] = []
        continuations: list[dict[str, Any]] = []
        for campaign in campaign_rows[:8]:
            if not isinstance(campaign, dict):
                continue
            campaign_identity = campaign.get("campaign_id")
            campaign_statuses.append({
                key: campaign[key] for key in
                ("campaign_id", "status", "contexts_count", "continuations_count",
                 "contexts_truncated", "continuations_truncated")
                if key in campaign
            })
            rows = campaign.get("continuations")
            if not isinstance(rows, list):
                continue
            for session in rows[:16]:
                if not isinstance(session, dict):
                    continue
                compact = {
                    **({"campaign_id": campaign_identity}
                       if isinstance(campaign_identity, str) else {}),
                    **{key: session[key] for key in session_fields if key in session},
                }
                evidence = session.get("evidence")
                if isinstance(evidence, list):
                    compact["evidence_refs"] = evidence[-6:]
                    compact["evidence_refs_truncated"] = (
                        bool(session.get("evidence_truncated")) or len(evidence) > 6
                    )
                continuations.append(compact)
                if len(continuations) >= 16:
                    break
        result: dict[str, Any] = {
            "schema_version": "mncs.control.project-entry-continuation/1",
            "repository": capsule.get("repository"),
            "status": capsule.get("status", "unknown"),
            "next": capsule.get("next"),
            "campaign_statuses": campaign_statuses,
            "continuations": continuations,
            "campaigns_count": capsule.get("campaigns_count", len(campaign_rows)),
            "continuations_count": capsule.get(
                "continuations_count", len(continuations)
            ),
        }
        for key in ("campaign_id", "task_selector", "campaigns", "campaigns_count",
                    "campaigns_truncated", "contexts", "contexts_count", "contexts_truncated",
                    "continuations_truncated",
                    "selected_session_id", "selected_context", "selection_basis",
                    "context_conflict_status", "unselected_contexts",
                    "unselected_contexts_count", "unselected_sessions_count",
                    "project_selection"):
            if key in capsule:
                result[key] = capsule[key]
        return result

    def _registered_project_checkout(
        self, record: _GrantRecord, repository: str, cwd: Path,
    ) -> dict[str, str] | None:
        """Resolve the cwd to its exact registered checkout through Environment."""
        if record.scope not in {"project", "workspace"}:
            return None
        try:
            workspace_root = Path(self.config.workspace_root).expanduser().resolve(strict=True)
            grant_root = record.host_root.expanduser().resolve(strict=True)
            project_root = (
                grant_root if record.scope == "project"
                else self._configured_project_root(workspace_root, repository)
            )
            if (project_root.parent != workspace_root
                    or self._project_repository_identity(project_root) != repository):
                if record.scope == "project":
                    return None
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "project checkout is outside its configured immediate workspace",
                )
            raw_cwd = Path(os.path.abspath(cwd))
            resolved_cwd = raw_cwd.resolve(strict=True)
            if raw_cwd != resolved_cwd:
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "selected project cwd traverses a symbolic link",
                )
            if resolved_cwd != project_root and project_root not in resolved_cwd.parents:
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "selected project cwd exceeds its granted repository",
                )
        except ControlError:
            raise
        except OSError as error:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_MISSING",
                "selected project checkout is unavailable",
            ) from error

        checkout = None
        current = resolved_cwd
        while current == project_root or project_root in current.parents:
            marker = current / ".git"
            if marker.is_symlink():
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "selected project checkout has a symbolic-link Git marker",
                )
            if marker.exists():
                checkout = current
                break
            if current == project_root:
                break
            current = current.parent
        if checkout is None:
            # Explicitly registered non-Git projects have no .git marker to
            # discover. Verify the project root through Environment's local
            # registration verifier so its path, manifest identity, and
            # content digest can anchor claim-based continuation selection.
            package_loader = getattr(self.environment_service, "_pkg", None)
            if callable(package_loader):
                package = package_loader()
                workspace_module = getattr(package, "workspace", None)
                verify = getattr(workspace_module, "verify_registered_checkout", None)
                if callable(verify):
                    try:
                        return verify(
                            project_root, repository=repository,
                            workspace_root=workspace_root,
                            expected_repository_root=project_root,
                        )
                    except Exception as error:
                        raise ControlError(
                            "ENVIRONMENT_WORKSPACE_UNKNOWN",
                            "selected non-Git project is not a verified registered MNCS project",
                            details={"repository": repository, "path": str(project_root)},
                        ) from error
            return None

        package_loader = getattr(self.environment_service, "_pkg", None)
        if not callable(package_loader):
            if checkout != project_root:
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_UNKNOWN",
                    "nested project checkout requires Environment's registered-worktree verifier",
                    details={"repository": repository, "path": str(checkout)},
                )
            return None
        package = package_loader()
        workspace_module = getattr(package, "workspace", None)
        verify = getattr(workspace_module, "verify_registered_checkout", None)
        if not callable(verify):
            if checkout != project_root:
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_UNKNOWN",
                    "nested project checkout requires Environment's registered-worktree verifier",
                    details={"repository": repository, "path": str(checkout)},
                )
            return None
        try:
            return verify(
                checkout, repository=repository, workspace_root=workspace_root,
                expected_repository_root=project_root,
            )
        except Exception as error:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_UNKNOWN",
                "selected project checkout is not a verified registered MNCS worktree",
                details={"repository": repository, "path": str(checkout)},
            ) from error

    def _project_environment_identity(
        self, record: _GrantRecord, repository: str,
        *, working_checkout: dict[str, str] | None = None,
        campaign_id: str | None = None,
    ) -> tuple[str, str] | None:
        """Resolve one repository's owner-controlled Environment definition.

        Project grants use their granted checkout. Workspace grants must
        resolve an exact immediate repository from the supplied cwd before
        selecting its definition. Missing metadata never makes Control guess
        between campaign contexts.
        """
        if record.scope not in {"project", "workspace"}:
            return None
        try:
            workspace_root = Path(self.config.workspace_root).expanduser().resolve(strict=True)
            grant_root = record.host_root.expanduser().resolve(strict=True)
        except OSError as error:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_MISSING",
                "Environment workspace context is unavailable",
            ) from error
        if record.scope == "project":
            repository_root = grant_root
        else:
            if grant_root != workspace_root:
                raise ControlError(
                    "ENVIRONMENT_AUTHORITY_DENIED",
                    "workspace continuation must use the configured workspace root",
                )
            repository_root = self._configured_project_root(
                workspace_root, repository,
            )
        if (repository_root.parent != workspace_root
                or self._project_repository_identity(repository_root) != repository):
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "project continuation is outside its configured immediate workspace",
            )
        project_root = (
            Path(working_checkout["path"]).resolve(strict=True)
            if isinstance(working_checkout, dict)
            and isinstance(working_checkout.get("path"), str)
            else repository_root
        )
        if project_root != repository_root and repository_root not in project_root.parents:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "selected Environment definition is outside its registered repository",
            )

        definition_directory = project_root / ".mncs"
        try:
            directory_metadata = definition_directory.lstat()
        except FileNotFoundError:
            return None
        except OSError as error:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_MISSING",
                "project Environment metadata could not be inspected",
            ) from error
        if not stat.S_ISDIR(directory_metadata.st_mode):
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "project Environment metadata directory must be a regular directory",
            )

        # Match Environment entry's definition precedence. A project-owned
        # override wins when present; otherwise the ordinary project-local
        # .mncs/environment.json is the definition selected by default.
        project_definition = definition_directory / "project-environment.json"
        environment_definition = definition_directory / "environment.json"
        try:
            project_metadata = project_definition.lstat()
        except FileNotFoundError:
            definition_path = environment_definition
        except OSError as error:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_MISSING",
                "project Environment definition could not be inspected",
            ) from error
        else:
            if not stat.S_ISREG(project_metadata.st_mode):
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "project Environment definition must be a regular file",
                )
            definition_path = project_definition

        try:
            observed = definition_path.lstat()
        except FileNotFoundError:
            return None
        except OSError as error:
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_MISSING",
                "project Environment definition could not be inspected",
            ) from error
        if not stat.S_ISREG(observed.st_mode):
            raise ControlError(
                "ENVIRONMENT_WORKSPACE_ESCAPE",
                "project Environment definition must be a regular file",
            )
        try:
            resolved_definition = definition_path.resolve(strict=True)
            resolved_directory = definition_directory.resolve(strict=True)
            if resolved_definition.parent != resolved_directory:
                raise ControlError(
                    "ENVIRONMENT_WORKSPACE_ESCAPE",
                    "project Environment definition must stay beside its metadata directory",
                )
            definition = json.loads(resolved_definition.read_text(encoding="utf-8"))
        except ControlError:
            raise
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ControlError(
                "ENVIRONMENT_DEFINITION_INVALID",
                "project Environment definition is not readable JSON",
            ) from error
        if not isinstance(definition, dict):
            raise ControlError(
                "ENVIRONMENT_DEFINITION_INVALID",
                "project Environment definition must be an object",
            )
        scope = definition.get("workspace_scope")
        repositories = scope.get("repositories") if isinstance(scope, dict) else None
        scope_authorized = (
            self._project_entry_scope_is_authorized(
                definition, definition_path, repositories, record,
                self.config.repositories,
                owner_grants=self.config.environment_scope_grants,
                campaign_id=campaign_id,
                project_root=(
                    repository_root if record.scope == "workspace" else None
                ),
            )
        )
        if (not scope_authorized
                or definition.get("workspace_root", ".") not in (None, "", ".")):
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "continuation definition may select only its granted repository, "
                "explicitly owner-granted writable siblings, and declared protected toolchains",
                details={"repository": repository},
            )

        package_loader = getattr(self.environment_service, "_pkg", None)
        if not callable(package_loader):
            # Test doubles and alternate adapters without Environment's
            # identity implementation cannot establish this selector.
            return None
        package = package_loader()
        identity_module = getattr(package, "identity", None)
        identity_function = getattr(identity_module, "environment_id", None)
        if not callable(identity_function):
            return None
        definition_id = identity_function(definition)
        if not isinstance(definition_id, str) or not definition_id.startswith("env_"):
            raise ControlError(
                "ENVIRONMENT_DEFINITION_INVALID",
                "Environment returned an invalid project definition identity",
            )
        return definition_id, str(workspace_root)

    @staticmethod
    def _unique_authoritative_same_checkout_session(
        rows: list[dict[str, Any]], repository: str,
        checkout_by_session: dict[str, dict[str, str]], package: Any,
    ) -> tuple[dict[str, Any] | None, str | None, dict[str, Any] | None]:
        """Resolve only duplicates with one canonical live owner or checkpoint.

        A campaign can accumulate multiple Environment sessions that point at
        the same checkout. Prefer the unique session holding a live claim for
        that exact checkout. If no candidate holds such a claim, a single
        session-specific checkpoint can identify the continuation. Incomplete
        claim/checkpoint projections and equally authoritative duplicates stay
        unresolved.
        """
        if len(rows) < 2:
            return None, None, None

        contexts = {
            (row.get("definition_id"), row.get("workspace_root")) for row in rows
        }
        session_ids = [row.get("session_id") for row in rows]
        if (len(contexts) != 1 or not all(isinstance(item, str) for item in session_ids)
                or len(set(session_ids)) != len(session_ids)):
            return None, None, None

        checkouts = [checkout_by_session.get(session_id) for session_id in session_ids]
        if not all(isinstance(item, dict) for item in checkouts):
            return None, None, {
                "status": "unknown",
                "reason": "duplicate-session-checkout-projection-incomplete",
                "candidate_sessions": sorted(session_ids),
            }
        checkout_fields = (
            "repository", "path", "workspace_root", "repository_root",
            "git_common_directory", "git_common_directory_identity",
            "checkout_identity", "branch", "head",
        )
        checkout_keys = {
            tuple(checkout.get(field) for field in checkout_fields)
            for checkout in checkouts if isinstance(checkout, dict)
        }
        if len(checkout_keys) != 1:
            return None, None, None
        checkout = checkouts[0]
        assert isinstance(checkout, dict)
        if (checkout.get("repository") != repository
                or not isinstance(checkout.get("path"), str)):
            return None, None, {
                "status": "unknown",
                "reason": "duplicate-session-checkout-identity-invalid",
                "candidate_sessions": sorted(session_ids),
            }

        claims_module = getattr(package, "claims", None)
        scopes_conflict = getattr(claims_module, "scopes_conflict", None)
        if not callable(scopes_conflict):
            return None, None, {
                "status": "unknown",
                "reason": "duplicate-session-claim-scope-checker-unavailable",
                "candidate_sessions": sorted(session_ids),
            }
        selected_scope = {
            "kind": "worktree",
            "repository": repository,
            "checkout": checkout["path"],
            "branch": checkout.get("branch"),
            "paths": None,
            "exclusive": False,
        }

        claim_owners: list[str] = []
        unknown_claims: list[str] = []
        for row, session_id in zip(rows, session_ids, strict=True):
            claim_ids = row.get("claim_ids")
            claims = row.get("claims")
            if (not isinstance(claim_ids, list) or not isinstance(claims, list)
                    or row.get("claims_truncated") is True
                    or not all(isinstance(item, str) for item in claim_ids)):
                unknown_claims.append(session_id)
                continue
            projected_ids = [
                claim.get("claim_id") for claim in claims if isinstance(claim, dict)
            ]
            if (len(projected_ids) != len(claims)
                    or not all(isinstance(item, str) for item in projected_ids)
                    or sorted(projected_ids) != sorted(claim_ids)):
                unknown_claims.append(session_id)
                continue

            has_overlap = False
            has_unknown = False
            for claim in claims:
                assert isinstance(claim, dict)
                if claim.get("repository") != repository or claim.get("status") != "held":
                    continue
                scope = claim.get("scope")
                if not isinstance(scope, dict):
                    has_unknown = True
                    continue
                try:
                    has_overlap = (
                        scopes_conflict(scope, selected_scope) is not None or has_overlap
                    )
                except (TypeError, ValueError):
                    has_unknown = True
            if has_overlap:
                claim_owners.append(session_id)
            if has_unknown:
                unknown_claims.append(session_id)

        if len(claim_owners) > 1:
            return None, None, {
                "status": "blocked",
                "reason": "multiple-same-checkout-sessions-hold-overlapping-project-claims",
                "candidate_sessions": sorted(session_ids),
                "competing_claim_sessions": sorted(set(claim_owners)),
            }
        if unknown_claims:
            return None, None, {
                "status": "unknown",
                "reason": "duplicate-session-claim-projection-incomplete",
                "candidate_sessions": sorted(session_ids),
                "unknown_claim_sessions": sorted(set(unknown_claims)),
            }
        if len(claim_owners) == 1:
            owner = claim_owners[0]
            selected = next(row for row in rows if row.get("session_id") == owner)
            return selected, "authenticated-project-checkout-live-claim-owner", None

        checkpoint_owners: list[tuple[int, dict[str, Any]]] = []
        for row, session_id in zip(rows, session_ids, strict=True):
            checkpoint = row.get("latest_checkpoint")
            checkpoint_ids = row.get("checkpoint_ids")
            if checkpoint is None:
                if (not isinstance(checkpoint_ids, list)
                        or not all(isinstance(item, str) for item in checkpoint_ids)):
                    return None, None, {
                        "status": "unknown",
                        "reason": "duplicate-session-checkpoint-projection-incomplete",
                        "candidate_sessions": sorted(session_ids),
                    }
                if checkpoint_ids:
                    return None, None, {
                        "status": "unknown",
                        "reason": "duplicate-session-checkpoint-projection-incomplete",
                        "candidate_sessions": sorted(session_ids),
                    }
                continue
            if (not isinstance(checkpoint, dict)
                    or not isinstance(checkpoint.get("identity"), str)
                    or re.fullmatch(r"chk_[A-Za-z0-9_-]{1,120}", checkpoint["identity"])
                    is None
                    or type(checkpoint.get("sequence")) is not int
                    or checkpoint["sequence"] < 1
                    or (checkpoint_ids is not None
                        and (not isinstance(checkpoint_ids, list)
                             or not all(isinstance(item, str) for item in checkpoint_ids)
                             or checkpoint["identity"] not in checkpoint_ids))):
                return None, None, {
                    "status": "unknown",
                    "reason": "duplicate-session-checkpoint-identity-invalid",
                    "candidate_sessions": sorted(session_ids),
                    "session_id": session_id,
                }
            checkpoint_owners.append((checkpoint["sequence"], row))

        if len(checkpoint_owners) == 1:
            return (checkpoint_owners[0][1],
                    "authenticated-project-checkout-unique-checkpoint", None)
        return None, None, None

    def _select_project_campaign_context(
        self, capsule: dict[str, Any], record: _GrantRecord, repository: str,
        *, project_context: tuple[str, str] | None = None,
        derive_project_context: bool = True,
        project_checkout: dict[str, str] | None = None,
        exact_session_id: str | None = None,
    ) -> dict[str, Any]:
        """Select one authenticated project session using its canonical checkout.

        A definition/workspace pair narrows the candidates when available. A
        verified registered checkout is the strongest selector and permits
        independent worktrees to coexist under one campaign. Claims are
        retained as coordination evidence; they do not decide whether a
        uniquely identified session can be selected. Environment checks the
        current claim state against each exact mutation scope before effects.
        """
        if record.scope not in {"project", "workspace"}:
            return capsule

        prior_selection_status = capsule.pop("context_conflict_status", None)
        if prior_selection_status in {"ready", "ambiguous", "context-conflict"}:
            capsule["status"] = prior_selection_status
        capsule.pop("selected_session_id", None)
        capsule.pop("selected_context", None)
        capsule.pop("selected_checkout", None)
        capsule.pop("selection_basis", None)
        capsule.pop("project_selection", None)

        if capsule.get("status") == "ambiguous-campaigns":
            campaigns = capsule.get("campaigns")
            count = capsule.get("campaigns_count", len(campaigns) if isinstance(campaigns, list) else None)
            if (not isinstance(campaigns, list)
                    or not all(isinstance(item, dict) for item in campaigns)
                    or capsule.get("campaigns_truncated") is True
                    or type(count) is not int or count != len(campaigns)):
                capsule["project_selection"] = {
                    "status": "unknown",
                    "reason": "campaign-inventory-truncated-or-invalid",
                }
                return capsule
            selected_campaigns = [
                self._select_project_campaign_context(
                    dict(item), record, repository,
                    project_context=project_context,
                    derive_project_context=derive_project_context,
                    project_checkout=project_checkout,
                    exact_session_id=exact_session_id,
                )
                for item in campaigns
            ]
            ready = [
                item for item in selected_campaigns
                if item.get("status") == "ready"
                and isinstance(item.get("selected_session_id"), str)
            ]
            if len(ready) == 1:
                result = ready[0]
                result["campaign_inventory"] = selected_campaigns
                result["campaign_inventory_count"] = len(selected_campaigns)
                result["campaign_inventory_truncated"] = False
                return result
            capsule["campaigns"] = selected_campaigns
            capsule["project_selection"] = {
                "status": "ambiguous" if len(ready) > 1 else "unresolved",
                "reason": (
                    "multiple-campaigns-match-registered-checkout"
                    if len(ready) > 1
                    else "no-unique-continuation-matches-registered-checkout"
                ),
                "candidate_campaigns": [
                    {"campaign_id": item.get("campaign_id"),
                     "status": item.get("status"),
                     "project_selection": item.get("project_selection")}
                    for item in selected_campaigns
                ],
            }
            return capsule

        task_selector = capsule.get("task_selector")
        task_selector_session_id = None
        selector = project_context
        selection_basis = "authenticated-project-environment-definition"
        if isinstance(task_selector, dict):
            task_definition = task_selector.get("definition_id")
            task_workspace = task_selector.get("workspace_root")
            candidate_session_id = task_selector.get("session_id")
            if (
                task_selector.get("status") == "resolved"
                and isinstance(task_definition, str)
                and task_definition.startswith("env_")
                and isinstance(task_workspace, str)
                and task_workspace
                and isinstance(candidate_session_id, str)
                and re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", candidate_session_id)
            ):
                selector = (task_definition, task_workspace)
                task_selector_session_id = candidate_session_id
                selection_basis = "authenticated-task-selector"
        if selector is None and derive_project_context:
            if project_checkout is None:
                selector = self._project_environment_identity(
                    record, repository,
                    campaign_id=(capsule.get("campaign_id")
                                 if isinstance(capsule.get("campaign_id"), str)
                                 else None),
                )
            else:
                selector = self._project_environment_identity(
                    record, repository, working_checkout=project_checkout,
                    campaign_id=(capsule.get("campaign_id")
                                 if isinstance(capsule.get("campaign_id"), str)
                                 else None),
                )
        linked_checkout = (
            project_checkout is not None
            and project_checkout.get("path") != project_checkout.get("repository_root")
        )
        if task_selector_session_id is None and linked_checkout:
            # A project-level Environment definition can be shared by the
            # repository root and several linked worktrees. Once Control has
            # verified the exact cwd checkout, use that stronger identity to
            # search all contexts; otherwise a root session can hide the
            # active campaign session attached to this same worktree.
            selector = None
            selection_basis = "authenticated-registered-checkout"
        if exact_session_id is not None:
            if (re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", exact_session_id) is None
                    or (task_selector_session_id is not None
                        and task_selector_session_id != exact_session_id)):
                capsule["project_selection"] = {
                    "status": "blocked",
                    "reason": "exact-session-selector-conflicts-with-task-selector",
                }
                capsule["status"] = "task-selector-session-mismatch"
                capsule["next"] = (
                    "use one session identity consistent with the authenticated task binding"
                )
                return capsule
            selection_basis = "authenticated-exact-session-link"
        if selector is None and project_checkout is None and exact_session_id is None:
            return capsule
        if project_checkout is not None and selector is None:
            selection_basis = "authenticated-registered-checkout"
        elif project_checkout is not None and task_selector_session_id is None:
            selection_basis = "authenticated-project-environment-and-checkout"

        if capsule.get("repository") not in (None, repository):
            return capsule
        if capsule.get("status") not in {"ready", "ambiguous", "context-conflict"}:
            return capsule
        rows = capsule.get("continuations")
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            return capsule
        continuation_count = capsule.get("continuations_count", len(rows))
        if (capsule.get("continuations_truncated") is True
                or capsule.get("contexts_truncated") is True
                or type(continuation_count) is not int
                or continuation_count != len(rows)):
            capsule["project_selection"] = {
                "status": "unknown",
                "reason": "continuation-inventory-truncated",
                **({"definition_id": selector[0], "workspace_root": selector[1]}
                   if selector is not None else {}),
            }
            return capsule

        # Preserve the repository-root fallback for campaign-level sessions
        # whose Environment definition differs from the local project default.
        # A linked checkout is handled above by its stronger exact identity.
        if (
            task_selector_session_id is None
            and not linked_checkout
            and selector is not None
            and project_context == selector
            and project_checkout is not None
            and not any(
                row.get("definition_id") == selector[0]
                and row.get("workspace_root") == selector[1]
                for row in rows
            )
        ):
            selector = None
            selection_basis = "authenticated-registered-checkout"

        exact_context_rows = list(rows)
        if selector is not None:
            exact_context_rows = [
                row for row in exact_context_rows
                if row.get("definition_id") == selector[0]
                and row.get("workspace_root") == selector[1]
            ]
        if exact_session_id is not None:
            exact_context_rows = [
                row for row in exact_context_rows
                if row.get("session_id") == exact_session_id
            ]

        selectable_lifecycles = {
            "active", "blocked", "waiting", "checkpointed", "abandoned",
        }

        def is_selectable_continuation(row: dict[str, Any]) -> bool:
            reference = row.get("project_reference")
            session_id = row.get("session_id")
            return (
                isinstance(session_id, str)
                and re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", session_id) is not None
                and row.get("lifecycle") in selectable_lifecycles
                and isinstance(reference, dict)
                and reference.get("status") == "linked"
            )

        context_rows = [
            row for row in exact_context_rows if is_selectable_continuation(row)
        ]
        checkout_by_session: dict[str, dict[str, str]] = {}
        if project_checkout is not None:
            package_loader = getattr(self.environment_service, "_pkg", None)
            package = package_loader() if callable(package_loader) else None
            matcher = getattr(
                getattr(package, "entry", None),
                "_working_checkout_matches_snapshot", None,
            )
            if not callable(matcher):
                capsule["project_selection"] = {
                    "status": "unknown",
                    "reason": "registered-checkout-matcher-unavailable",
                    "selected_checkout": project_checkout,
                }
                if capsule.get("status") == "ready":
                    capsule["context_conflict_status"] = "ready"
                    capsule["status"] = "unknown"
                return capsule
            def row_matches_checkout(row: dict[str, Any]) -> bool:
                selected = row.get("selected_checkout")
                if isinstance(selected, dict):
                    reference_snapshot = {"selected_checkouts": {
                        repository: selected,
                    }}
                else:
                    # Pre-checkout-identity sessions have no selected_checkout
                    # projection. Their Environment-owned matcher can still
                    # verify one exact legacy repository reference against the
                    # authenticated workspace and the current registered Git
                    # checkout. The matcher rejects missing, duplicate, or
                    # stale branch/HEAD references.
                    references = row.get("repositories")
                    if not isinstance(references, list):
                        return False
                    reference_snapshot = {
                        "campaign": {"repository_refs": references},
                        "workspace": {"root": row.get("workspace_root")},
                    }
                matches = matcher(reference_snapshot, project_checkout)
                if not matches:
                    row_session_id = row.get("session_id")
                    claims = row.get("claims")
                    if isinstance(row_session_id, str) and isinstance(claims, list):
                        matches = any(
                            isinstance(claim, dict)
                            and _claim_matches_working_checkout(
                                claim, project_checkout, repository,
                                session_id=row_session_id,
                            )
                            for claim in claims
                        )
                session_id = row.get("session_id")
                if matches and isinstance(session_id, str):
                    checkout_by_session[session_id] = project_checkout
                return matches

            exact_context_rows = [row for row in exact_context_rows
                                  if row_matches_checkout(row)]
        if task_selector_session_id is not None:
            context_rows = [
                row for row in context_rows
                if row.get("session_id") == task_selector_session_id
            ]
            exact_context_rows = [
                row for row in exact_context_rows
                if row.get("session_id") == task_selector_session_id
            ]
        if exact_session_id is not None:
            context_rows = [
                row for row in context_rows
                if row.get("session_id") == exact_session_id
            ]
            exact_context_rows = [
                row for row in exact_context_rows
                if row.get("session_id") == exact_session_id
            ]
        if not exact_context_rows and project_checkout is not None:
            root_path = project_checkout.get("path")
            repository_root = project_checkout.get("repository_root")
            workspace_root = project_checkout.get("workspace_root")
            common_directory = project_checkout.get("git_common_directory")
            common_identity = project_checkout.get("git_common_directory_identity")
            is_repository_root = (
                isinstance(root_path, str)
                and isinstance(repository_root, str)
                and root_path == repository_root
                and isinstance(workspace_root, str)
                and isinstance(common_directory, str)
                and isinstance(common_identity, str)
            )
            if is_repository_root:
                workspace_module = getattr(package, "workspace", None)
                checkout_verifier = getattr(
                    workspace_module, "verify_registered_checkout", None,
                )
                registered_worktrees = getattr(workspace_module, "_worktrees", None)
                checkout_identity_resolver = getattr(
                    workspace_module, "repository_checkout_identity", None,
                )
                if not callable(checkout_verifier):
                    capsule["project_selection"] = {
                        "status": "unknown",
                        "reason": "registered-worktree-verifier-unavailable",
                        "selected_checkout": project_checkout,
                    }
                    if capsule.get("status") == "ready":
                        capsule["context_conflict_status"] = "ready"
                        capsule["status"] = "unknown"
                    return capsule

                verified_candidates: list[dict[str, Any]] = []
                for row in context_rows:
                    selected = row.get("selected_checkout")
                    selected_identity = isinstance(selected, dict)
                    path_identity: dict[str, Any] | None = None
                    identity_source: dict[str, Any] | None = None
                    if selected_identity:
                        if (
                            selected.get("repository") != repository
                            or not isinstance(selected.get("checkout_identity"), str)
                            or not isinstance(selected.get("branch"), str)
                            or not isinstance(selected.get("head"), str)
                        ):
                            continue
                        candidate_path = selected.get("path")
                        expected_branch = selected["branch"]
                        # The exact registered checkout and branch survive
                        # ordinary commits after the snapshot. HEAD is useful
                        # evidence, but it is not a checkout identity.
                        expected_head = None
                        identity_source = selected
                    else:
                        # Campaign-level definitions can record a repository
                        # checkout relative to their own nested workspace.
                        # Resolve that exact path inside the authorized project
                        # and verify its Git registration and stable identity.
                        # This remains valid after HEAD advances on that branch.
                        references = row.get("repositories")
                        if not isinstance(references, list):
                            continue
                        repository_references = [
                            reference for reference in references
                            if isinstance(reference, dict)
                            and reference.get("repository") == repository
                        ]
                        if not repository_references:
                            continue
                        path_references: list[tuple[Path, dict[str, Any]]] = []
                        for reference in repository_references:
                            reference_path = reference.get("observed_path") or reference.get("path")
                            reference_branch = reference.get("branch")
                            if (not isinstance(reference_path, str) or not reference_path
                                    or not isinstance(reference_branch, str)
                                    or not reference_branch):
                                continue
                            recorded_path = Path(reference_path)
                            if ".." in recorded_path.parts:
                                continue
                            if not recorded_path.is_absolute():
                                recorded_workspace = row.get("workspace_root")
                                if not isinstance(recorded_workspace, str) or not recorded_workspace:
                                    continue
                                recorded_path = Path(recorded_workspace) / recorded_path
                            try:
                                recorded_workspace_path = Path(
                                    str(row.get("workspace_root", ""))
                                ).resolve(strict=True)
                                resolved_recorded_workspace = Path(workspace_root).resolve(
                                    strict=True
                                )
                                recorded_workspace_path.relative_to(resolved_recorded_workspace)
                                raw_recorded_path = Path(os.path.abspath(recorded_path))
                                resolved_recorded_path = raw_recorded_path.resolve(strict=True)
                                raw_recorded_path.relative_to(Path(repository_root))
                            except (OSError, RuntimeError, ValueError):
                                continue
                            if (recorded_workspace_path
                                    != Path(str(row.get("workspace_root", "")))
                                    or raw_recorded_path != resolved_recorded_path
                                    or not resolved_recorded_path.is_dir()):
                                continue
                            path_references.append((resolved_recorded_path, reference))

                        if path_references:
                            contexts = {
                                (str(path), reference.get("branch"),
                                 reference.get("checkout_identity"),
                                 reference.get("git_common_directory_identity"))
                                for path, reference in path_references
                            }
                            if len(contexts) != 1:
                                continue
                            candidate_path, path_identity = path_references[0]
                            candidate_path = str(candidate_path)
                            expected_branch = path_identity["branch"]
                            expected_head = None
                            identity_source = path_identity
                        else:
                            # Pathless older references still need an exact
                            # branch-and-HEAD match in the registered Git list.
                            if (len(repository_references) != 1
                                    or not callable(registered_worktrees)):
                                continue
                            reference = repository_references[0]
                            expected_branch = reference.get("branch")
                            expected_head = reference.get("head")
                            if (not isinstance(expected_branch, str)
                                    or not isinstance(expected_head, str)):
                                continue
                            registry_rows = registered_worktrees(repository_root)
                            matching_worktrees = []
                            for worktree in registry_rows:
                                if not isinstance(worktree, dict):
                                    continue
                                registered_branch = worktree.get("branch", "")
                                if isinstance(registered_branch, str) and registered_branch.startswith(
                                    "refs/heads/"
                                ):
                                    registered_branch = registered_branch.removeprefix(
                                        "refs/heads/"
                                    )
                                if (
                                    registered_branch == expected_branch
                                    and worktree.get("head") == expected_head
                                    and "prunable" not in worktree
                                    and isinstance(worktree.get("path"), str)
                                ):
                                    matching_worktrees.append(worktree)
                            if len(matching_worktrees) != 1:
                                continue
                            candidate_path = matching_worktrees[0]["path"]
                            identity_source = reference

                    if not isinstance(candidate_path, str) or candidate_path == root_path:
                        continue
                    try:
                        verifier_args = {
                            "repository": repository,
                            "workspace_root": workspace_root,
                            "expected_repository_root": repository_root,
                            "expected_branch": expected_branch,
                        }
                        if expected_head is not None:
                            verifier_args["expected_head"] = expected_head
                        verified = checkout_verifier(candidate_path, **verifier_args)
                    except Exception:
                        # A stale or unregistered candidate cannot establish
                        # continuation identity. Keep it out of the match set.
                        continue
                    if not isinstance(verified, dict):
                        continue

                    # Checkout digests are scoped to the Environment session's
                    # workspace root. Recompute them in that same identity
                    # namespace after Control has independently verified the
                    # path under its configured project boundary.
                    recorded_workspace_value = row.get("workspace_root")
                    try:
                        if (not isinstance(recorded_workspace_value, str)
                                or not recorded_workspace_value
                                or not callable(checkout_identity_resolver)):
                            continue
                        if (selected_identity
                                and isinstance(selected.get("workspace_root"), str)
                                and selected.get("workspace_root")
                                != recorded_workspace_value):
                            continue
                        recorded_workspace = Path(recorded_workspace_value)
                        resolved_recorded_workspace = recorded_workspace.resolve(strict=True)
                        authorized_workspace = Path(workspace_root).resolve(strict=True)
                        resolved_recorded_workspace.relative_to(authorized_workspace)
                        if recorded_workspace != resolved_recorded_workspace:
                            continue
                        observed_identity = checkout_identity_resolver(
                            resolved_recorded_workspace, repository, verified["path"],
                        )
                    except (OSError, RuntimeError, ValueError, KeyError, TypeError):
                        continue
                    if not isinstance(observed_identity, dict):
                        continue
                    identity_fields = (
                        "checkout_identity", "git_common_directory_identity",
                        "observed_path",
                    )
                    if (isinstance(identity_source, dict) and any(
                            isinstance(identity_source.get(key), str)
                            and identity_source.get(key) != observed_identity.get(key)
                            for key in identity_fields
                    )):
                        continue
                    if selected_identity and any(
                        isinstance(selected.get(key), str)
                        and selected.get(key) != verified.get(key)
                        for key in (
                            "repository", "path", "repository_root",
                            "git_common_directory", "branch",
                        )
                    ):
                        continue
                    session_id = row.get("session_id")
                    if not isinstance(session_id, str):
                        continue
                    verified_candidates.append(row)
                    checkout_by_session[session_id] = verified

                if verified_candidates:
                    exact_context_rows = verified_candidates
                    selection_basis = (
                        "authenticated-project-root-registered-worktree"
                    )
        if exact_context_rows:
            selectable_rows = [
                row for row in exact_context_rows if is_selectable_continuation(row)
            ]
            if selectable_rows:
                exact_context_rows = selectable_rows
            elif len(exact_context_rows) > 1:
                capsule["project_selection"] = {
                    "status": "unmatched",
                    "reason": "no-active-linked-session-matches-authenticated-project-checkout",
                    "ignored_sessions": sorted(
                        (
                            {
                                "session_id": row.get("session_id"),
                                "lifecycle": row.get("lifecycle"),
                                "project_reference_status": (
                                    row.get("project_reference", {}).get("status")
                                    if isinstance(row.get("project_reference"), dict)
                                    else None
                                ),
                            }
                            for row in exact_context_rows
                        ),
                        key=lambda item: str(item["session_id"]),
                    ),
                }
                if capsule.get("status") == "ready":
                    capsule["context_conflict_status"] = "ready"
                    capsule["status"] = "context-mismatch"
                return capsule
        if not exact_context_rows:
            reason = (
                "no-session-matches-registered-checkout"
                if project_checkout is not None
                else "no-session-matches-project-definition-and-workspace"
            )
            capsule["project_selection"] = {
                "status": "unmatched",
                "reason": reason,
                **({"definition_id": selector[0], "workspace_root": selector[1]}
                   if selector is not None else {}),
                **({"selected_checkout": project_checkout}
                   if project_checkout is not None else {}),
            }
            if capsule.get("status") == "ready":
                capsule["context_conflict_status"] = "ready"
                capsule["status"] = "context-mismatch"
            capsule["next"] = (
                "no session matches the authenticated project checkout; "
                "inspect the visible capsules and continue through an exact context or owner-issued handoff"
            )
            return capsule

        selected_rows = [
            row for row in exact_context_rows if is_selectable_continuation(row)
        ]
        if len(exact_context_rows) > 1 and project_checkout is not None:
            package_loader = getattr(self.environment_service, "_pkg", None)
            package = package_loader() if callable(package_loader) else None
            authoritative, basis, unresolved = (
                self._unique_authoritative_same_checkout_session(
                    exact_context_rows, repository, checkout_by_session, package,
                )
            )
            if unresolved is not None:
                capsule["project_selection"] = unresolved
                capsule["next"] = (
                    "refresh the exact checkout claim and checkpoint projections before selecting a duplicate session"
                )
                if capsule.get("status") == "ready":
                    capsule["context_conflict_status"] = "ready"
                    capsule["status"] = unresolved["status"]
                return capsule
            if authoritative is not None:
                exact_context_rows = [authoritative]
                selected_rows = [authoritative]
                assert basis is not None
                selection_basis = basis
        if len(exact_context_rows) != 1:
            if capsule.get("status") == "ready":
                capsule["context_conflict_status"] = "ready"
                capsule["status"] = "ambiguous"
            capsule["project_selection"] = {
                "status": "ambiguous",
                "reason": (
                    "multiple-sessions-match-bare-project-root-registered-worktrees"
                    if selection_basis ==
                    "authenticated-project-root-registered-worktree"
                    else "multiple-sessions-match-authenticated-project-checkout"
                ),
                **({"definition_id": selector[0], "workspace_root": selector[1]}
                   if selector is not None else {}),
                **({"selected_checkout": project_checkout}
                   if project_checkout is not None else {}),
                "candidate_sessions": sorted(
                    row.get("session_id") for row in exact_context_rows
                    if isinstance(row.get("session_id"), str)
                ),
                **({
                    "candidate_checkouts": sorted(
                        (
                            {
                                "session_id": row.get("session_id"),
                                "checkout_identity": row["selected_checkout"].get(
                                    "checkout_identity"
                                ),
                                "path": row["selected_checkout"].get("path"),
                                "branch": row["selected_checkout"].get("branch"),
                            }
                            for row in exact_context_rows
                            if isinstance(row.get("session_id"), str)
                            and isinstance(row.get("selected_checkout"), dict)
                        ),
                        key=lambda item: item["session_id"],
                    ),
                } if selection_basis ==
                     "authenticated-project-root-registered-worktree" else {}),
            }
            return capsule
        if len(selected_rows) != 1:
            exact = exact_context_rows[0]
            lifecycle = exact.get("lifecycle")
            linked = (exact.get("project_reference") or {}).get("status") == "linked"
            capsule["project_selection"] = {
                "status": "blocked",
                "reason": (
                    "project-context-not-linked" if not linked
                    else "project-session-lifecycle-requires-reconciliation"
                ),
                **({"definition_id": selector[0], "workspace_root": selector[1]}
                   if selector is not None else {}),
                "session_id": exact.get("session_id"),
                "lifecycle": lifecycle,
            }
            if linked and capsule.get("status") == "ready":
                capsule["context_conflict_status"] = "ready"
                capsule["status"] = "reconciliation-required"
            capsule["next"] = (
                "reconcile the exact project session lifecycle before continuing; "
                "handed-off sessions require Environment.accept"
            )
            return capsule
        selected = selected_rows[0]
        selected_session = selected["session_id"]
        if exact_session_id is not None and selected_session != exact_session_id:
            capsule["project_selection"] = {
                "status": "blocked",
                "reason": "exact-session-selector-did-not-match-selected-continuation",
            }
            capsule["status"] = "session-selection-conflict"
            capsule["next"] = (
                "inspect the exact session capsule and retry with its recorded identity"
            )
            return capsule
        selected_checkout = checkout_by_session.get(selected_session, project_checkout)

        claims_package = None
        claims_checker = None
        selected_scope = None
        if selected_checkout is not None:
            package_loader = getattr(self.environment_service, "_pkg", None)
            claims_package = package_loader() if callable(package_loader) else None
            claims_checker = getattr(
                getattr(claims_package, "claims", None), "scopes_conflict", None,
            )
            checkout_path = selected_checkout.get("path")
            if isinstance(checkout_path, str):
                selected_scope = {
                    "kind": "worktree",
                    "repository": repository,
                    "checkout": checkout_path,
                    "branch": selected_checkout.get("branch"),
                    "paths": None,
                    "exclusive": False,
                }

        other_rows = [row for row in rows if row.get("session_id") != selected_session]
        competing_claim_sessions: list[str] = []
        unknown_claim_sessions: list[str] = []
        for row in other_rows:
            claims = row.get("claims")
            claim_ids = row.get("claim_ids")
            session_id = row.get("session_id")
            blocker_id = session_id if isinstance(session_id, str) else "unknown-session"
            if not isinstance(claim_ids, list) or not isinstance(claims, list):
                unknown_claim_sessions.append(blocker_id)
                continue
            projected_claim_ids = [
                str(claim.get("claim_id")) for claim in claims
                if isinstance(claim, dict) and isinstance(claim.get("claim_id"), str)
            ]
            if (row.get("claims_truncated") is True
                    or not all(isinstance(claim_id, str) for claim_id in claim_ids)
                    or len(projected_claim_ids) != len(claims)
                    or sorted(projected_claim_ids) != sorted(claim_ids)):
                unknown_claim_sessions.append(blocker_id)
                continue
            if not claim_ids and not claims:
                continue
            if selected_scope is None or not callable(claims_checker):
                # Without an exact selected checkout and scope checker this
                # view cannot establish overlap. Keep the uncertainty visible;
                # it must not prevent read-only context selection.
                unknown_claim_sessions.append(blocker_id)
                continue
            if len(claim_ids) > len(claims):
                unknown_claim_sessions.append(blocker_id)
                continue
            overlap = False
            unknown = False
            for claim in claims:
                if not isinstance(claim, dict):
                    unknown = True
                    continue
                if claim.get("repository") != repository or claim.get("status") != "held":
                    continue
                scope = claim.get("scope")
                if not isinstance(scope, dict):
                    unknown = True
                    continue
                try:
                    if claims_checker(scope, selected_scope) is not None:
                        overlap = True
                except (TypeError, ValueError):
                    unknown = True
            if overlap:
                competing_claim_sessions.append(blocker_id)
            elif unknown:
                unknown_claim_sessions.append(blocker_id)

        overlapping_sessions = sorted(set(competing_claim_sessions))
        unresolved_sessions = sorted(set(unknown_claim_sessions))
        capsule["coordination"] = {
            "claim_observation_status": (
                "overlap" if overlapping_sessions else
                "incomplete" if unresolved_sessions else "clear"
            ),
            "overlapping_claim_sessions": overlapping_sessions[:8],
            "overlapping_claim_sessions_count": len(overlapping_sessions),
            "overlapping_claim_sessions_truncated": len(overlapping_sessions) > 8,
            "unresolved_claim_sessions": unresolved_sessions[:8],
            "unresolved_claim_sessions_count": len(unresolved_sessions),
            "unresolved_claim_sessions_truncated": len(unresolved_sessions) > 8,
            "mutation_handling": (
                "session selection does not release or override claims; "
                "Environment rechecks current claims against each exact mutation scope"
            ),
        }

        unselected_contexts: dict[tuple[str, str], list[str]] = {}
        for row in other_rows:
            context = (
                str(row.get("definition_id") or ""),
                str(row.get("workspace_root") or ""),
            )
            session_id = row.get("session_id")
            if isinstance(session_id, str):
                unselected_contexts.setdefault(context, []).append(session_id)
        if capsule.get("status") in {"context-conflict", "ambiguous"}:
            capsule["context_conflict_status"] = capsule.get("status")
        capsule["status"] = "ready"
        capsule["selected_session_id"] = selected_session
        selected_context = {
            "definition_id": selected.get("definition_id"),
            "workspace_root": selected.get("workspace_root"),
        }
        capsule["selected_context"] = selected_context
        capsule["selection_basis"] = (
            "authenticated-exact-session-link"
            if exact_session_id is not None else selection_basis
        )
        if project_checkout is not None:
            capsule["selected_checkout"] = selected_checkout
        capsule["unselected_contexts"] = [
            {
                "definition_id": context[0] or None,
                "workspace_root": context[1] or None,
                "session_ids": sorted(session_ids),
                "session_count": len(session_ids),
            }
            for context, session_ids in sorted(unselected_contexts.items())
        ]
        capsule["unselected_contexts_count"] = len(unselected_contexts)
        capsule["unselected_sessions_count"] = len(other_rows)
        capsule["next"] = (
            "continue the selected project session with Environment revalidation; "
            "other same-campaign contexts remain visible and unchanged"
        )
        return capsule

    def _campaign_task_bind(
        self, record: _GrantRecord, argv: list[str], request_id: str,
    ) -> dict[str, Any]:
        """Bind a task selector to one explicitly named session in this project."""
        record.bound_session_id = None
        if record.scope != "project":
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "campaign task binding requires a project-scoped Control grant",
            )
        project = self._project_repository(record)
        values: dict[str, str] = {}
        allowed = {"--campaign-id", "--session-id", "--task-identity"}
        index = 1
        while index < len(argv):
            item = argv[index]
            if item.startswith("--") and "=" in item:
                option, _, value = item.partition("=")
                if option not in allowed:
                    raise ControlError(
                        "ENVIRONMENT_RPC_INVALID_REQUEST",
                        "campaign-bind accepts only campaign, session, and task identity options",
                    )
                step = 1
            elif item in allowed:
                option = item
                if index + 1 >= len(argv) or argv[index + 1].startswith("--"):
                    raise ControlError(
                        "ENVIRONMENT_RPC_INVALID_REQUEST",
                        f"{option} needs a value",
                    )
                value = argv[index + 1]
                step = 2
            else:
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "campaign-bind accepts only --campaign-id, --session-id, and --task-identity",
                )
            if not value or option in values:
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    f"{option} must occur exactly once with a nonempty value",
                )
            values[option] = value
            index += step

        required = {"--campaign-id", "--session-id", "--task-identity"}
        if set(values) != required:
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "campaign-bind requires one explicit campaign, session, and task identity",
            )
        campaign_id = values["--campaign-id"]
        session_id = values["--session-id"]
        task_identity = values["--task-identity"]
        if (len(campaign_id) > 160 or "\x00" in campaign_id
                or not re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", session_id)
                or len(task_identity) > 256 or "\x00" in task_identity):
            raise ControlError(
                "ENVIRONMENT_RPC_INVALID_REQUEST",
                "campaign-bind identity arguments are malformed or exceed their limits",
            )
        if (getattr(self.environment_service, "authenticated_principal_id", None)
                != record.principal_id):
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "campaign task binding is not bound to the Control-authenticated principal",
            )
        binding = self.environment_service.bind_task_identity(
            project, campaign_id, session_id, task_identity, request_id,
        )
        if not isinstance(binding, dict) or binding.get("status") != "bound":
            raise TypeError("Environment returned an unconfirmed task binding")
        record.bound_session_id = session_id
        return {"ok": True, "result": {
            "exit_code": 0,
            "stdout": json.dumps(binding, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            "stderr": "",
            "request_id": request_id,
            "principal_id": record.principal_id,
        }}

    def _campaign_continuation(
        self, record: _GrantRecord, argv: list[str], request_id: str, *, cwd: Path,
    ) -> dict[str, Any]:
        """Return the existing Control-owned capsule for one repository grant.

        Project scope identifies its one immediate checkout. Workspace scope
        uses the cwd already confined by its grant to identify one immediate
        checkout. The caller cannot widen that identity with a repository or
        principal argument; Environment remains the Store lookup authority.
        """
        record.bound_session_id = None
        project = self._project_repository(record, cwd=cwd)
        project_checkout = self._registered_project_checkout(record, project, cwd)
        project_context = None
        campaign_id: str | None = None
        task_identity: str | None = None
        session_id: str | None = None
        index = 1
        while index < len(argv):
            item = argv[index]
            if item in {"--campaign-id", "--task-identity", "--session-id"}:
                option = item
                if index + 1 >= len(argv):
                    raise ControlError(
                        "ENVIRONMENT_RPC_INVALID_REQUEST",
                        f"{option} needs a value",
                    )
                value = argv[index + 1]
                if value.startswith("--"):
                    raise ControlError(
                        "ENVIRONMENT_RPC_INVALID_REQUEST",
                        f"{option} needs a value, not another option",
                    )
                if option == "--campaign-id":
                    if campaign_id is not None:
                        raise ControlError(
                            "ENVIRONMENT_RPC_INVALID_REQUEST",
                            "continuation accepts at most one --campaign-id",
                        )
                    campaign_id = value
                elif option == "--task-identity":
                    if task_identity is not None:
                        raise ControlError(
                            "ENVIRONMENT_RPC_INVALID_REQUEST",
                            "continuation accepts at most one --task-identity",
                        )
                    task_identity = value
                else:
                    if session_id is not None:
                        raise ControlError(
                            "ENVIRONMENT_RPC_INVALID_REQUEST",
                            "continuation accepts at most one --session-id",
                        )
                    session_id = value
                index += 2
            elif (item.startswith("--campaign-id=")
                  or item.startswith("--task-identity=")
                  or item.startswith("--session-id=")):
                option, _, value = item.partition("=")
                if option == "--campaign-id":
                    if campaign_id is not None:
                        raise ControlError(
                            "ENVIRONMENT_RPC_INVALID_REQUEST",
                            "continuation accepts at most one --campaign-id",
                        )
                    campaign_id = value
                elif option == "--task-identity":
                    if task_identity is not None:
                        raise ControlError(
                            "ENVIRONMENT_RPC_INVALID_REQUEST",
                            "continuation accepts at most one --task-identity",
                        )
                    task_identity = value
                else:
                    if session_id is not None:
                        raise ControlError(
                            "ENVIRONMENT_RPC_INVALID_REQUEST",
                            "continuation accepts at most one --session-id",
                        )
                    session_id = value
                index += 1
            else:
                raise ControlError(
                    "ENVIRONMENT_RPC_INVALID_REQUEST",
                    "continuation accepts optional --campaign-id, --task-identity, and --session-id",
                )
        if campaign_id is not None and (
            not campaign_id.strip() or campaign_id.startswith("--")
            or len(campaign_id) > 160 or "\x00" in campaign_id
        ):
            raise ControlError(
                "ENVIRONMENT_CAMPAIGN_ID_INVALID",
                "campaign identity must be bounded nonempty text when supplied",
            )
        if task_identity is not None and (
            not task_identity.strip() or len(task_identity) > 256 or "\x00" in task_identity
        ):
            raise ControlError(
                "ENVIRONMENT_TASK_IDENTITY_INVALID",
                "task identity must be bounded nonempty text when supplied",
            )
        if (session_id is not None
                and not re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", session_id)):
            raise ControlError(
                "ENVIRONMENT_SESSION_INVALID",
                "session identity must be a valid Environment session id",
            )

        # An exact authenticated session link is already the selector. Requiring
        # today's project definition before asking Environment for that session
        # makes legitimate resumptions fail when a task-local definition has
        # since been removed. The exact session is still constrained below by
        # the authenticated repository, registered checkout, principal, and
        # Environment's linked project reference.
        if session_id is None and isinstance(project_checkout, dict):
            project_context = self._project_environment_identity(
                record, project, working_checkout=project_checkout,
                campaign_id=campaign_id,
            )

        if getattr(self.environment_service, "authenticated_principal_id", None) != record.principal_id:
            raise ControlError(
                "ENVIRONMENT_AUTHORITY_DENIED",
                "campaign continuation is not bound to the Control-authenticated principal",
            )
        selector_kwargs = {"session_id": session_id} if session_id is not None else {}
        if project_checkout is None:
            if task_identity is None:
                capsule = self.environment_service.campaign_continuation(
                    project, campaign_id, **selector_kwargs,
                )
            else:
                capsule = self.environment_service.campaign_continuation(
                    project, campaign_id, task_identity,
                    **selector_kwargs,
                )
        elif task_identity is None:
            capsule = self.environment_service.campaign_continuation(
                project,
                campaign_id,
                **selector_kwargs,
                working_checkout=project_checkout,
                definition_id=(project_context[0]
                               if project_context is not None else None),
                workspace_root=(project_context[1]
                                if project_context is not None else None),
            )
        else:
            capsule = self.environment_service.campaign_continuation(
                project, campaign_id, task_identity,
                **selector_kwargs,
                working_checkout=project_checkout,
                definition_id=(project_context[0]
                               if project_context is not None else None),
                workspace_root=(project_context[1]
                                if project_context is not None else None),
            )
        if not isinstance(capsule, dict):
            raise TypeError("Environment returned a non-object continuation capsule")
        project_selection_kwargs = (
            {"exact_session_id": session_id} if session_id is not None else {}
        )
        if project_checkout is None:
            if project_context is None:
                if session_id is None:
                    capsule = self._select_project_campaign_context(
                        capsule, record, project, **project_selection_kwargs,
                    )
                else:
                    # Environment resolves this exact session against the
                    # authenticated principal and linked project reference.
                    # Re-deriving today's definition would hide a valid
                    # non-Git session after its local configuration changes.
                    capsule = self._select_project_campaign_context(
                        capsule, record, project, derive_project_context=False,
                        **project_selection_kwargs,
                    )
            else:
                capsule = self._select_project_campaign_context(
                    capsule, record, project, project_context=project_context,
                    derive_project_context=False,
                    **project_selection_kwargs,
                )
        else:
            capsule = self._select_project_campaign_context(
                capsule, record, project, project_context=project_context,
                derive_project_context=False,
                project_checkout=project_checkout,
                **project_selection_kwargs,
            )
        selected_session = capsule.get("selected_session_id")
        if (selected_session is None and (campaign_id is not None or session_id is not None)
                and capsule.get("status") == "ready"
                and (campaign_id is None or capsule.get("campaign_id") == campaign_id)):
            continuations = capsule.get("continuations")
            continuation_count = capsule.get(
                "continuations_count",
                len(continuations) if isinstance(continuations, list) else None,
            )
            if (isinstance(continuations, list)
                    and len(continuations) == 1
                    and type(continuation_count) is int
                    and continuation_count == 1
                    and capsule.get("continuations_truncated") is not True):
                continuation = continuations[0]
                project_reference = (
                    continuation.get("project_reference")
                    if isinstance(continuation, dict) else None
                )
                campaign_session_ids = (
                    continuation.get("campaign_session_ids")
                    if isinstance(continuation, dict) else None
                )
                candidate_session_id = (
                    continuation.get("session_id")
                    if isinstance(continuation, dict) else None
                )
                if (
                    isinstance(candidate_session_id, str)
                    and re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", candidate_session_id)
                    and (session_id is None or candidate_session_id == session_id)
                    and isinstance(campaign_session_ids, list)
                    and candidate_session_id in campaign_session_ids
                    and isinstance(project_reference, dict)
                    and project_reference.get("status") == "linked"
                    and isinstance(project_reference.get("basis"), list)
                    and bool(project_reference["basis"])
                    and continuation.get("lifecycle") in {
                        "active", "blocked", "waiting", "checkpointed", "abandoned",
                    }
                ):
                    selected_session = candidate_session_id
                    capsule["selected_session_id"] = candidate_session_id
                    capsule["selection_basis"] = "authenticated-explicit-linked-campaign"
                    capsule["selected_context"] = {
                        "definition_id": continuation.get("definition_id"),
                        "workspace_root": continuation.get("workspace_root"),
                    }
        task_selector = capsule.get("task_selector")
        if (
            task_identity is not None
            and isinstance(task_selector, dict)
            and task_selector.get("status") == "resolved"
            and capsule.get("status") == "ready"
            and selected_session != task_selector.get("session_id")
        ):
            capsule["status"] = "task-selector-session-mismatch"
            capsule.pop("selected_session_id", None)
            capsule["project_selection"] = {
                "status": "blocked",
                "reason": "selected-project-session-does-not-match-task-selector",
                "task_selector_session_id": task_selector.get("session_id"),
                "project_session_id": selected_session,
            }
            capsule["next"] = (
                "reconcile the task-selector target with the project's exact Environment session; Control did not select either session"
            )
        if (capsule.get("status") == "ready"
                and capsule.get("selection_basis") in {
                    "authenticated-project-environment-definition",
                    "authenticated-project-environment-and-checkout",
                    "authenticated-project-checkout-live-claim-owner",
                    "authenticated-project-checkout-unique-checkpoint",
                    "authenticated-task-selector",
                    "authenticated-exact-session-link",
                    "authenticated-explicit-linked-campaign",
                    "authenticated-registered-checkout",
                    "authenticated-project-root-registered-worktree",
                }
                and isinstance(selected_session, str)
                and re.fullmatch(r"ses_[A-Za-z0-9_-]{1,120}", selected_session)):
            record.bound_session_id = selected_session
        capsule = self._compact_entry_continuation(capsule)
        capsule["schema_version"] = "mncs.control.campaign-continuation/2"
        return {"ok": True, "result": {
            "exit_code": 0,
            "stdout": json.dumps(capsule, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            "stderr": "",
            "request_id": request_id,
            "principal_id": record.principal_id,
        }}

    def close(self) -> None:
        current_thread = threading.current_thread()
        current_ident = threading.get_ident()
        close_done = self._close_done
        with self._lock:
            if self._closed:
                closing_self = self._closing_thread_id == current_ident
                should_close = False
            else:
                should_close = True
                self._closed = True
                self._closing_thread_id = current_ident
                socket_to_close = self._socket
                self._socket = None
                accept_thread = self._thread
                self._thread = None
                socket_identity = self._socket_identity
                self._socket_identity = None
                grants = list(self._grants.values())
                self._grants.clear()
        if not should_close:
            if not closing_self:
                close_done.wait(timeout=5.0)
            return
        try:
            if socket_to_close is not None:
                try:
                    socket_to_close.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    socket_to_close.close()
                except OSError:
                    pass
            for record in grants:
                record.token_file.unlink(missing_ok=True)
            if socket_identity is not None:
                try:
                    observed = self.socket_path.lstat()
                    if (stat.S_ISSOCK(observed.st_mode) and observed.st_uid == os.getuid()
                            and socket_identity == (observed.st_dev, observed.st_ino)):
                        self.socket_path.unlink()
                except FileNotFoundError:
                    pass
            if accept_thread is not None and accept_thread is not current_thread:
                accept_thread.join(timeout=2.0)
            with self._lock:
                workers = [
                    thread for thread in self._connection_threads
                    if thread is not current_thread
                ]
            deadline = time.monotonic() + 2.0
            for worker in workers:
                remaining = max(0.0, deadline - time.monotonic())
                if remaining <= 0.0:
                    break
                worker.join(timeout=remaining)
            with self._request_condition:
                self._request_records.clear()
            if self._owns_environment_service:
                close_service = getattr(self.environment_service, "close", None)
                if callable(close_service):
                    close_service()
        finally:
            close_done.set()
