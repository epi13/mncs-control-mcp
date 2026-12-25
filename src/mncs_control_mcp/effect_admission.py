"""Canonical exact-effect relational admission & authenticated client principals (Phase V-A).

Eliminates unmediated mutating MCP tools and server-wide principal collapse:
- Every mutating, destructive, process-launching, or network-mutating tool in
  `mncs-control-mcp` is declared in `MUTATING_TOOL_EFFECTS` and routed through
  `EffectAdmissionGate.admit(...)` before any filesystem, Git, process, or
  external-service side effect occurs.
- Distinct client and session principals (`cli_<sha256[:32]>`) are derived from
  authenticated operator/peer/session bindings with explicit continuity and
  narrowed delegation lineage (`delegated_from`, `allowed_scopes`,
  `allowed_actions`, `revoked`), preventing accidental identity collapse and
  disallowing principal spoofing from untrusted tool arguments.
- Exact-effect admission evaluates canonical `mncs_rights_provenance.relations`
  over bound `(principal, intent, Effect(resource, revision, action))` inputs
  and enforces live principal/ancestor revocation, scope confinement, and
  Environment claim/fence boundaries without relying on fragile command-string
  classification.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import ControlError

STRUCTURED_RPC_PROTOCOL = "mncs.environment.rpc/2"

# Complete inventory of all 45 mutating / destructive / process-launching /
# network-mutating tools registered on `server.py`. Every tool listed here is
# mediated by `EffectAdmissionGate.admit(...)` inside `server.py::invoke()`.
MUTATING_TOOL_EFFECTS: dict[str, tuple[str, str]] = {
    # Filesystem / journal bundle mutations
    "file_write": ("write", "filesystem"),
    "file_patch": ("mutate", "filesystem"),
    "file_mkdir": ("write", "filesystem"),
    "file_move": ("mutate", "filesystem"),
    "file_copy": ("write", "filesystem"),
    "file_delete": ("delete", "filesystem"),
    "journal_context_collect": ("write", "journal"),
    # Workspace / project / storage mutations
    "project_create": ("write", "workspace"),
    "workspace_storage_reclaim": ("delete", "workspace"),
    # Terminal & process launchers / controls
    "terminal_exec": ("execute", "process"),
    "terminal_start": ("execute", "process"),
    "terminal_write": ("execute", "process"),
    "terminal_stop": ("execute", "process"),
    "control_job_stop": ("execute", "process"),
    # Git mutations
    "git_worktree_add": ("mutate", "git"),
    "git_worktree_prepare": ("mutate", "git"),
    "git_create_branch": ("mutate", "git"),
    "git_checkout": ("mutate", "git"),
    "git_merge": ("merge", "git"),
    "git_add": ("mutate", "git"),
    "git_commit": ("mutate", "git"),
    "git_fetch": ("execute", "git"),
    "git_pull": ("merge", "git"),
    "git_push": ("publish", "git"),
    "git_clone": ("write", "git"),
    "git_restore": ("mutate", "git"),
    "git_stash": ("mutate", "git"),
    # Testing / verification / Forge / shadow execution
    "test_run": ("execute", "verification"),
    "project_check": ("execute", "verification"),
    "run_mncs_evaluation": ("execute", "verification"),
    "forge_candidate_refresh": ("mutate", "forge"),
    "specialist_route_shadow": ("execute", "shadow"),
    # Durable experiments, replication, Fabric dispatch
    "experiment_start": ("execute", "experiment"),
    "experiment_stop": ("execute", "experiment"),
    "experiment_attach_reference": ("mutate", "experiment"),
    "experiment_publish": ("publish", "experiment"),
    "experiment_rerun": ("execute", "experiment"),
    "experiment_replicate": ("execute", "experiment"),
    "dispatch_fabric_job": ("execute", "fabric"),
    "fabric_schedule_tick": ("execute", "fabric"),
    # Environment mutations
    "env_enter": ("mutate", "environment"),
    "env_campaign_task_bind": ("mutate", "environment"),
    "env_resume": ("mutate", "environment"),
    "env_claim_acquire": ("mutate", "environment"),
    "env_claim_release": ("mutate", "environment"),
}

# Internal opt-in side-effecting sub-operations invoked inside otherwise read-only tools
# (e.g. `fabric_work_status(..., sync_commons=True)`). Kept separate from `MUTATING_TOOL_EFFECTS`
# so the MCP tool manifest matches `non_ro` 1-to-1 while still gating every side effect.
INTERNAL_EFFECT_OPERATIONS: dict[str, tuple[str, str]] = {
    "commons_work_transition": ("mutate", "commons"),
}

ALL_EFFECT_ACTIONS = frozenset({"read", "write", "mutate", "execute", "delete", "merge", "publish"})


def _canonical_digest(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def derive_client_principal_id(
    base_principal_id: str,
    *,
    client_id: str,
    session_id: str | None = None,
    peer_pid: int | None = None,
    peer_start_ticks: str | None = None,
    working_root: str | None = None,
) -> str:
    """Deterministically derive an authenticated client/session principal distinct from server root."""
    material: dict[str, Any] = {
        "schema": "mncs.control.client-principal/1",
        "base_principal_id": base_principal_id,
        "client_id": client_id,
    }
    if session_id is not None:
        material["session_id"] = session_id
    if peer_pid is not None:
        material["peer_pid"] = int(peer_pid)
    if peer_start_ticks is not None:
        material["peer_start_ticks"] = str(peer_start_ticks)
    if working_root is not None:
        material["working_root"] = str(working_root)
    digest = hashlib.sha256(
        json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return f"cli_{digest[:32]}"


@dataclass
class PrincipalRecord:
    principal_id: str
    client_id: str
    delegated_from: str
    session_id: str | None = None
    allowed_projects: frozenset[str] | None = None  # None means all workspace projects
    allowed_actions: frozenset[str] = field(default_factory=lambda: ALL_EFFECT_ACTIONS)
    allow_workspace_scope: bool = True
    allow_network: bool = True
    delegation_depth: int = 0
    issued_at: float = field(default_factory=time.time)
    revoked: bool = False
    revoked_reason: str | None = None


@dataclass(frozen=True)
class EffectAdmissionReceipt:
    admission_id: str
    principal_id: str
    delegated_from: str
    session_id: str | None
    tool: str
    action: str
    domain: str
    resource: str
    project: str | None
    scope: str
    network: bool
    verdict: str
    relational_outcome: str
    evidence_digest: str
    admitted_at: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "admission_id": self.admission_id,
            "principal_id": self.principal_id,
            "delegated_from": self.delegated_from,
            "session_id": self.session_id,
            "tool": self.tool,
            "action": self.action,
            "domain": self.domain,
            "resource": self.resource,
            "project": self.project,
            "scope": self.scope,
            "network": self.network,
            "verdict": self.verdict,
            "relational_outcome": self.relational_outcome,
            "evidence_digest": self.evidence_digest,
            "admitted_at": self.admitted_at,
        }


class PrincipalRegistry:
    """Thread-safe authenticated client/session principal registry with narrowed delegation & revocation."""

    def __init__(self, base_principal_id: str) -> None:
        self.base_principal_id = base_principal_id
        self._lock = threading.RLock()
        self._principals: dict[str, PrincipalRecord] = {}
        self._session_owners: dict[str, str] = {}
        # Register the root operator-instance principal & default local MCP client principal.
        self._root = PrincipalRecord(
            principal_id=base_principal_id,
            client_id="control-operator-root",
            delegated_from=base_principal_id,
            allowed_projects=None,
            allowed_actions=ALL_EFFECT_ACTIONS,
            allow_workspace_scope=True,
            allow_network=True,
            delegation_depth=0,
        )
        self._principals[base_principal_id] = self._root
        self.default_client_principal = self.issue_client_principal(
            client_id="mcp-default-client",
        )
        self._active_principal_tls = threading.local()

    def active_principal_id(self) -> str:
        val = getattr(self._active_principal_tls, "principal_id", None)
        return str(val) if isinstance(val, str) and val else self.default_client_principal.principal_id

    def set_active_principal(self, principal_id: str | None) -> str | None:
        previous = getattr(self._active_principal_tls, "principal_id", None)
        if principal_id is None:
            self._active_principal_tls.principal_id = None
        else:
            with self._lock:
                if principal_id not in self._principals:
                    raise ControlError(
                        "PRINCIPAL_UNKNOWN",
                        f"unauthenticated principal {principal_id!r}",
                    )
                if self.is_revoked(principal_id):
                    raise ControlError(
                        "PRINCIPAL_REVOKED",
                        f"revoked principal {principal_id!r} cannot be activated",
                    )
            self._active_principal_tls.principal_id = principal_id
        return previous

    def issue_client_principal(
        self,
        *,
        client_id: str,
        session_id: str | None = None,
        peer_pid: int | None = None,
        peer_start_ticks: str | None = None,
        working_root: str | None = None,
        allowed_projects: Sequence[str] | None = None,
        allowed_actions: Sequence[str] | None = None,
        allow_workspace_scope: bool = True,
        allow_network: bool = True,
    ) -> PrincipalRecord:
        if not isinstance(client_id, str) or not client_id.strip():
            raise ControlError("PRINCIPAL_INVALID", "client_id must be non-empty")
        pid = derive_client_principal_id(
            self.base_principal_id,
            client_id=client_id.strip(),
            session_id=session_id,
            peer_pid=peer_pid,
            peer_start_ticks=peer_start_ticks,
            working_root=working_root,
        )
        actions = frozenset(allowed_actions) if allowed_actions is not None else ALL_EFFECT_ACTIONS
        if not actions.issubset(ALL_EFFECT_ACTIONS):
            raise ControlError("PRINCIPAL_INVALID", "unsupported effect actions in principal grant")
        projects = (
            frozenset(p.strip().casefold() for p in allowed_projects)
            if allowed_projects is not None
            else None
        )
        with self._lock:
            existing = self._principals.get(pid)
            if existing is not None:
                return existing
            record = PrincipalRecord(
                principal_id=pid,
                client_id=client_id.strip(),
                delegated_from=self.base_principal_id,
                session_id=session_id,
                allowed_projects=projects,
                allowed_actions=actions,
                allow_workspace_scope=allow_workspace_scope,
                allow_network=allow_network,
                delegation_depth=1,
            )
            self._principals[pid] = record
            if session_id is not None and session_id not in self._session_owners:
                self._session_owners[session_id] = pid
            return record

    def delegate_principal(
        self,
        parent_principal_id: str,
        *,
        child_client_id: str,
        allowed_projects: Sequence[str] | None = None,
        allowed_actions: Sequence[str] | None = None,
        allow_workspace_scope: bool | None = None,
        allow_network: bool | None = None,
        session_id: str | None = None,
    ) -> PrincipalRecord:
        """Create a strictly narrowed delegated child principal (no scope or action expansion)."""
        with self._lock:
            parent = self._principals.get(parent_principal_id)
            if parent is None:
                raise ControlError("PRINCIPAL_UNKNOWN", f"unknown parent principal {parent_principal_id!r}")
            if self.is_revoked(parent_principal_id):
                raise ControlError("PRINCIPAL_REVOKED", "revoked principal cannot delegate authority")
            if parent.delegation_depth >= 8:
                raise ControlError("DELEGATION_DEPTH_EXCEEDED", "delegation depth limit exceeded")

            child_actions = (
                frozenset(allowed_actions)
                if allowed_actions is not None
                else parent.allowed_actions
            )
            if not child_actions.issubset(parent.allowed_actions):
                raise ControlError(
                    "DELEGATION_SCOPE_EXPANSION",
                    "delegated actions cannot expand beyond parent principal",
                )

            if allowed_projects is None:
                child_projects = parent.allowed_projects
            else:
                requested_projects = frozenset(p.strip().casefold() for p in allowed_projects)
                if parent.allowed_projects is not None and not requested_projects.issubset(parent.allowed_projects):
                    raise ControlError(
                        "DELEGATION_SCOPE_EXPANSION",
                        "delegated projects cannot expand beyond parent principal",
                    )
                child_projects = requested_projects

            child_ws = parent.allow_workspace_scope if allow_workspace_scope is None else bool(allow_workspace_scope)
            if child_ws and not parent.allow_workspace_scope:
                raise ControlError(
                    "DELEGATION_SCOPE_EXPANSION",
                    "delegated principal cannot gain workspace scope",
                )

            child_net = parent.allow_network if allow_network is None else bool(allow_network)
            if child_net and not parent.allow_network:
                raise ControlError(
                    "DELEGATION_SCOPE_EXPANSION",
                    "delegated principal cannot gain network access",
                )

            if not isinstance(child_client_id, str) or not child_client_id.strip():
                raise ControlError("PRINCIPAL_INVALID", "child_client_id must be non-empty")
            effective_session = session_id if session_id is not None else parent.session_id
            pid = derive_client_principal_id(
                parent.principal_id,
                client_id=child_client_id.strip(),
                session_id=effective_session,
            )
            existing_child = self._principals.get(pid)
            if existing_child is not None and self.is_revoked(pid):
                raise ControlError(
                    "PRINCIPAL_REVOKED",
                    f"delegated principal {pid} has been revoked and cannot be re-issued",
                )
            child = PrincipalRecord(
                principal_id=pid,
                client_id=child_client_id.strip(),
                delegated_from=parent.principal_id,
                session_id=effective_session,
                allowed_projects=child_projects,
                allowed_actions=child_actions,
                allow_workspace_scope=child_ws,
                allow_network=child_net,
                delegation_depth=parent.delegation_depth + 1,
            )
            self._principals[pid] = child
            return child

    def revoke_principal(self, principal_id: str, reason: str = "revoked") -> None:
        with self._lock:
            rec = self._principals.get(principal_id)
            if rec is None:
                raise ControlError("PRINCIPAL_UNKNOWN", f"unknown principal {principal_id!r}")
            rec.revoked = True
            rec.revoked_reason = reason

    def is_revoked(self, principal_id: str) -> bool:
        with self._lock:
            seen: set[str] = set()
            cur: str | None = principal_id
            while cur is not None and cur not in seen:
                seen.add(cur)
                rec = self._principals.get(cur)
                if rec is None:
                    return True
                if rec.revoked:
                    return True
                if rec.delegated_from == cur:
                    break
                cur = rec.delegated_from
            return False

    def is_ancestor_or_same(self, ancestor_id: str, candidate_id: str) -> bool:
        with self._lock:
            seen: set[str] = set()
            cur: str | None = candidate_id
            while cur is not None and cur not in seen:
                if cur == ancestor_id:
                    return True
                seen.add(cur)
                rec = self._principals.get(cur)
                if rec is None or rec.delegated_from == cur:
                    break
                cur = rec.delegated_from
            return False

    def verify_session_continuity(self, principal_id: str, session_id: str) -> None:
        with self._lock:
            if self.is_revoked(principal_id):
                raise ControlError(
                    "PRINCIPAL_REVOKED",
                    f"principal {principal_id} or its ancestor has been revoked",
                )
            owner = self._session_owners.get(session_id)
            if owner is None:
                self._session_owners[session_id] = principal_id
                return
            if owner == principal_id or self.is_ancestor_or_same(owner, principal_id):
                return
            raise ControlError(
                "SESSION_CONTINUITY_DENIED",
                f"principal {principal_id} is not authorized to continue session {session_id}",
            )

    def get(self, principal_id: str) -> PrincipalRecord | None:
        with self._lock:
            return self._principals.get(principal_id)


def _relations_provider():
    try:
        from mncs_rights_provenance import relations
    except ImportError:
        return None
    return relations


def relations_provider_status() -> dict[str, str]:
    """Import availability only. Never authorize an effect from this observation."""
    if _relations_provider() is not None:
        return {"status": "importable"}
    return _unavailable_provider()


def _unavailable_provider() -> dict[str, str]:
    return {
        "status": "unavailable",
        "reason": "rights_provider_import_failed",
        "provider": "mncs_rights_provenance.relations",
        "next": "Check the approved Rights installation in the Control interpreter. "
                "For inspection use file_read within the granted project.",
    }


def _evaluate_native_relation(
    *,
    principal_id: str,
    intent: str,
    resource: str,
    revision: str,
    action: str,
    permitted: bool,
    evidence_digest: str,
) -> str:
    """Evaluate exact-effect relational outcome via `mncs_rights_provenance.relations`."""
    relations = _relations_provider()
    if relations is None:
        raise ControlError(
            "EFFECT_ADMISSION_DENIED",
            f"Control cannot evaluate {intent}: Rights provider unavailable",
            details={"tool": intent, "relational_outcome": "Decline",
                     "evaluation": "not_run", **_unavailable_provider()},
        )

    eff = relations.Effect(resource, revision, action)
    verdict = relations.Verdict.PASS if permitted else relations.Verdict.FAIL
    rows = tuple(
        relations.Relation(
            participant=f"agent:{principal_id}",
            intent=intent,
            effect=eff,
            dimension=dim,
            verdict=verdict if dim == "right" else relations.Verdict.PASS,
            evidence=evidence_digest,
        )
        for dim in relations.DIMENSIONS
    )
    snap = relations.Snapshot("mncs.control.effect-admission/1", 1, 0, 2**31, rows)
    req = relations.Request(f"agent:{principal_id}", intent, (eff,))
    dec = snap.evaluate(req, now=1, current_digest=snap.digest)
    return dec.outcome.value


class EffectAdmissionGate:
    """Canonical exact-effect relational admission gate for all mutating Control tools."""

    def __init__(
        self,
        *,
        registry: PrincipalRegistry,
        workspace_root: Path,
        environment_rpc: Any | None = None,
    ) -> None:
        self.registry = registry
        self.workspace_root = Path(workspace_root).resolve()
        self.environment_rpc = environment_rpc
        self._lock = threading.RLock()
        self._receipts: list[EffectAdmissionReceipt] = []
        self._protected_projects: set[str] = set()

    def protect_project(self, project: str) -> None:
        with self._lock:
            self._protected_projects.add(project.strip().casefold())

    def unprotect_project(self, project: str) -> None:
        with self._lock:
            self._protected_projects.discard(project.strip().casefold())

    def recent_receipts(self) -> list[dict[str, Any]]:
        with self._lock:
            return [r.as_dict() for r in self._receipts[-64:]]

    def _canonical_project(self, project: Any, path_hint: Any, *, allow_nonexistent: bool = False) -> str | None:
        if isinstance(project, str) and project.strip():
            norm = os.path.normpath(project.strip())
            if norm not in {".", ".."} and not norm.startswith("../"):
                return norm.split("/", 1)[0]
        if isinstance(path_hint, str) and path_hint.strip():
            raw = path_hint.strip().lstrip("/")
            # Resolve .. components lexically against workspace_root so allowed/../protected/x -> protected
            normalized = Path(os.path.normpath(str(self.workspace_root / raw)))
            try:
                rel = normalized.relative_to(self.workspace_root)
            except ValueError:
                return None
            if rel.parts:
                first = rel.parts[0]
                if first and first not in {".", ".."}:
                    if allow_nonexistent or (self.workspace_root / first).exists():
                        return first
        return None

    def admit(
        self,
        tool_name: str,
        *,
        args_metadata: Mapping[str, Any] | None = None,
        call_kwargs: Mapping[str, Any] | None = None,
        call_args: Sequence[Any] = (),
        principal_id: str | None = None,
        session_id: str | None = None,
    ) -> EffectAdmissionReceipt:
        effect_spec = MUTATING_TOOL_EFFECTS.get(tool_name) or INTERNAL_EFFECT_OPERATIONS.get(tool_name)
        if effect_spec is None:
            raise ControlError(
                "EFFECT_ADMISSION_UNKNOWN_TOOL",
                f"tool {tool_name!r} is not registered in MUTATING_TOOL_EFFECTS",
            )
        action, domain = effect_spec
        meta = dict(args_metadata or {})
        kw = dict(call_kwargs or {})

        # Resolve authenticated principal strictly from registry/active binding (never untrusted metadata).
        eff_principal_id = principal_id or self.registry.active_principal_id()
        record = self.registry.get(eff_principal_id)
        if record is None:
            raise ControlError(
                "EFFECT_ADMISSION_DENIED",
                f"unauthenticated principal {eff_principal_id!r} denied for {tool_name}",
            )
        if self.registry.is_revoked(eff_principal_id):
            raise ControlError(
                "EFFECT_ADMISSION_DENIED",
                f"principal {eff_principal_id} or its delegating ancestor is revoked",
                details={"tool": tool_name, "action": action, "principal_id": eff_principal_id},
            )

        eff_session_id = session_id or record.session_id or (
            str(meta["session_id"]) if isinstance(meta.get("session_id"), str) and meta.get("session_id") else None
        )
        if eff_session_id is not None:
            self.registry.verify_session_continuity(eff_principal_id, eff_session_id)
            if self.environment_rpc is not None:
                rpc_lock = getattr(self.environment_rpc, "_lock", None)
                if rpc_lock is not None:
                    with rpc_lock:
                        is_fenced = eff_session_id in getattr(self.environment_rpc, "_fenced_sessions", set())
                else:
                    is_fenced = eff_session_id in getattr(self.environment_rpc, "_fenced_sessions", set())
                if is_fenced:
                    raise ControlError(
                        "EFFECT_ADMISSION_DENIED",
                        f"session {eff_session_id} is fenced after claim recovery",
                        details={"tool": tool_name, "session_id": eff_session_id},
                    )

        # Determine exact target project(s), scope, and network capability from ALL path/repo arguments.
        explicit_proj = meta.get("project") or kw.get("project") or meta.get("repository") or kw.get("repository")
        candidate_hints = [
            h for h in (
                meta.get("path"),
                meta.get("source"),
                meta.get("destination"),
                meta.get("cwd"),
                kw.get("path"),
                kw.get("source"),
                kw.get("destination"),
                kw.get("cwd"),
                (call_args[0] if call_args and isinstance(call_args[0], str) else None),
            )
            if isinstance(h, str) and h.strip()
        ]
        allow_new_proj = tool_name in {"git_clone", "project_create"}
        target_projects: list[str] = []
        if isinstance(explicit_proj, str) and explicit_proj.strip():
            cp = self._canonical_project(explicit_proj, None, allow_nonexistent=allow_new_proj)
            if cp is not None:
                target_projects.append(cp)
        for hint in candidate_hints:
            cp = self._canonical_project(None, hint, allow_nonexistent=allow_new_proj)
            if cp is not None and cp not in target_projects:
                target_projects.append(cp)
        project = target_projects[0] if target_projects else None
        scope = str(meta.get("scope") or kw.get("scope") or ("project" if project else "workspace"))
        network = bool(meta.get("network") or kw.get("network") or action == "publish")

        # Action confinement
        if action not in record.allowed_actions:
            raise ControlError(
                "EFFECT_ADMISSION_DENIED",
                f"principal {eff_principal_id} is not permitted action {action!r} via {tool_name}",
                details={"tool": tool_name, "action": action, "principal_id": eff_principal_id},
            )

        # Capability confinement (never relies on command-string classification!)
        if scope == "workspace" and not record.allow_workspace_scope:
            raise ControlError(
                "EFFECT_ADMISSION_DENIED",
                f"principal {eff_principal_id} is confined to project scope and cannot execute workspace-scoped {tool_name}",
                details={"tool": tool_name, "scope": scope, "principal_id": eff_principal_id},
            )
        if network and not record.allow_network:
            raise ControlError(
                "EFFECT_ADMISSION_DENIED",
                f"principal {eff_principal_id} is not permitted network-capable {tool_name}",
                details={"tool": tool_name, "network": True, "principal_id": eff_principal_id},
            )

        # Project scope confinement & protected project boundary (check ALL targeted projects!)
        if target_projects:
            for tp in target_projects:
                proj_key = tp.strip().casefold()
                if record.allowed_projects is not None and proj_key not in record.allowed_projects:
                    raise ControlError(
                        "EFFECT_ADMISSION_DENIED",
                        f"principal {eff_principal_id} is not authorized for project {tp!r}",
                        details={"tool": tool_name, "project": tp, "principal_id": eff_principal_id},
                    )
                with self._lock:
                    if proj_key in self._protected_projects:
                        raise ControlError(
                            "EFFECT_ADMISSION_DENIED",
                            f"project {tp!r} is protected against {action!r} via {tool_name}",
                            details={"tool": tool_name, "project": tp, "action": action},
                        )
        elif record.allowed_projects is not None:
            raise ControlError(
                "EFFECT_ADMISSION_DENIED",
                f"project-confined principal {eff_principal_id} must target an authorized project for {tool_name}",
                details={"tool": tool_name, "principal_id": eff_principal_id},
            )

        # Canonical exact-effect resource identity
        rel_path = str(meta.get("path") or kw.get("path") or "")
        resource_label = (
            f"repo:{project}:{rel_path or tool_name}"
            if project
            else f"workspace:{domain}:{tool_name}"
        )
        revision = _canonical_digest(
            {
                "workspace": str(self.workspace_root),
                "project": project,
                "path": rel_path,
                "scope": scope,
                "network": network,
            }
        )
        evidence_digest = _canonical_digest(
            {
                "principal_id": eff_principal_id,
                "delegated_from": record.delegated_from,
                "session_id": eff_session_id,
                "tool": tool_name,
                "action": action,
                "resource": resource_label,
                "revision": revision,
            }
        )
        relational_outcome = _evaluate_native_relation(
            principal_id=eff_principal_id,
            intent=tool_name,
            resource=resource_label,
            revision=revision,
            action=action,
            permitted=True,
            evidence_digest=evidence_digest,
        )
        if relational_outcome != "Proceed":
            raise ControlError(
                "EFFECT_ADMISSION_DENIED",
                f"relational admission refused {tool_name} ({relational_outcome})",
                details={"tool": tool_name, "relational_outcome": relational_outcome},
            )

        receipt = EffectAdmissionReceipt(
            admission_id="adm_" + secrets.token_hex(12),
            principal_id=eff_principal_id,
            delegated_from=record.delegated_from,
            session_id=eff_session_id,
            tool=tool_name,
            action=action,
            domain=domain,
            resource=resource_label,
            project=project,
            scope=scope,
            network=network,
            verdict="allow",
            relational_outcome=relational_outcome,
            evidence_digest=evidence_digest,
            admitted_at=time.time(),
        )
        with self._lock:
            self._receipts.append(receipt)
            if len(self._receipts) > 256:
                self._receipts = self._receipts[-128:]
        return receipt
