"""Verified Environment source selection and controlled operational activation.

Control composes the sibling ``mncs-environment`` checkout at its committed
local ``main`` revision. Development may leave that configured checkout dirty,
so Control also verifies independent registered operational checkouts recorded
through an explicit activation state. Only clean, registered worktrees with a
matching Git identity and a revision contained in local ``main`` are eligible.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import ControlConfig
from .errors import ControlError

ENVIRONMENT_UNAVAILABLE = "ENVIRONMENT_UNAVAILABLE"
SOURCE_STATE_SCHEMA = "mncs.control.environment-source/1"
_GIT_OBJECT_ID = re.compile(r"^(?:[a-f0-9]{40}|[a-f0-9]{64})$")
_MAX_STATE_BYTES = 64 * 1024


@dataclass(frozen=True)
class EnvironmentSourceSelection:
    path: Path
    reason: str
    revision: str | None
    main_revision: str | None
    branch: str | None
    configured_root: Path
    workspace_root: Path
    state_path: Path | None
    state: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "reason": self.reason,
            "revision": self.revision,
            "main_revision": self.main_revision,
            "branch": self.branch,
            "configured_path": str(self.configured_root),
            "workspace_root": str(self.workspace_root),
            "state_path": str(self.state_path) if self.state_path is not None else None,
        }


def environment_source_state_path(config: ControlConfig) -> Path:
    return config.audit_path.expanduser().resolve().parent / "environment-source.json"


def _run_git(
    path: Path, *arguments: str, timeout: float = 5.0,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["git", "-C", str(path), *arguments],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            f"mncs-environment Git identity could not be verified: {exc}",
            details={"path": str(path)},
        ) from exc


def _git(path: Path, *arguments: str, timeout: float = 5.0) -> str:
    completed = _run_git(path, *arguments, timeout=timeout)
    if completed.returncode != 0:
        diagnostic = (completed.stderr or completed.stdout or "").strip()[:500]
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            "mncs-environment Git identity could not be verified: "
            + (diagnostic or "git command failed"),
            details={"path": str(path)},
        )
    return completed.stdout.strip()


def _safe_workspace_path(path: Path, workspace: Path) -> Path | None:
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = workspace / candidate
    candidate = Path(os.path.abspath(candidate))
    try:
        relative = candidate.relative_to(workspace)
    except ValueError:
        return None
    if not relative.parts:
        return candidate if candidate.is_dir() and not candidate.is_symlink() else None
    current = workspace
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            return None
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if resolved != candidate:
        return None
    return resolved


def _operational_base(workspace: Path) -> Path:
    return Path(os.path.abspath(workspace / ".mncs" / "operational"))


def _operational_path(path: Path, workspace: Path) -> Path | None:
    resolved = _safe_workspace_path(path, workspace)
    if resolved is None:
        return None
    try:
        relative = resolved.relative_to(_operational_base(workspace))
    except ValueError:
        return None
    if not relative.parts:
        return None
    return resolved


def _worktree_entries(path: Path) -> list[dict[str, str]]:
    output = _git(path, "worktree", "list", "--porcelain")
    entries: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for line in (*output.splitlines(), ""):
        if not line:
            if current:
                entries.append(current)
                current = {}
            continue
        key, _, value = line.partition(" ")
        if key in {
            "worktree", "HEAD", "branch", "prunable", "bare", "detached", "locked",
        }:
            current[key] = value
    return entries


def _registered_entry(
    path: Path, entries: list[dict[str, str]], expected_revision: str,
) -> dict[str, str] | None:
    for entry in entries:
        if entry.get("prunable") is not None or entry.get("bare") is not None:
            continue
        raw_path = entry.get("worktree")
        if not raw_path or entry.get("HEAD") != expected_revision:
            continue
        try:
            candidate = Path(os.path.abspath(raw_path))
            if candidate.is_symlink() or candidate.resolve(strict=True) != path:
                continue
        except (OSError, RuntimeError):
            continue
        return entry
    return None


def _verify_checkout(
    path: Path,
    *,
    workspace: Path,
    common_directory: Path,
    expected_revision: str,
    entries: list[dict[str, str]],
    operational_only: bool = False,
) -> dict[str, Any] | None:
    resolved = (
        _operational_path(path, workspace)
        if operational_only
        else _safe_workspace_path(path, workspace)
    )
    if resolved is None:
        return None
    entry = _registered_entry(resolved, entries, expected_revision)
    if entry is None:
        return None
    try:
        identity = _git(
            resolved,
            "rev-parse", "--path-format=absolute",
            "--show-toplevel", "--git-common-dir",
        ).splitlines()
        if len(identity) != 2:
            return None
        candidate_top = Path(identity[0]).resolve(strict=True)
        candidate_common = Path(identity[1]).resolve(strict=True)
        head = _git(resolved, "rev-parse", "HEAD")
        dirty = _git(resolved, "status", "--porcelain=v1", "--untracked-files=all")
    except ControlError:
        return None
    if (
        candidate_top != resolved
        or candidate_common != common_directory
        or head != expected_revision
        or dirty
    ):
        return None
    package = next(
        (
            resolved / suffix
            for suffix in ("mncs_env", "src/mncs_env")
            if (resolved / suffix).exists() or (resolved / suffix).is_symlink()
        ),
        None,
    )
    if (
        package is None
        or package.is_symlink()
        or not package.is_dir()
        or (package / "__init__.py").is_symlink()
        or not (package / "__init__.py").is_file()
    ):
        return None
    for child in package.rglob("*"):
        if child.is_symlink():
            return None
    return {
        "path": resolved,
        "revision": head,
        "branch": entry.get("branch"),
    }


def _repository_identity(
    configured_root: Path, authorized_workspace: Path,
) -> tuple[Path, Path, Path, str, list[dict[str, str]]] | None:
    requested = Path(configured_root).expanduser()
    if not requested.exists():
        return None
    if requested.is_symlink():
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            "configured mncs-environment checkout must not be a symbolic link",
            details={"path": str(requested)},
        )
    workspace = Path(authorized_workspace).expanduser().resolve(strict=True)
    root = _safe_workspace_path(requested, workspace)
    if root is None:
        if requested.is_dir():
            return None
        return None
    if not ((root / ".git").is_dir() or (root / ".git").is_file()):
        return None
    if root.parent != workspace:
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            "configured mncs-environment checkout is not a direct repository in the authorized workspace",
            details={"path": str(root), "workspace": str(workspace)},
        )

    try:
        identity = _git(
            root,
            "rev-parse", "--path-format=absolute",
            "--show-toplevel", "--git-common-dir",
            "--verify", "refs/heads/main",
        ).splitlines()
        if len(identity) != 3 or not _GIT_OBJECT_ID.fullmatch(identity[2]):
            raise ControlError(ENVIRONMENT_UNAVAILABLE, "incomplete Environment Git identity")
        top_level = Path(identity[0]).resolve(strict=True)
        common_directory = Path(identity[1]).resolve(strict=True)
        main_revision = identity[2]
    except ControlError as exc:
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            "mncs-environment has no verified repository and local main revision",
            details={"path": str(root)},
        ) from exc
    if top_level != root:
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            "configured mncs-environment path is not its Git repository root",
            details={"path": str(root), "git_top_level": str(top_level)},
        )
    entries = _worktree_entries(root)
    return root, workspace, common_directory, main_revision, entries


def _validate_record(value: Any, field: str, timestamp_field: str) -> dict[str, str] | None:
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {"path", "revision", timestamp_field}:
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            f"Environment source state {field} record is invalid",
        )
    path = value.get("path")
    revision = value.get("revision")
    timestamp = value.get(timestamp_field)
    if (
        not isinstance(path, str) or not path or not Path(path).is_absolute()
        or not isinstance(revision, str) or _GIT_OBJECT_ID.fullmatch(revision) is None
        or not isinstance(timestamp, str) or not timestamp or len(timestamp) > 64
        or "\x00" in timestamp
    ):
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            f"Environment source state {field} record is invalid",
        )
    return {"path": path, "revision": revision, timestamp_field: timestamp}


def _validate_state(raw: Any) -> dict[str, Any]:
    expected = {
        "schema_version", "active", "last_known_good", "previous", "updated_at",
    }
    if not isinstance(raw, dict) or set(raw) != expected:
        raise ControlError(ENVIRONMENT_UNAVAILABLE, "Environment source state is invalid")
    updated_at = raw.get("updated_at")
    if (
        raw.get("schema_version") != SOURCE_STATE_SCHEMA
        or not isinstance(updated_at, str) or not updated_at or len(updated_at) > 64
        or "\x00" in updated_at
    ):
        raise ControlError(ENVIRONMENT_UNAVAILABLE, "Environment source state is invalid")
    return {
        "schema_version": SOURCE_STATE_SCHEMA,
        "active": _validate_record(raw.get("active"), "active", "activated_at"),
        "last_known_good": _validate_record(
            raw.get("last_known_good"), "last_known_good", "verified_at",
        ),
        "previous": _validate_record(raw.get("previous"), "previous", "replaced_at"),
        "updated_at": updated_at,
    }


def read_environment_source_state(state_path: Path | None) -> dict[str, Any] | None:
    if state_path is None:
        return None
    path = Path(state_path).expanduser()
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            f"Environment source state could not be inspected: {exc}",
            details={"state_path": str(path)},
        ) from exc
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
        or info.st_size > _MAX_STATE_BYTES
    ):
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            "Environment source state must be a private, user-owned regular file",
            details={"state_path": str(path)},
        )
    try:
        with path.open("r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except (OSError, json.JSONDecodeError, UnicodeError) as exc:
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            f"Environment source state could not be read: {exc}",
            details={"state_path": str(path)},
        ) from exc
    return _validate_state(raw)


def _write_state(state_path: Path, state: dict[str, Any]) -> None:
    parent = state_path.parent
    try:
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if parent.is_symlink() or not parent.is_dir():
            raise ControlError(
                ENVIRONMENT_UNAVAILABLE,
                "Environment source state directory is not a real directory",
                details={"state_path": str(state_path)},
            )
        temporary: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", dir=parent, prefix=".environment-source-",
                delete=False,
            ) as handle:
                temporary = Path(handle.name)
                os.fchmod(handle.fileno(), 0o600)
                json.dump(state, handle, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, state_path)
            temporary = None
            os.chmod(state_path, 0o600)
            directory_fd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            if temporary is not None:
                try:
                    temporary.unlink()
                except OSError:
                    pass
    except ControlError:
        raise
    except OSError as exc:
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            f"Environment source state could not be written: {exc}",
            details={"state_path": str(state_path)},
        ) from exc


def _state_records(state: dict[str, Any] | None) -> list[tuple[str, dict[str, str]]]:
    if not state:
        return []
    rows: list[tuple[str, dict[str, str]]] = []
    for field in ("active", "last_known_good", "previous"):
        record = state.get(field)
        if isinstance(record, dict):
            rows.append((field, record))
    return rows


def resolve_environment_source(
    configured_root: Path,
    authorized_workspace: Path,
    *,
    state_path: Path | None = None,
) -> EnvironmentSourceSelection:
    requested = Path(configured_root).expanduser()
    workspace = Path(authorized_workspace).expanduser().resolve(strict=True)
    if not requested.exists():
        return EnvironmentSourceSelection(
            requested, "configured-missing", None, None, None, requested, workspace,
            state_path,
        )
    if requested.is_symlink():
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            "configured mncs-environment checkout must not be a symbolic link",
            details={"path": str(requested)},
        )
    root = _safe_workspace_path(requested, workspace)
    if root is None:
        resolved = requested.resolve(strict=True)
        try:
            resolved.relative_to(workspace)
        except ValueError:
            return EnvironmentSourceSelection(
                resolved, "configured-direct", None, None, None, resolved, workspace,
                state_path,
            )
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            "configured mncs-environment path is not safe in the authorized workspace",
            details={"path": str(requested)},
        )
    if not ((root / ".git").is_dir() or (root / ".git").is_file()):
        return EnvironmentSourceSelection(
            root, "configured-direct", None, None, None, root, workspace, state_path,
        )

    identity = _repository_identity(root, workspace)
    if identity is None:
        return EnvironmentSourceSelection(
            root, "configured-direct", None, None, None, root, workspace, state_path,
        )
    root, workspace, common_directory, main_revision, entries = identity
    state = read_environment_source_state(state_path)

    candidates: list[tuple[tuple[int, int, str], str, dict[str, Any]]] = []
    state_paths: set[str] = set()
    for field, record in _state_records(state):
        state_paths.add(record["path"])
        if record["revision"] != main_revision:
            continue
        facts = _verify_checkout(
            Path(record["path"]),
            workspace=workspace,
            common_directory=common_directory,
            expected_revision=main_revision,
            entries=entries,
            operational_only=True,
        )
        if facts is not None:
            reason = {
                "active": "active-main",
                "last_known_good": "last-known-good-main",
                "previous": "previous-main",
            }[field]
            order = {"active": 1, "last_known_good": 2, "previous": 3}[field]
            candidates.append(((order, 0, str(facts["path"])), reason, facts))

    configured_facts = _verify_checkout(
        root,
        workspace=workspace,
        common_directory=common_directory,
        expected_revision=main_revision,
        entries=entries,
    )
    if configured_facts is not None:
        candidates.append(((0, 0, str(configured_facts["path"])), "configured-main", configured_facts))

    for entry in entries:
        raw_path = entry.get("worktree")
        if (
            not raw_path
            or entry.get("HEAD") != main_revision
            or entry.get("prunable") is not None
            or entry.get("bare") is not None
        ):
            continue
        candidate_path = Path(os.path.abspath(raw_path))
        if str(candidate_path) in state_paths:
            continue
        facts = _verify_checkout(
            candidate_path,
            workspace=workspace,
            common_directory=common_directory,
            expected_revision=main_revision,
            entries=entries,
        )
        if facts is None:
            continue
        branch_priority = 0 if facts.get("branch") == "refs/heads/main" else 1
        candidates.append(
            ((4, branch_priority, str(facts["path"])), "registered-main", facts),
        )

    if candidates:
        candidates.sort(key=lambda item: item[0])
        reason, facts = candidates[0][1], candidates[0][2]
        return EnvironmentSourceSelection(
            Path(facts["path"]), reason, main_revision, main_revision,
            facts.get("branch"), root, workspace, state_path, state,
        )

    for field, record in _state_records(state):
        revision = record["revision"]
        if revision != main_revision:
            completed = _run_git(
                root, "merge-base", "--is-ancestor", revision, main_revision,
            )
            if completed.returncode != 0:
                continue
        existence = _run_git(root, "cat-file", "-e", f"{revision}^{{commit}}")
        if existence.returncode != 0:
            continue
        facts = _verify_checkout(
            Path(record["path"]),
            workspace=workspace,
            common_directory=common_directory,
            expected_revision=revision,
            entries=entries,
            operational_only=True,
        )
        if facts is None:
            continue
        reason = {
            "active": "active-ancestor",
            "last_known_good": "last-known-good-ancestor",
            "previous": "previous-ancestor",
        }[field]
        return EnvironmentSourceSelection(
            Path(facts["path"]), reason, revision, main_revision,
            facts.get("branch"), root, workspace, state_path, state,
        )

    configured_head = _run_git(root, "rev-parse", "HEAD")
    raise ControlError(
        ENVIRONMENT_UNAVAILABLE,
        "mncs-environment's configured checkout is stale and no clean registered checkout matches local main",
        details={
            "configured_path": str(root),
            "configured_head": configured_head.stdout.strip(),
            "main_revision": main_revision,
            "state_path": str(state_path) if state_path is not None else None,
        },
    )


def resolve_environment_source_checkout(
    configured_root: Path,
    authorized_workspace: Path,
    *,
    state_path: Path | None = None,
) -> Path:
    return resolve_environment_source(
        configured_root, authorized_workspace, state_path=state_path,
    ).path


def activate_environment_source(
    config: ControlConfig,
    *,
    revision: str | None = None,
    checkout_path: Path | None = None,
) -> dict[str, Any]:
    configured_root = config.environment_path
    workspace = config.workspace_root.expanduser().resolve(strict=True)
    identity = _repository_identity(configured_root, workspace)
    if identity is None:
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            "mncs-environment must be a verified git repository in the authorized workspace",
            details={"path": str(configured_root)},
        )
    root, workspace, common_directory, main_revision, entries = identity
    requested_ref = revision or "refs/heads/main"
    resolved_revision = _git(
        root, "rev-parse", "--verify", f"{requested_ref}^{{commit}}",
    )
    if not _GIT_OBJECT_ID.fullmatch(resolved_revision):
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            "activated revision must resolve to one full Git commit identity",
        )
    if resolved_revision != main_revision:
        completed = _run_git(
            root, "merge-base", "--is-ancestor", resolved_revision, main_revision,
        )
        if completed.returncode != 0:
            raise ControlError(
                ENVIRONMENT_UNAVAILABLE,
                "activated revision must be local main or an ancestor of local main",
                details={
                    "revision": resolved_revision,
                    "main_revision": main_revision,
                },
            )

    base = _operational_base(workspace)
    if checkout_path is None:
        target = base / root.name
    else:
        supplied = Path(checkout_path).expanduser()
        if not supplied.is_absolute():
            supplied = workspace / supplied
        target = Path(os.path.abspath(supplied))
    try:
        relative_target = target.relative_to(base)
    except ValueError:
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            "operational checkout must stay under the workspace .mncs/operational directory",
            details={"path": str(target), "operational_base": str(base)},
        ) from None
    if not relative_target.parts:
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            "operational checkout must name one child of .mncs/operational",
        )

    current = workspace
    for part in (".mncs", "operational", *relative_target.parts):
        current = current / part
        if current.is_symlink():
            raise ControlError(
                ENVIRONMENT_UNAVAILABLE,
                "operational checkout path must not contain symbolic links",
                details={"path": str(current)},
            )
    try:
        base.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as exc:
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            f"operational checkout directory could not be prepared: {exc}",
            details={"path": str(base)},
        ) from exc
    if base.is_symlink() or not base.is_dir():
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            "operational checkout base is not a real directory",
            details={"path": str(base)},
        )

    if target.exists() or target.is_symlink():
        resolved_target = _operational_path(target, workspace)
        if resolved_target is None:
            raise ControlError(
                ENVIRONMENT_UNAVAILABLE,
                "existing operational checkout is not a safe registered workspace directory",
                details={"path": str(target)},
            )
        target = resolved_target
        try:
            top_and_common = _git(
                target,
                "rev-parse", "--path-format=absolute",
                "--show-toplevel", "--git-common-dir", "HEAD",
            ).splitlines()
        except ControlError as exc:
            raise ControlError(
                ENVIRONMENT_UNAVAILABLE,
                "existing operational checkout is not a verified git worktree",
                details={"path": str(target)},
            ) from exc
        if len(top_and_common) != 3:
            raise ControlError(
                ENVIRONMENT_UNAVAILABLE,
                "existing operational checkout Git identity is incomplete",
                details={"path": str(target)},
            )
        top_level = Path(top_and_common[0]).resolve(strict=True)
        candidate_common = Path(top_and_common[1]).resolve(strict=True)
        current_head = top_and_common[2]
        if top_level != target or candidate_common != common_directory:
            raise ControlError(
                ENVIRONMENT_UNAVAILABLE,
                "existing operational checkout does not belong to the configured Environment repository",
                details={"path": str(target)},
            )
        dirty = _git(target, "status", "--porcelain=v1", "--untracked-files=all")
        if dirty:
            raise ControlError(
                ENVIRONMENT_UNAVAILABLE,
                "existing operational checkout is dirty; controlled activation will not discard its work",
                details={"path": str(target)},
            )
        if current_head != resolved_revision:
            _git(
                target, "checkout", "--quiet", "--detach", resolved_revision, timeout=30.0,
            )
    else:
        try:
            _git(
                root, "worktree", "add", "--quiet", "--detach", str(target),
                resolved_revision, timeout=30.0,
            )
        except ControlError as exc:
            if not target.exists():
                raise ControlError(
                    ENVIRONMENT_UNAVAILABLE,
                    "operational worktree could not be created from the verified revision",
                    details={"path": str(target), "revision": resolved_revision},
                ) from exc

    if target.is_symlink():
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            "operational checkout must not be a symbolic link",
            details={"path": str(target)},
        )
    entries = _worktree_entries(root)
    facts = _verify_checkout(
        target,
        workspace=workspace,
        common_directory=common_directory,
        expected_revision=resolved_revision,
        entries=entries,
        operational_only=True,
    )
    if facts is None:
        raise ControlError(
            ENVIRONMENT_UNAVAILABLE,
            "operational checkout did not pass clean registered source verification",
            details={"path": str(target), "revision": resolved_revision},
        )

    state_path = environment_source_state_path(config)
    old_state = read_environment_source_state(state_path)
    now = datetime.now(UTC).isoformat(timespec="seconds")
    active_record = {
        "path": str(facts["path"]),
        "revision": resolved_revision,
        "activated_at": now,
    }
    last_known_good = {
        "path": str(facts["path"]),
        "revision": resolved_revision,
        "verified_at": now,
    }
    old_active = old_state.get("active") if old_state else None
    if old_active and (
        old_active.get("path") == active_record["path"]
        and old_active.get("revision") == active_record["revision"]
    ):
        old_previous = old_state.get("previous") if old_state else None
    else:
        old_previous = old_active
    if old_active and old_active.get("path") != active_record["path"]:
        previous = {
            "path": old_active["path"],
            "revision": old_active["revision"],
            "replaced_at": now,
        }
    elif old_active and old_active.get("revision") != active_record["revision"]:
        previous = {
            "path": old_active["path"],
            "revision": old_active["revision"],
            "replaced_at": now,
        }
    elif isinstance(old_previous, dict):
        previous = {
            "path": old_previous["path"],
            "revision": old_previous["revision"],
            "replaced_at": old_previous.get("replaced_at", now),
        }
    else:
        previous = None
    state = {
        "schema_version": SOURCE_STATE_SCHEMA,
        "active": active_record,
        "last_known_good": last_known_good,
        "previous": previous,
        "updated_at": now,
    }
    _write_state(state_path, _validate_state(state))
    selection = resolve_environment_source(
        configured_root, workspace, state_path=state_path,
    )
    return {
        "activated": active_record,
        "last_known_good": last_known_good,
        "previous": previous,
        "state_path": str(state_path),
        "selection": selection.as_dict(),
    }


def environment_source_status(config: ControlConfig) -> dict[str, Any]:
    state_path = environment_source_state_path(config)
    try:
        state = read_environment_source_state(state_path)
    except ControlError as error:
        return {
            "available": False,
            "error": error.code,
            "message": error.message,
            "details": error.details,
            "state_path": str(state_path),
        }
    try:
        selection = resolve_environment_source(
            config.environment_path, config.workspace_root, state_path=state_path,
        )
    except ControlError as error:
        return {
            "available": False,
            "error": error.code,
            "message": error.message,
            "details": error.details,
            "state_path": str(state_path),
            "active": state.get("active") if state else None,
            "last_known_good": state.get("last_known_good") if state else None,
            "previous": state.get("previous") if state else None,
        }
    if selection.reason == "configured-missing":
        return {
            "available": False,
            "error": ENVIRONMENT_UNAVAILABLE,
            "message": "configured mncs-environment checkout is missing",
            "details": {"path": str(selection.path)},
            "state_path": str(state_path),
            "active": state.get("active") if state else None,
            "last_known_good": state.get("last_known_good") if state else None,
            "previous": state.get("previous") if state else None,
        }
    return {
        "available": True,
        "state_path": str(state_path),
        "active": state.get("active") if state else None,
        "last_known_good": state.get("last_known_good") if state else None,
        "previous": state.get("previous") if state else None,
        "selection": selection.as_dict(),
    }
