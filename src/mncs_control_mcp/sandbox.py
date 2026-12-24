from __future__ import annotations

import os
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

from .config import ControlConfig
from .errors import ControlError
from .github_auth import materialize_sandbox_gh_config, sandbox_github_environment
from .security import bounded_text, validate_environment
from .workspace import ScopeResolution, WorkspacePolicy

_ASKPASS_GUARD = (
    "unset SSH_ASKPASS GIT_ASKPASS DISPLAY; "
    "export SSH_ASKPASS_REQUIRE=never GIT_TERMINAL_PROMPT=0 GH_PROMPT_DISABLED=1; "
)


def utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class SandboxResult:
    command: str
    cwd: str
    scope: str
    project: str | None
    started_at: str
    completed_at: str
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    output_truncated: bool
    duration_seconds: float
    sandbox_backend: str
    network: bool

    def as_dict(self) -> dict[str, object]:
        return {
            "command": self.command,
            "cwd": self.cwd,
            "scope": self.scope,
            "project": self.project,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
            "output_truncated": self.output_truncated,
            "duration_seconds": round(self.duration_seconds, 3),
            "sandbox_backend": self.sandbox_backend,
            "network": self.network,
        }


class Sandbox:
    def __init__(self, config: ControlConfig, policy: WorkspacePolicy) -> None:
        self.config = config
        self.policy = policy
        self.environment_rpc = None
        self.process_manager = None
        discovered = shutil.which("bwrap")
        requested = config.sandbox_backend
        if requested == "bwrap" and discovered is None:
            raise ControlError(
                "SANDBOX_UNAVAILABLE", "bubblewrap was explicitly requested but is not installed"
            )
        self.executable = discovered if requested in {"auto", "bwrap"} else None
        if config.require_real_sandbox and self.executable is None:
            raise ControlError("SANDBOX_UNAVAILABLE", "a real terminal sandbox is required")
        self.backend = "bwrap" if self.executable else "none"
        config.sandbox_home.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(config.sandbox_home, 0o700)
        except OSError:
            pass

    def _environment_store_mask(self) -> Path:
        """Overlay the sandbox-home Store shadow with an empty read-only directory.

        The writable sandbox home can retain legacy Environment objects from
        earlier local CLI runs. Keep those host bytes intact while preventing
        protected agents from reading or extending a second persistence root.
        """
        sandbox_home = self.config.sandbox_home.expanduser().resolve(strict=True)
        store_parent = sandbox_home
        for component in (".local", "share", "mncs-environment"):
            store_parent = store_parent / component
            try:
                store_parent.mkdir(mode=0o700)
            except FileExistsError:
                pass
            entry = os.lstat(store_parent)
            if not stat.S_ISDIR(entry.st_mode) or entry.st_uid != os.getuid():
                raise ControlError(
                    "SANDBOX_MOUNTPOINT_UNSAFE",
                    "sandbox Environment Store parent must be a real user-owned directory",
                )

        store_target = store_parent / "store"
        try:
            entry = os.lstat(store_target)
        except FileNotFoundError:
            store_target.mkdir(mode=0o700)
        else:
            if not stat.S_ISDIR(entry.st_mode) or entry.st_uid != os.getuid():
                raise ControlError(
                    "SANDBOX_MOUNTPOINT_UNSAFE",
                    "sandbox Environment Store shadow must be a real user-owned directory",
                )

        state_root = self.config.job_state_path.expanduser().parent.resolve()
        if _is_relative_to(state_root, sandbox_home):
            raise ControlError(
                "SANDBOX_MASK_UNAVAILABLE",
                "Environment Store mask source must remain outside the writable sandbox home",
            )
        mask_source = state_root / "sandbox-empty-environment-store"
        try:
            mask_source.mkdir(mode=0o700, parents=True)
        except FileExistsError:
            pass
        mask_entry = os.lstat(mask_source)
        if (not stat.S_ISDIR(mask_entry.st_mode)
                or mask_entry.st_uid != os.getuid()
                or mask_entry.st_mode & 0o077
                or next(mask_source.iterdir(), None) is not None):
            raise ControlError(
                "SANDBOX_MASK_UNAVAILABLE",
                "Environment Store mask source must be an empty private directory",
            )
        return mask_source

    @property
    def available(self) -> bool:
        return self.executable is not None

    def _network(self, requested: bool | None) -> bool:
        enabled = self.config.terminal_network_default if requested is None else requested
        if enabled and not self.config.terminal_network_allowed:
            raise ControlError("NETWORK_DISABLED", "network-enabled terminal sessions are disabled")
        return enabled

    def _tool_paths(self) -> tuple[Path, ...]:
        if self.config.sandbox_tool_paths:
            return tuple(path for path in self.config.sandbox_tool_paths if path.exists())
        home = Path.home()
        defaults = (
            *((Path(sys.prefix),) if sys.prefix != sys.base_prefix else ()),
            home / ".local" / "bin",
            home / ".local" / "lib",
            home / ".cargo" / "bin",
            home / ".rustup",
        )
        return tuple(path for path in defaults if path.exists())

    def _project_harness_runtime(self, argv: list[str], safe_overrides: dict[str, str]) -> None:
        """Project deliberate Harness config and consumer sockets read-only."""

        def mountpoint(target: Path) -> None:
            relative = target.relative_to("/home/developer")
            parent = self.config.sandbox_home
            for part in relative.parent.parts:
                parent /= part
                try:
                    parent.mkdir(mode=0o700)
                except FileExistsError:
                    pass
                entry = os.lstat(parent)
                if (
                    stat.S_ISLNK(entry.st_mode)
                    or not stat.S_ISDIR(entry.st_mode)
                    or entry.st_uid != os.getuid()
                ):
                    raise ControlError(
                        "SANDBOX_MOUNTPOINT_UNSAFE",
                        "sandbox integration mountpoint parent is unsafe",
                    )
            host_target = self.config.sandbox_home / relative
            try:
                entry = os.lstat(host_target)
            except FileNotFoundError:
                descriptor = os.open(
                    host_target,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                )
                os.close(descriptor)
            else:
                if (
                    stat.S_ISLNK(entry.st_mode)
                    or not stat.S_ISREG(entry.st_mode)
                    or entry.st_uid != os.getuid()
                ):
                    raise ControlError(
                        "SANDBOX_MOUNTPOINT_UNSAFE",
                        "sandbox integration mountpoint is unsafe",
                    )

        harness_config = self.config.harness_config_path
        if harness_config.exists():
            entry = os.lstat(harness_config)
            if stat.S_ISLNK(entry.st_mode) or not stat.S_ISREG(entry.st_mode):
                raise ControlError(
                    "HARNESS_CONFIG_UNSAFE",
                    "Harness configuration must be a regular non-symlink file",
                )
            target = Path("/home/developer/.config/mncs-harness/config.toml")
            legacy_target = Path("/home/developer/.config/epi13-local-harness/config.toml")
            mountpoint(target)
            mountpoint(legacy_target)
            argv.extend(("--ro-bind", str(harness_config), target.as_posix()))
            argv.extend(("--ro-bind", str(harness_config), legacy_target.as_posix()))
            safe_overrides["MNCS_HARNESS_CONFIG"] = target.as_posix()
            safe_overrides["EPI13_HARNESS_CONFIG"] = target.as_posix()
            safe_overrides["PYTHONPATH"] = ":".join(
                (
                    "/workspace/"
                    + self.config.repositories.get("local_harness", "mncs-harness")
                    + "/src",
                    "/workspace/" + self.config.repositories.get("fabric", "mncs-fabric") + "/src",
                    "/workspace/"
                    + self.config.repositories.get("commons", "MNCS-Commons")
                    + "/src",
                )
            )

        for source, target in (
            (
                self.config.fabric_socket,
                Path("/home/developer/.local/state/mncs-fabric/controller.sock"),
            ),
            (
                self.config.commons_socket,
                Path("/home/developer/.local/state/mncs-commons/commons.sock"),
            ),
            (
                self.config.commons_operator_socket,
                Path("/home/developer/.local/state/mncs-commons/commons-operator.sock"),
            ),
        ):
            try:
                entry = os.lstat(source)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(entry.st_mode) or not stat.S_ISSOCK(entry.st_mode):
                raise ControlError(
                    "INTEGRATION_SOCKET_UNSAFE",
                    "persistent integration endpoint must be a real Unix socket",
                )
            if entry.st_uid != os.getuid():
                raise ControlError(
                    "INTEGRATION_SOCKET_UNSAFE",
                    "persistent integration endpoint is owned by another account",
                )
            parent = os.lstat(Path(source).parent)
            if parent.st_uid != os.getuid() or parent.st_mode & 0o022:
                raise ControlError(
                    "INTEGRATION_SOCKET_UNSAFE",
                    "persistent integration endpoint parent permissions are unsafe",
                )
            mountpoint(target)
            argv.extend(("--ro-bind", str(source), target.as_posix()))

    def _workspace_host_alias_args(self) -> list[str]:
        """Alias the host workspace path onto the already-mounted /workspace tree.

        Project virtualenv console scripts embed the host interpreter path.
        Recreating that path as a symlink to /workspace does not mount the real
        home or credentials; it only makes already-authorized workspace files
        reachable by the path compiled into those scripts.
        """

        host_root = self.policy.root.resolve()
        reserved = {
            "/",
            "/bin",
            "/dev",
            "/etc",
            "/home",
            "/home/developer",
            "/lib",
            "/lib64",
            "/opt",
            "/proc",
            "/run",
            "/tmp",
            "/usr",
            "/var",
            "/workspace",
        }
        if not host_root.is_absolute() or host_root.as_posix() in reserved:
            return []
        argv: list[str] = []
        current = Path("/")
        for part in host_root.parts[1:-1]:
            current /= part
            if current.as_posix() not in reserved:
                argv.extend(("--dir", current.as_posix()))
                reserved.add(current.as_posix())
        argv.extend(("--symlink", "/workspace", host_root.as_posix()))
        return argv

    def command_argv(
        self,
        command: str,
        resolution: ScopeResolution,
        *,
        network: bool | None,
        environment: dict[str, str] | None = None,
        use_ssh_agent: bool = False,
        runtime_mounts: tuple[tuple[Path, str], ...] = (),
        environment_rpc_grant: object | None = None,
    ) -> tuple[list[str], bool]:
        if (
            not isinstance(command, str)
            or not command.strip()
            or len(command) > 131072
            or "\x00" in command
        ):
            raise ControlError("INVALID_COMMAND", "command must be non-empty bounded text")
        network_enabled = self._network(network)
        safe_overrides = validate_environment(
            {**self.config.safe_environment, **(environment or {})}
        )
        environment_client_parent: str | None = None
        rpc_variables = {
            "MNCS_ENV_PERSISTENCE_TRANSPORT", "MNCS_ENV_RPC_SOCKET",
            "MNCS_ENV_RPC_GRANT_FILE", "MNCS_ENV_AUTH_PRINCIPAL_ID",
        }
        if rpc_variables.intersection(self.config.safe_environment) or rpc_variables.intersection(environment or {}):
            raise ControlError("UNSAFE_ENVIRONMENT", "Environment RPC variables are Control-managed")
        if self.executable is None:
            raise ControlError("SANDBOX_UNAVAILABLE", "terminal execution requires bubblewrap")

        argv = [
            self.executable,
            "--die-with-parent",
            "--new-session",
            "--unshare-ipc",
            "--unshare-pid",
            "--unshare-uts",
            "--unshare-cgroup-try",
            "--unshare-user",
            "--uid",
            str(os.getuid()),
            "--gid",
            str(os.getgid()),
            "--disable-userns",
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/etc",
            "/etc",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--dir",
            "/var",
            "--dir",
            "/run",
            "--dir",
            "/workspace",
            "--dir",
            "/home",
            "--bind",
            str(self.config.sandbox_home),
            "/home/developer",
        ]
        store_mask = self._environment_store_mask()
        argv.extend((
            "--ro-bind", str(store_mask),
            "/home/developer/.local/share/mncs-environment/store",
        ))
        # A missing or unavailable Control grant must not fall back to a
        # sandbox-home Store shadow. Environment's RPC client returns a
        # structured unavailable result when socket or grant data is absent.
        safe_overrides["MNCS_ENV_PERSISTENCE_TRANSPORT"] = "control-rpc"
        argv.extend(self._workspace_host_alias_args())
        if environment_rpc_grant is not None:
            if self.environment_rpc is None:
                raise ControlError("ENVIRONMENT_PERSISTENCE_UNAVAILABLE",
                                   "Environment grant has no owning Control service")
            socket_path = Path(self.environment_rpc.socket_path).resolve(strict=True)
            grant_path = self.environment_rpc.grant_mount_source(environment_rpc_grant).resolve(strict=True)
            argv.extend(("--dir", "/run/mncs-environment-rpc"))
            argv.extend(("--ro-bind", str(socket_path),
                         "/run/mncs-environment-rpc/environment.sock"))
            argv.extend(("--ro-bind", str(grant_path),
                         environment_rpc_grant.sandbox_token_file))
            environment_root = getattr(
                self.environment_rpc.environment_service, "environment_path", None
            )
            if environment_root is not None:
                client_package = Path(environment_root) / "mncs_env"
                if client_package.is_dir() and (client_package / "__init__.py").is_file():
                    client_package = client_package.resolve(strict=True)
                    environment_client_parent = "/run/mncs-environment-rpc/python"
                    argv.extend(("--dir", environment_client_parent))
                    argv.extend(("--ro-bind", str(client_package),
                                 environment_client_parent + "/mncs_env"))
                    # The CLI imports governance even for read-only continuation.
                    rights_root = getattr(
                        self.environment_rpc.environment_service, "rights_provenance_path", None
                    )
                    if rights_root is not None:
                        root = Path(rights_root)
                        source = root / "src"
                        package = source / "mncs_rights_provenance"
                        init = package / "__init__.py"
                        if (init.is_file() and not any(p.is_symlink() for p in
                                (root, source, package, init))
                                and package.resolve().is_relative_to(self.policy.root.resolve())):
                            argv.extend(("--ro-bind", str(package.resolve()),
                                         environment_client_parent + "/mncs_rights_provenance"))
            safe_overrides.update({
                "MNCS_ENV_PERSISTENCE_TRANSPORT": "control-rpc",
                "MNCS_ENV_RPC_SOCKET": "/run/mncs-environment-rpc/environment.sock",
                "MNCS_ENV_RPC_GRANT_FILE": str(environment_rpc_grant.sandbox_token_file),
            })
        if not network_enabled:
            argv.append("--unshare-net")
        else:
            try:
                resolver = Path("/etc/resolv.conf").resolve(strict=True)
            except OSError:
                resolver = None
            if (
                resolver is not None
                and resolver.is_file()
                and resolver.as_posix().startswith("/run/")
            ):
                current = Path("/run")
                for part in resolver.parent.relative_to("/run").parts:
                    current /= part
                    argv.extend(("--dir", current.as_posix()))
                argv.extend(("--ro-bind", str(resolver), resolver.as_posix()))
        if resolution.scope == "workspace":
            argv.extend(("--bind", str(self.policy.root), "/workspace"))
        else:
            argv.extend(("--ro-bind", str(self.policy.root), "/workspace"))
            argv.extend(("--bind", str(resolution.host_root), f"/workspace/{resolution.project}"))

        self._project_harness_runtime(argv, safe_overrides)
        if environment_client_parent is not None:
            existing_pythonpath = safe_overrides.get("PYTHONPATH", "")
            safe_overrides["PYTHONPATH"] = ":".join(
                part for part in (environment_client_parent, existing_pythonpath) if part
            )

        # Integrations may request narrowly scoped writable runtime mounts.  A
        # caller cannot mount arbitrary host paths: only directories already
        # belonging to the control-plane state tree are accepted.
        allowed_runtime_roots = {
            self.config.fabric_state.parent.resolve(),
            self.config.job_state_path.parent.resolve(),
            self.config.audit_path.parent.resolve(),
        }
        for source, destination in runtime_mounts:
            source_path = Path(source).expanduser().resolve(strict=True)
            if not source_path.is_dir() or not any(
                _is_relative_to(source_path, root) for root in allowed_runtime_roots
            ):
                raise ControlError(
                    "INVALID_RUNTIME_MOUNT", "runtime mount must be a control-plane state directory"
                )
            destination_path = Path(destination)
            destination_root = Path("/home/developer/.local/state")
            if (
                not destination_path.is_absolute()
                or ".." in destination_path.parts
                or not _is_relative_to(destination_path, destination_root)
            ):
                raise ControlError(
                    "INVALID_RUNTIME_MOUNT",
                    "runtime mount destination must be below the sandbox state directory",
                )
            # Bubblewrap requires the destination's parent to exist in the
            # namespace.  Creating only empty namespace directories does not
            # expose any additional host data.
            parent = Path("/")
            existing = {
                "/",
                "/home",
                "/home/developer",
                "/run",
                "/tmp",
                "/workspace",
                "/opt",
                "/opt/mncs-tools",
            }
            for part in destination_path.parent.parts[1:]:
                parent /= part
                if parent.as_posix() not in existing:
                    argv.extend(("--dir", parent.as_posix()))
            argv.extend(("--bind", str(source_path), destination_path.as_posix()))

        path_entries: list[str] = []
        tool_paths = self._tool_paths()
        if tool_paths:
            argv.extend(("--dir", "/opt", "--dir", "/opt/mncs-tools"))
        for index, source in enumerate(tool_paths):
            if source == Path(sys.prefix) and sys.prefix != sys.base_prefix:
                destination = "/opt/mncs-runtime"
                path_entries.append("/opt/mncs-runtime/bin")
                safe_overrides.setdefault("VIRTUAL_ENV", destination)
            elif source == Path.home() / ".local" / "lib":
                destination = "/home/developer/.local/lib"
                argv.extend(("--dir", "/home/developer/.local"))
            else:
                destination = f"/opt/mncs-tools/{index}"
            argv.extend(("--ro-bind", str(source), destination))
            if source.name in {"bin", ".bin"}:
                path_entries.append(destination)
            if source.name == ".rustup":
                safe_overrides.setdefault("RUSTUP_HOME", destination)

        forward_ssh = (
            network_enabled and self.config.git_use_ssh_agent and (use_ssh_agent or network_enabled)
        )
        ssh_socket = os.environ.get("SSH_AUTH_SOCK")
        if not ssh_socket:
            fallback_socket = Path(f"/run/user/{os.getuid()}/ssh-agent.socket")
            if fallback_socket.is_socket():
                ssh_socket = str(fallback_socket)
        if forward_ssh and ssh_socket and Path(ssh_socket).exists():
            argv.extend(
                (
                    "--dir",
                    "/run/mncs-control",
                    "--ro-bind",
                    ssh_socket,
                    "/run/mncs-control/ssh-agent.sock",
                )
            )
            safe_overrides["SSH_AUTH_SOCK"] = "/run/mncs-control/ssh-agent.sock"
            safe_overrides["GIT_SSH_COMMAND"] = (
                "ssh -F /dev/null -o IdentitiesOnly=no "
                "-o UserKnownHostsFile=/home/developer/.ssh/known_hosts "
                "-o StrictHostKeyChecking=yes"
            )
            known_hosts = Path.home() / ".ssh" / "known_hosts"
            if known_hosts.is_file() and not known_hosts.is_symlink():
                argv.extend(
                    (
                        "--dir",
                        "/home/developer/.ssh",
                        "--ro-bind",
                        str(known_hosts),
                        "/home/developer/.ssh/known_hosts",
                    )
                )

        base_env = {
            "HOME": "/home/developer",
            "PATH": ":".join(path_entries + ["/usr/local/bin", "/usr/bin", "/bin"]),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
            "TERM": "dumb",
            "TMPDIR": "/tmp",
            "XDG_CACHE_HOME": "/home/developer/.cache",
            "XDG_CONFIG_HOME": "/home/developer/.config",
            "XDG_DATA_HOME": "/home/developer/.local/share",
            "XDG_RUNTIME_DIR": "/tmp/runtime",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        }
        base_env.update(safe_overrides)
        base_env.update(sandbox_github_environment(network_enabled))
        if network_enabled:
            materialize_sandbox_gh_config(self.config.sandbox_home)
        for key, value in base_env.items():
            argv.extend(("--setenv", key, value))
        argv.extend(
            ("--chdir", resolution.sandbox_cwd, "/bin/bash", "-lc", _ASKPASS_GUARD + command)
        )
        return argv, network_enabled

    def run(
        self,
        command: str,
        *,
        scope: str | None,
        project: str | None,
        cwd: str,
        timeout_seconds: float | None,
        network: bool | None,
        environment: dict[str, str] | None = None,
        use_ssh_agent: bool = False,
        runtime_mounts: tuple[tuple[Path, str], ...] = (),
        input_bytes: bytes | None = None,
    ) -> SandboxResult:
        if not self.config.allow_terminal:
            raise ControlError("TERMINAL_DISABLED", "terminal execution is disabled")
        resolution = self.policy.resolve_scope(scope=scope, project=project, cwd=cwd)
        timeout = (
            self.config.default_timeout_seconds
            if timeout_seconds is None
            else float(timeout_seconds)
        )
        if timeout <= 0 or timeout > self.config.max_timeout_seconds:
            raise ControlError("INVALID_TIMEOUT", "timeout exceeds the configured terminal limit")
        rpc = self.environment_rpc
        rpc_grant = rpc.issue_grant(resolution) if rpc is not None else None
        try:
            argv, network_enabled = self.command_argv(
                command,
                resolution,
                network=network,
                environment=environment,
                use_ssh_agent=use_ssh_agent,
                runtime_mounts=runtime_mounts,
                environment_rpc_grant=rpc_grant,
            )
        except Exception:
            if rpc is not None:
                rpc.revoke_grant(rpc_grant)
            raise
        started_at = utc_now()
        started = time.monotonic()
        try:
            process = subprocess.Popen(
                argv,
                cwd=None,
                stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={},
                start_new_session=True,
            )
        except OSError as exc:
            if rpc is not None:
                rpc.revoke_grant(rpc_grant)
            raise ControlError("COMMAND_START_FAILED", str(exc)) from exc
        process_manager = self.process_manager
        grant_id = getattr(rpc_grant, "grant_id", None)
        request_process_registered = False
        if process_manager is not None and isinstance(grant_id, str):
            register = getattr(
                process_manager, "register_claim_recovery_request_process", None,
            )
            if callable(register):
                try:
                    register(grant_id, process.pid)
                    request_process_registered = True
                except Exception as exc:
                    _terminate_group(process)
                    process.wait()
                    if rpc is not None:
                        rpc.revoke_grant(rpc_grant)
                    raise ControlError(
                        "TERMINAL_TRACKING_FAILED",
                        "could not register the terminal request for safe Environment recovery",
                    ) from exc
        try:
            stdout, stderr, truncated = _communicate_bounded(
                process, self.config.max_output_bytes, timeout, input_bytes=input_bytes
            )
            timed_out = process.poll() is None
            if timed_out:
                _terminate_group(process)
            process.wait()
        finally:
            try:
                if request_process_registered:
                    process_manager.unregister_claim_recovery_request_process(
                        grant_id, process.pid,
                    )
            finally:
                if rpc is not None:
                    rpc.revoke_grant(rpc_grant)
        return SandboxResult(
            command=command,
            cwd=resolution.sandbox_cwd,
            scope=resolution.scope,
            project=resolution.project,
            started_at=started_at,
            completed_at=utc_now(),
            exit_code=process.returncode,
            stdout=stdout,
            stderr=stderr,
            timed_out=timed_out,
            output_truncated=truncated,
            duration_seconds=time.monotonic() - started,
            sandbox_backend=self.backend,
            network=network_enabled,
        )


def _terminate_group(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=2)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _communicate_bounded(
    process: subprocess.Popen[bytes],
    maximum: int,
    timeout: float,
    *,
    input_bytes: bytes | None = None,
) -> tuple[str, str, bool]:
    buffers = [bytearray(), bytearray()]
    truncated = [False]

    def drain(stream: BinaryIO, target: bytearray) -> None:
        reader = getattr(stream, "read1", stream.read)
        while chunk := reader(8192):
            remaining = maximum - len(target)
            if remaining > 0:
                target.extend(chunk[:remaining])
            if len(chunk) > max(remaining, 0):
                truncated[0] = True

    assert process.stdout is not None and process.stderr is not None
    threads = [
        threading.Thread(target=drain, args=(process.stdout, buffers[0]), daemon=True),
        threading.Thread(target=drain, args=(process.stderr, buffers[1]), daemon=True),
    ]
    input_thread: threading.Thread | None = None
    if input_bytes is not None and process.stdin is not None:

        def feed() -> None:
            try:
                process.stdin.write(input_bytes)
                process.stdin.close()
            except (BrokenPipeError, OSError):
                try:
                    process.stdin.close()
                except OSError:
                    pass

        input_thread = threading.Thread(target=feed, daemon=True)
        input_thread.start()
    for thread in threads:
        thread.start()
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        pass
    for thread in threads:
        thread.join(timeout=2)
    if input_thread is not None:
        input_thread.join(timeout=2)
    stdout, stdout_cut = bounded_text(buffers[0].decode("utf-8", errors="replace"), maximum)
    stderr, stderr_cut = bounded_text(buffers[1].decode("utf-8", errors="replace"), maximum)
    return stdout, stderr, truncated[0] or stdout_cut or stderr_cut
