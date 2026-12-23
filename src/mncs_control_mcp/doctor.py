from __future__ import annotations

import errno
import importlib
import json
import os
import select
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .config import ControlConfig, load_config
from .deployment import (
    DeploymentPaths,
    configured_organization_id,
    configured_runtime_key,
    runtime_environment,
)
from .manifest import tool_surface_manifest
from .runtime import effective_fabric_registry
from .security import redact_text, safe_host_probe_environment

_REQUIRED_TOOLS = {
    "workspace_info",
    "list_projects",
    "file_read",
    "terminal_exec",
    "git_status",
    "system_status",
    "fabric_status",
    "commons_status",
    "control_capabilities",
    "project_review",
    "project_check",
    "developer_readiness",
    "experiment_readiness",
    "experiment_start",
    "experiment_status",
    "experiment_attach_reference",
    "experiment_publish",
    "experiment_rerun",
    "experiment_graph",
    "journal_context_status",
    "journal_context_collect",
    "journal_context_get",
}


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    detail: str
    required: bool = False

    @property
    def ok(self) -> bool:
        return self.status == "OK"


def _capture(
    argv: list[str],
    *,
    timeout: float = 8.0,
    env: dict[str, str] | None = None,
    max_chars: int = 1000,
) -> tuple[int, str]:
    try:
        result = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=env if env is not None else safe_host_probe_environment(),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, redact_text(str(exc))
    output = (result.stdout or result.stderr or "").strip()
    return result.returncode, redact_text(output[:max_chars])


def _first_line(value: str) -> str:
    return value.splitlines()[0][:160] if value else "no version output"


def _loadable_fabric_source(config_path: Path) -> Path | None:
    """Find the checked-out sibling Fabric source without trusting private state."""

    candidate = config_path.parent.parent / "mncs-fabric" / "src"
    if candidate.is_dir():
        return candidate
    return None


def _read_json_response(
    stream: Any, process: subprocess.Popen[str], request_id: int, timeout: float
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        remaining = max(0.05, deadline - time.monotonic())
        ready, _, _ = select.select([stream], [], [], remaining)
        if not ready:
            continue
        line = stream.readline()
        if not line:
            break
        try:
            response = json.loads(line)
        except json.JSONDecodeError:
            continue
        if response.get("id") == request_id:
            return response
    stderr = ""
    if process.stderr is not None and process.poll() is not None:
        try:
            stderr = process.stderr.read(2000)
        except OSError:
            pass
    raise RuntimeError(redact_text(stderr.strip() or "no MCP response"))


def probe_mcp_stdio(
    executable: Path, config_path: Path, *, timeout: float = 20.0
) -> dict[str, Any]:
    """Perform a real initialize/tools-list exchange against the local executable.

    The handshake runs in a temporary 0700 probe directory so it does not
    collide with an active canonical Environment RPC endpoint or write probe
    events into the live service's audit and job files.
    """
    environment = safe_host_probe_environment()
    with tempfile.TemporaryDirectory(prefix="mncs-control-probe-") as tmpdir:
        probe_dir = Path(tmpdir)
        os.chmod(probe_dir, 0o700)
        base_args = ["--config", str(config_path), "--isolated-probe-dir", str(probe_dir)]
        if executable.is_file():
            command = [str(executable), *base_args]
            cwd = None
        else:
            # A project test can run inside /workspace where the host's .venv
            # path is not mounted. Use the running interpreter and checked-out
            # source rather than inventing a host/sandbox path.
            command = [sys.executable, "-m", "mncs_control_mcp", *base_args]
            cwd = Path.cwd()
            environment["PYTHONPATH"] = str(cwd / "src")
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=environment,
            cwd=cwd,
            start_new_session=True,
        )
        try:
            assert process.stdin is not None and process.stdout is not None
            initialize = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "mncs-control-doctor", "version": "1"},
                },
            }
            process.stdin.write(json.dumps(initialize) + "\n")
            process.stdin.flush()
            init_response = _read_json_response(process.stdout, process, 1, timeout)
            if "error" in init_response:
                raise RuntimeError("initialize returned an MCP error")
            process.stdin.write(
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
                + "\n"
            )
            process.stdin.write(
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n"
            )
            process.stdin.flush()
            tools_response = _read_json_response(process.stdout, process, 2, timeout)
            if "error" in tools_response:
                raise RuntimeError("tools/list returned an MCP error")
            tools = tools_response.get("result", {}).get("tools", [])
            names = {item.get("name") for item in tools if isinstance(item, dict)}
            missing = sorted(_REQUIRED_TOOLS - names)
            if missing:
                raise RuntimeError("missing tools: " + ", ".join(missing))
            return {
                **tool_surface_manifest(str(name) for name in names if name),
                "required_tools": sorted(_REQUIRED_TOOLS),
            }
        finally:
            if process.stdin is not None:
                try:
                    process.stdin.close()
                except OSError:
                    pass
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def _proc_endpoint_identity(pid: int) -> tuple[str, str]:
    """Return bounded process cmdline and cgroup text for one local listener PID."""
    cmdline = ""
    cgroup = ""
    try:
        cmdline = (
            Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\x00", b" ").decode(errors="ignore").strip()
        )
    except OSError:
        pass
    try:
        cgroup = Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        pass
    return redact_text(cmdline[:300]), cgroup[:300]


def _service_matches_config(config_path: Path) -> bool:
    """Return True when the active tunnel service runs this Control configuration."""
    if shutil.which("systemctl") is None:
        return False
    code, cgroup_dir = _capture(
        ["systemctl", "--user", "show", "-p", "ControlGroup", "--value", "mncs-control-tunnel.service"]
    )
    if code != 0 or not cgroup_dir.strip():
        return False
    procs_file = Path("/sys/fs/cgroup") / cgroup_dir.strip().lstrip("/") / "cgroup.procs"
    resolved_cfg = str(config_path.expanduser().resolve())
    try:
        pids = [int(line) for line in procs_file.read_text(encoding="utf-8").splitlines() if line.strip().isdigit()]
    except OSError:
        return False
    for pid in pids:
        cmdline, _ = _proc_endpoint_identity(pid)
        if "mncs-control-mcp" in cmdline or "mncs_control_mcp" in cmdline:
            if resolved_cfg in cmdline:
                return True
    return False


def _environment_source_check(config: ControlConfig) -> Check:
    from .environment_source import environment_source_status

    result = environment_source_status(config)
    if not result.get("available"):
        return Check(
            "Environment source",
            "FAIL",
            f"{result.get('message', 'unavailable')}; state={result.get('state_path')}",
            required=True,
        )
    selection = result.get("selection", {})
    detail = (
        f"{selection.get('reason')}: {selection.get('path')} @ "
        f"{selection.get('revision') or 'unversioned'}"
    )
    if isinstance(result.get("last_known_good"), dict):
        record = result["last_known_good"]
        detail += f"; last_known_good={record.get('revision')} at {record.get('path')}"
    return Check("Environment source", "OK", detail, required=True)


def _environment_rpc_socket_check(
    config: ControlConfig, config_path: Path, service_status: str,
) -> Check:
    """Inspect canonical Environment RPC socket ownership, liveness, and conflicts."""
    socket_path = config.environment_rpc_socket.expanduser()
    service_owns_config = service_status == "OK" and _service_matches_config(config_path)
    try:
        observed = socket_path.lstat()
    except FileNotFoundError:
        parent = socket_path.parent
        if parent.exists():
            try:
                pstat = parent.lstat()
                if (
                    stat.S_ISLNK(pstat.st_mode)
                    or not stat.S_ISDIR(pstat.st_mode)
                    or pstat.st_uid != os.getuid()
                    or (pstat.st_mode & 0o077)
                ):
                    return Check(
                        "Environment RPC socket",
                        "FAIL",
                        f"unsafe directory permissions or ownership for {parent}",
                        required=True,
                    )
            except OSError as exc:
                return Check(
                    "Environment RPC socket",
                    "FAIL",
                    f"could not inspect {parent}: {redact_text(str(exc))}",
                    required=True,
                )
        if service_owns_config:
            return Check(
                "Environment RPC socket",
                "FAIL",
                f"missing active socket at {socket_path} while mncs-control-tunnel.service is active",
                required=True,
            )
        return Check(
            "Environment RPC socket",
            "WARNING",
            f"not listening at {socket_path} (tunnel service not managing this config)",
        )
    except OSError as exc:
        return Check(
            "Environment RPC socket",
            "FAIL",
            f"could not inspect {socket_path}: {redact_text(str(exc))}",
            required=True,
        )

    if (
        stat.S_ISLNK(observed.st_mode)
        or not stat.S_ISSOCK(observed.st_mode)
        or observed.st_uid != os.getuid()
    ):
        return Check(
            "Environment RPC socket",
            "FAIL",
            f"conflicting or non-owned endpoint at {socket_path}",
            required=True,
        )
    if observed.st_mode & 0o077:
        return Check(
            "Environment RPC socket",
            "FAIL",
            f"unsafe group/world permissions ({oct(observed.st_mode & 0o777)}) on {socket_path}",
            required=True,
        )

    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(0.5)
        probe.connect(str(socket_path))
        peer_creds: tuple[int, int] | None = None
        if hasattr(socket, "SO_PEERCRED"):
            pid, uid, _ = struct.unpack(
                "3i", probe.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            )
            peer_creds = (pid, uid)
    except OSError as exc:
        if exc.errno == errno.ECONNREFUSED:
            return Check(
                "Environment RPC socket",
                "FAIL",
                f"stale unresponsive socket at {socket_path}",
                required=True,
            )
        return Check(
            "Environment RPC socket",
            "FAIL",
            f"endpoint check failed at {socket_path}: {redact_text(str(exc))}",
            required=True,
        )
    finally:
        probe.close()

    if peer_creds is None:
        return Check(
            "Environment RPC socket",
            "OK",
            f"{socket_path} (active user-owned endpoint)",
            required=True,
        )
    pid, uid = peer_creds
    if uid != os.getuid() or pid < 1:
        return Check(
            "Environment RPC socket",
            "FAIL",
            f"conflicting endpoint peer uid={uid} pid={pid} at {socket_path}",
            required=True,
        )
    cmdline, cgroup = _proc_endpoint_identity(pid)
    is_control = (
        "mncs-control-mcp" in cmdline
        or "mncs_control_mcp" in cmdline
    )
    if not is_control:
        return Check(
            "Environment RPC socket",
            "FAIL",
            f"conflicting non-Control process pid={pid} owns {socket_path}",
            required=True,
        )
    in_tunnel_unit = "mncs-control-tunnel.service" in cgroup
    if service_status == "OK" and service_owns_config:
        if in_tunnel_unit:
            return Check(
                "Environment RPC socket",
                "OK",
                f"{socket_path} (active, owned by mncs-control-tunnel.service pid={pid})",
                required=True,
            )
        return Check(
            "Environment RPC socket",
            "FAIL",
            f"endpoint conflict: {socket_path} is held by pid={pid} outside active mncs-control-tunnel.service",
            required=True,
        )
    return Check(
        "Environment RPC socket",
        "OK",
        f"{socket_path} (active standalone endpoint pid={pid})",
        required=True,
    )


def _service_state() -> tuple[str, str]:
    if shutil.which("systemctl") is None:
        return "UNAVAILABLE", "systemctl not found"
    enabled_code, enabled = _capture(
        ["systemctl", "--user", "is-enabled", "mncs-control-tunnel.service"]
    )
    active_code, active = _capture(
        ["systemctl", "--user", "is-active", "mncs-control-tunnel.service"]
    )
    if active_code == 0:
        return "OK", f"enabled={enabled or 'unknown'}, active={active or 'unknown'}"
    return "WARNING", f"enabled={enabled or 'unknown'}, active={active or 'unknown'}"


def _tunnel_process_running(profile: str) -> bool:
    """Detect an already-running profile without exposing its environment."""
    try:
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                command = (
                    (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode(errors="ignore")
                )
            except OSError:
                continue
            if (
                "tunnel-client" in command
                and " run " in f" {command} "
                and f"--profile {profile}" in command
            ):
                return True
    except OSError:
        pass
    return False


def _ssh_state() -> tuple[str, str]:
    candidates = []
    if os.environ.get("SSH_AUTH_SOCK"):
        candidates.append(Path(os.environ["SSH_AUTH_SOCK"]))
    candidates.append(Path(f"/run/user/{os.getuid()}/ssh-agent.socket"))
    socket = next((candidate for candidate in candidates if candidate.is_socket()), None)
    if socket is None:
        return "WARNING", "SSH_AUTH_SOCK is not available"
    code, output = _capture(
        ["ssh-add", "-l"], env=safe_host_probe_environment({"SSH_AUTH_SOCK": str(socket)})
    )
    if code == 0:
        return "OK", f"socket={socket} (key metadata available; private keys remain agent-only)"
    return "WARNING", f"socket={socket}, no loaded identities"


def run_doctor(
    config_path: Path, *, profile: str = "mncs-fedora", json_output: bool = False
) -> int:
    paths = DeploymentPaths.for_repository(config_path.parent, profile=profile)
    checks: list[Check] = []
    local_mcp_probe: dict[str, Any] | None = None
    try:
        config: ControlConfig = load_config(config_path)
        workspace = config.workspace_root
        if workspace.is_dir() and os.access(workspace, os.W_OK):
            checks.append(Check("Workspace", "OK", str(workspace), required=True))
        else:
            checks.append(
                Check("Workspace", "FAIL", f"missing or not writable: {workspace}", required=True)
            )
    except Exception as exc:
        config = None  # type: ignore[assignment]
        checks.append(Check("Configuration", "FAIL", redact_text(str(exc)), required=True))

    if config is not None:
        checks.append(Check("Configuration", "OK", str(config_path), required=True))
    bwrap = shutil.which("bwrap")
    checks.append(
        Check(
            "Bubblewrap",
            "OK",
            f"{bwrap} ({_first_line(_capture([bwrap, '--version'])[1])})",
            required=True,
        )
        if bwrap
        else Check(
            "Bubblewrap",
            "FAIL",
            "not found; install with: sudo dnf install bubblewrap",
            required=True,
        )
    )

    if paths.mcp_executable.is_file() and os.access(paths.mcp_executable, os.X_OK):
        checks.append(Check("MCP executable", "OK", str(paths.mcp_executable), required=True))
        try:
            probe = probe_mcp_stdio(paths.mcp_executable, config_path)
            local_mcp_probe = probe
            checks.append(
                Check(
                    "Local MCP protocol",
                    "OK",
                    f"tools={probe['tool_count']} manifest={probe['tool_names_sha256']}",
                    required=True,
                )
            )
        except Exception as exc:
            checks.append(Check("Local MCP protocol", "FAIL", redact_text(str(exc)), required=True))
    else:
        checks.append(
            Check("MCP executable", "FAIL", f"missing: {paths.mcp_executable}", required=True)
        )

    tunnel = Path.home() / ".local" / "bin" / "tunnel-client"
    if not tunnel.is_file():
        discovered = shutil.which("tunnel-client")
        tunnel = Path(discovered) if discovered else tunnel
    if tunnel.is_file() and os.access(tunnel, os.X_OK):
        code, version = _capture([str(tunnel), "--version"])
        if code == 0:
            checks.append(
                Check("Tunnel client", "OK", f"{tunnel} ({_first_line(version)})", required=True)
            )
        else:
            checks.append(
                Check("Tunnel client", "FAIL", f"{tunnel} did not pass --version", required=True)
            )
    else:
        tunnel = None
        checks.append(
            Check(
                "Tunnel client",
                "FAIL",
                "not found; install the official binary from Platform tunnel settings or the latest openai/tunnel-client release",
                required=True,
            )
        )

    key_configured = configured_runtime_key(paths.tunnel_environment)
    key_mode_ok = (
        paths.tunnel_environment.is_file()
        and (paths.tunnel_environment.stat().st_mode & 0o777) == 0o600
    )
    if key_configured and key_mode_ok:
        checks.append(
            Check(
                "Runtime key",
                "OK",
                f"configured in {paths.tunnel_environment} (value hidden)",
                required=True,
            )
        )
    elif key_configured:
        checks.append(
            Check(
                "Runtime key",
                "FAIL",
                f"configured but permissions are not 0600: {paths.tunnel_environment}",
                required=True,
            )
        )
    else:
        checks.append(
            Check(
                "Runtime key",
                "FAIL",
                f"CONTROL_PLANE_API_KEY is not configured in {paths.tunnel_environment}",
                required=True,
            )
        )

    organization_configured = configured_organization_id(paths.tunnel_environment)
    if organization_configured:
        checks.append(
            Check(
                "Organization context",
                "OK",
                f"CONTROL_PLANE_ORGANIZATION_ID is configured in {paths.tunnel_environment} (value hidden)",
                required=True,
            )
        )
    else:
        checks.append(
            Check(
                "Organization context",
                "FAIL",
                f"CONTROL_PLANE_ORGANIZATION_ID is not configured in {paths.tunnel_environment}; tunnel requests may fail with tunnel_active_organization_required",
                required=True,
            )
        )

    if tunnel is not None and key_configured and organization_configured:
        code, output = _capture(
            [str(tunnel), "doctor", "--profile", profile, "--explain"],
            timeout=30,
            env=runtime_environment(paths.tunnel_environment),
            max_chars=8000,
        )
        if code == 0:
            checks.append(
                Check(
                    "Tunnel profile",
                    "OK",
                    f"{profile}; {_first_line(output) or 'doctor passed'}",
                    required=True,
                )
            )
        elif (
            "health_listener" in output
            and "address already in use" in output
            and _tunnel_process_running(profile)
        ):
            checks.append(
                Check(
                    "Tunnel profile",
                    "OK",
                    f"{profile}; an existing tunnel-client already owns the health listener",
                    required=True,
                )
            )
        else:
            checks.append(
                Check(
                    "Tunnel profile",
                    "FAIL",
                    f"{profile}; {_first_line(output) or 'doctor failed'}",
                    required=True,
                )
            )
    else:
        checks.append(
            Check(
                "Tunnel profile",
                "WARNING",
                f"{profile} not checked until tunnel-client, runtime key, and organization context are configured",
            )
        )

    ssh_status, ssh_detail = _ssh_state()
    from .github_auth import github_auth_status

    gh_status = github_auth_status()
    if ssh_status == "WARNING" and gh_status.can_git_https and gh_status.git_protocol != "ssh":
        ssh_detail = f"{ssh_detail} (optional; HTTPS GitHub authentication is active)"
    checks.append(Check("SSH agent", ssh_status, ssh_detail))

    if config is not None:
        if config.fabric_mode in {"service", "transitional"}:
            socket_path = config.fabric_socket.expanduser()
            try:
                fabric_source = _loadable_fabric_source(config_path)
                if fabric_source is not None and str(fabric_source) not in sys.path:
                    sys.path.insert(0, str(fabric_source))
                fabric_package = importlib.import_module("mncs_fabric")
                fabric_version = str(getattr(fabric_package, "__version__", "unknown"))
                client = getattr(fabric_package, "FabricClient", None)
                contract = (
                    client.contract()
                    if client and callable(getattr(client, "contract", None))
                    else {}
                )
                features = contract.get("features", {}) if isinstance(contract, dict) else {}
                fabric_api_ok = (
                    callable(getattr(client, "connect", None))
                    and features.get("persistent_fleet_read") is True
                )
                fabric_api_detail = f"mncs-fabric {fabric_version}; public persistent fleet-read contract={'present' if fabric_api_ok else 'missing'}"
            except Exception as exc:
                fabric_version = "unavailable"
                fabric_api_ok = False
                fabric_api_detail = redact_text(f"mncs-fabric import failed: {exc}")
            checks.append(
                Check(
                    "Fabric package/API",
                    "OK" if fabric_api_ok else "FAIL",
                    fabric_api_detail,
                    required=True,
                )
            )
            checks.append(
                Check(
                    "Fabric consumer socket",
                    "OK" if socket_path.is_socket() else "FAIL",
                    f"{socket_path} (AF_UNIX consumer socket)"
                    if socket_path.is_socket()
                    else str(socket_path),
                    required=True,
                )
            )
            try:
                from .adapters import FabricAdapter

                fabric_status = FabricAdapter(config).status()
                connected = fabric_status.get("controller_connected") is True
                checks.append(
                    Check(
                        "Fabric controller",
                        "OK" if connected else "FAIL",
                        "persistent controller responded"
                        if connected
                        else str(fabric_status.get("diagnostic", "unavailable")),
                        required=True,
                    )
                )
                checks.append(
                    Check(
                        "Fabric consumer fleet read",
                        "OK"
                        if connected
                        and fabric_status.get("persistent_service_support", {}).get(
                            "persistent_fleet_read"
                        )
                        else "FAIL",
                        f"workers={fabric_status.get('fleet_count', 0)}",
                        required=True,
                    )
                )
            except Exception as exc:
                checks.append(
                    Check("Fabric controller", "FAIL", redact_text(str(exc)), required=True)
                )
            checks.append(
                Check(
                    "Fabric admin authority",
                    "OK",
                    "Control uses ordinary consumer access; admin socket is not configured",
                    required=True,
                )
            )
            checks.append(
                Check(
                    "Fabric worker credentials",
                    "OK",
                    "consumer mode does not require worker certificates or private keys",
                    required=True,
                )
            )
            checks.append(
                Check(
                    "Remote connector",
                    "UNKNOWN",
                    "external ChatGPT-side verification required; local checks do not establish connector reachability",
                )
            )
        else:
            registry_path = effective_fabric_registry(config)
            checks.append(
                Check(
                    "Fabric registry",
                    "OK" if registry_path.is_file() else "WARNING",
                    str(registry_path),
                )
            )
        checks.append(
            Check(
                "Harness",
                "OK" if config.harness_path.is_dir() else "WARNING",
                str(config.harness_path),
            )
        )
        checks.append(
            Check(
                "Forge", "OK" if config.forge_path.is_dir() else "WARNING", str(config.forge_path)
            )
        )
        ollama = shutil.which("ollama")
        if ollama:
            code, _ = _capture([ollama, "list"], timeout=8)
            checks.append(Check("Ollama", "OK" if code == 0 else "WARNING", ollama))
        else:
            checks.append(Check("Ollama", "WARNING", "not installed or unavailable"))
        nvidia = shutil.which("nvidia-smi")
        if nvidia:
            code, output = _capture(
                [nvidia, "--query-gpu=name,driver_version", "--format=csv,noheader"], timeout=8
            )
            checks.append(
                Check(
                    "CUDA",
                    "OK" if code == 0 else "WARNING",
                    _first_line(output) if code == 0 else "nvidia-smi unavailable",
                )
            )
        else:
            checks.append(Check("CUDA", "WARNING", "nvidia-smi not found"))

    service_status, service_detail = _service_state()
    checks.append(Check("Tunnel systemd service", service_status, service_detail))
    if config is not None:
        checks.append(_environment_source_check(config))
        checks.append(_environment_rpc_socket_check(config, config_path, service_status))
    if not any(check.name == "Remote connector" for check in checks):
        checks.append(
            Check(
                "Remote connector",
                "UNKNOWN",
                "external ChatGPT-side verification required; local checks do not establish connector reachability",
            )
        )

    developer = None
    if config is not None:
        from .actions import ActionRegistry
        from .adapters import IntegrationBundle
        from .developer import developer_readiness_payload
        from .sandbox import Sandbox
        from .workspace import WorkspacePolicy

        try:
            policy = WorkspacePolicy(config)
            sandbox = Sandbox(config, policy)
            integrations = IntegrationBundle(config, ActionRegistry(), policy, sandbox)
        except Exception:
            sandbox = None
            integrations = None
        developer = developer_readiness_payload(config, sandbox=sandbox, integrations=integrations)
        status_for = {
            "available": "OK",
            "optional": "WARNING",
            "degraded": "WARNING",
            "unknown": "UNKNOWN",
            "authenticated_insufficient": "FAIL",
            "misconfigured": "FAIL",
            "unavailable": "FAIL",
        }
        for item in developer["checks"]:
            checks.append(
                Check(
                    str(item["name"]),
                    status_for.get(str(item["state"]), "WARNING"),
                    str(item["detail"]),
                    required=bool(item["required"]),
                )
            )

    result = {
        "profile": profile,
        "checks": [asdict(check) for check in checks],
        "ok": all(check.ok for check in checks if check.required),
        "developer": developer,
        "connector_diagnostics": {
            "organization_context_configured": organization_configured,
            "local_tool_surface": (
                {
                    "schema": local_mcp_probe.get("schema"),
                    "tool_count": local_mcp_probe.get("tool_count"),
                    "tool_names_sha256": local_mcp_probe.get("tool_names_sha256"),
                    "experiment_tools_present": local_mcp_probe.get("experiment_tools_present"),
                    "journal_context_tools_present": local_mcp_probe.get(
                        "journal_context_tools_present"
                    ),
                }
                if local_mcp_probe is not None
                else None
            ),
            "remote_manifest_verification": (
                "compare the connector-visible tool count/manifest with local_tool_surface; "
                "a mismatch requires connector refresh/re-registration"
            ),
        },
    }
    if json_output:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"MNCS Control doctor ({profile})")
        for check in checks:
            print(f"{check.name:<28} {check.status:<8} {check.detail}")
        print("Overall                     " + ("OK" if result["ok"] else "ACTION REQUIRED"))
        if developer is not None:
            print(
                "Development ready           "
                + ("YES" if developer.get("ready_for_development") else "NO")
            )
            print(
                "Pull request ready          "
                + ("YES" if developer.get("ready_for_pull_request") else "NO")
            )
    return 0 if result["ok"] else 1


def doctor_main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="mncs-control-mcp doctor")
    parser.add_argument("--config", default="control.toml", help="path to control TOML")
    parser.add_argument("--profile", default="mncs-fedora", help="tunnel-client profile name")
    parser.add_argument("--json", action="store_true", help="emit machine-readable results")
    args = parser.parse_args(argv)
    return run_doctor(
        Path(args.config).expanduser().resolve(), profile=args.profile, json_output=args.json
    )
