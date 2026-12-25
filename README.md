# mncs-control-mcp

<!-- MNCS:generated:begin -->
## Project entry

Protected Fedora development workspace exposed through MCP: filesystem, terminal, Git, project-management, tooling, and MNCS-specific orchestration behind a real Bubblewrap boundary, with deterministic worktree preparation as the canonical capability.

```bash
python3 -m pytest
```

Declared capabilities (declarations do not establish execution health):

- `workspace.worktree.prepare/1` — mcp-server-capability (experimental)
- `environment.campaign-continuation/1` — mcp-server-capability (experimental)

Semantic sources and ownership: `.mncs/projections.json`.
<!-- MNCS:generated:end -->

`mncs-control-mcp` exposes a protected Fedora development workspace through MCP. It provides filesystem, terminal, Git, project-management, tooling, and MNCS-specific orchestration while using a real Bubblewrap boundary to keep commands out of the rest of the user account.

The default workspace is `$HOME/Documents/Projects`. MNCS repositories retain aliases and specialized adapters, but any real project below the workspace can use the general development tools.

### Effect admission readiness

Control needs the approved Rights provider in its own Python runtime. Check
`system_status.effect_admission.rights_provider` separately from tool coverage.
An import failure keeps effects denied and reports `rights_provider_import_failed`
with `evaluation=not_run`. This distinguishes an unavailable evaluator from
an evaluated denial. Scoped reads remain subject to their ordinary checks.

Verify the service interpreter with
`.venv/bin/python -I -c 'from mncs_rights_provenance import relations'`.
Provision a reviewed provider build into that environment before restarting
the service. A provider visible only to a child Environment process cannot
satisfy admission in the parent. Never load code from the requested project
to decide whether an effect on that project is authorized.

## Architecture

```text
ChatGPT / Codex / MCP clients
              |
           MCP stdio
              v
      mncs-control-mcp
       /             \
developer workspace   MNCS adapters
 |  |  |  |           |-- mncs-harness
 |  |  |  +-- tools   |-- mncs-fabric
 |  |  +----- Git     |-- mncs-forge-mcp
 |  +-------- Bash    |-- MNCS-Commons
 `----------- files   `-- Ollama/models
              |
         Bubblewrap
              |
         /workspace only
```

Fabric integration is a consumer boundary: the persistent
`mncs-fabric-controller.service` owns fleet lifecycle and worker presence;
Control reads the same consumer AF_UNIX socket as MNCS Harness. Service mode
does not copy a worker registry or trust material and does not expose Fabric
administration. Control derives execution support from the connected service's
live feature projection, using persistent dispatch only when it is advertised
and reporting `FABRIC_SERVICE_EXECUTION_UNSUPPORTED` otherwise. Select
`transitional` only when bounded embedded-direct execution compatibility is
intentionally configured.

The fixed `mncs-control-mcp:fabric-capability-refresh` Environment capability
performs a fleet-wide `fleet.refresh` through that same authenticated service
client. It takes no worker selector or caller arguments, uses 20-second overall
and 5-second per-worker deadlines, and returns aggregate refresh and inventory
counts only. Worker names, identifiers, endpoints, and raw controller errors
are excluded. A fresh inventory is reported as `pass` only when Fabric's
aggregate result and every worker observation both report success; empty,
partial, unavailable, and failed results remain explicit.
The successful response includes the Fabric client and controller versions
plus the controller's public contract identity for evidence binding.

The MCP registration layer is intentionally thin. `WorkspacePolicy` owns path authorization; `Sandbox` constructs the Linux namespace; `FileService`, `GitService`, `ProcessManager`, `ProjectService`, `ToolInventory`, and `AuditLog` own cohesive capabilities. Harness remains the agent/model layer, Fabric remains the distributed execution and routing authority, and Forge remains the evaluation/evidence authority.

## Output capture evidence

Tracked terminal-job responses now distinguish retained empty/content/truncated streams from
restored unavailable capture and legacy unknown records. See
[the bounded capture contract](docs/OUTPUT-CAPTURE.md). Metadata persistence does
not imply output persistence, and a successful exit does not establish useful or
independently verified work.

## Installation

Fedora needs Bubblewrap and normal developer tools installed by the operator. No tool exposes `sudo` or `dnf`.

```bash
cd ~/Documents/Projects/mncs-control-mcp
./scripts/install-user-service.sh --no-start
./scripts/doctor.sh
```

The installer creates or updates `.venv`, installs the editable package, preserves an existing `control.toml`, creates private state/config directories, installs the tunnel unit plus the `mncs-control-update.path` watcher under `~/.config/systemd/user/`, and enables them. It watches Control and Environment source refs plus the configured owner scope grants file. It is safe to rerun after `git pull` or a grant update. Changes automatically recycle the tunnel so the long-lived MCP child uses current code and authority without a manual connector refresh.

For a normal operator setup, install the official `tunnel-client`, put `CONTROL_PLANE_API_KEY` in `~/.config/mncs-control-mcp/tunnel.env` with mode 0600, create a real tunnel in Platform settings, and bind the tunnel to its OpenAI organization context. The installer persists the organization ID without printing it:

```bash
./scripts/install-user-service.sh --tunnel-id tunnel_... --organization-id org-...
```

`CONTROL_PLANE_ORGANIZATION_ID` may also be supplied through the environment. Control treats the organization context as a required deployment check because a runtime key that has no active organization can otherwise reach the tunnel daemon while control-plane calls fail with `tunnel_active_organization_required`.

The server uses stdio and does not open a listener. `MNCS_CONTROL_WORKSPACE_ROOT` overrides configuration; the older `MNCS_PROJECTS_ROOT` remains supported at lower precedence. See [docs/CHATGPT-SETUP.md](docs/CHATGPT-SETUP.md) for persistent service, SSH-agent, reboot, and browser setup.

Service operation:

```bash
systemctl --user status mncs-control-tunnel.service
systemctl --user status mncs-control-update.path
journalctl --user -u mncs-control-tunnel.service -f
./scripts/service.sh restart
```

### Connector manifest diagnostics

`system_status.server.tool_surface` describes only the tools registered inside the running Control server. It exposes `tool_count`, `tool_names_sha256`, and whether the durable experiment, journal context, and Environment continuation APIs are registered there. `client_surface_observed` is false because an MCP server cannot inspect the caller's captured Codex tool list. `restart_required` compares the running server with its source checkout; it does not prove that Codex has refreshed its registration. `system_status.server.organization_context_configured` reports only whether an organization context reached the MCP child; it never returns the organization ID.

If typed `env_*` tools are absent from a caller's MCP snapshot, Environment work still uses the stable project-scoped terminal tools: run `python3 -B -m mncs_env.cli --help` or a supported lifecycle command from the selected Environment project. Control routes these CLI operations through the authenticated Environment RPC and its fixed allowlist; the CLI does not receive canonical Store paths or a general Store write interface. This path does not depend on adding one MCP tool for each Environment capability.

The stable `mncs_environment` tool also exposes `environmental_capability` for the selected session. It runs only the existing `projections --interpret environmental-capability` view, with at most four evidence pages and 32 references per page; Control requires the authenticated project grant to select the exact queried session. Its `projections` operation applies one exact declared projection identity through the selected project session; Environment retains live scope, claim, output ownership, and reconciliation checks.

For one operation's requirements, use `operation: "capabilities"` with
`arguments: {"preflight": "provider:capability"}` and, when declared,
`"effect_repository": "selected-repository"`. Environment reports its provider
and workspace roots, effects, exact target scope, availability and ordinary
claim/authority evaluations. This advisory executes no provider and grants no
permission. Because existing authority checks can append observations, Control
requires the exact selected session and does not classify this form as a
read-only inventory call. Invocation still performs all live admission checks.

The same tool exposes `session_updates` as a read-only view of the selected session's classified event delta. It accepts an optional nonnegative `since` cursor, returns at most the Environment classifier's 30 items, and never acknowledges or changes the session. Control requires the authenticated project grant to select the exact queried session and records the read outcome, so coordination and authority events can be inspected through the normal agent interface.

For local Codex CLI sessions, the same owner service also supports one stable
stdio MCP tool. Register it once with the Control checkout's editable Python
environment:

```bash
codex mcp add mncs-environment -- \
  /path/to/mncs-control-mcp/.venv/bin/python -B -m \
  mncs_control_mcp.local_environment_mcp
```

Start a new Codex process after registration. Call `mncs_environment` with a
workspace `project`, a named `operation` such as `enter`, `continuation`,
`resume`, `verify`, `checkpoint`, `claims`, or `complete`, and operation-specific
`arguments`.

If a running consumer's local MCP connection closes, Control's RPC can remain
ready: it is a separate transport. Do not kill the client-owned MCP provider to
refresh code. A provider termination closes that client's captured tool connection;
Control cannot rebind the consumer runtime's tools. The same running local agent
with terminal access can open a fresh **canonical MCP** connection with:

```bash
/path/to/mncs-control-mcp/.venv/bin/python -B -m mncs_control_mcp.environment_mcp_client <<'JSON'
{"project":"mncs-control-mcp","cwd":".worktrees/example","operation":"context","arguments":{"session_id":"ses_exact"}}
JSON
```

Use the exact real project, checkout, and session (or campaign/task selectors).
This supported client starts the normal stdio provider, initializes MCP, calls
only `mncs_environment`, and closes its own provider. Each subsequent call opens
a fresh connection and reads current published source. It does not restart shared
services, restore the runtime's captured tool binding, read the Store, transfer
ownership, or supply permissions. Control issues a new process-bound grant and
rechecks current authority and conflicts. Campaign identity is durable; provider
process identity changes. There is no automatic mutation replay after a lost
response: inspect durable state first. `environment_persistence.agent_mcp` in
Control status explicitly reports client readiness as unobserved and names this
recovery path. A consumer without terminal access needs its runtime to reconnect;
Control cannot repair that external client limitation.
The optional `cwd` selects a directory relative to that project, including an
existing worktree. Control admits an immediate Git checkout under the workspace,
issues its grant over the existing private Environment socket, binds the grant
to the MCP process and selected working directory, and audits each lifecycle
call. The tool maps only its fixed operation list;
it cannot run shell commands or arbitrary Environment CLI arguments. `resume`
revalidates the selected session so a fresh process can refresh checkout and
toolchain readiness without selecting another connector. `verify` runs one
verification capability already bound to that Environment session, using only
the fixed arguments declared by the project and the selected project's authority.
The operation list can grow without changing the MCP tool schema. If continuation
reports multiple campaigns, pass the campaign ID already named by the requested
work. When a campaign has duplicate continuations or the local context was lost,
pass the exact `session_id`; Control reselects it only after validating its
principal, project link, checkout, lifecycle, and overlapping claims. A task
identity remains available for a previously bound task. Any session-scoped
operation may include `session_id`, `campaign_id`, or `task_identity` to reselect
through Control after a fresh MCP process starts; the caller does not
need to reuse an in-memory session ID or depend on a prior connector process.

Control resolves the sibling Environment source on every operation from the
verified repository identity and ``refs/heads/main``. A clean configured main
checkout is preferred. When that checkout is dirty or otherwise unavailable,
an approved independent operational checkout can remain active from the local
main revision or a verified ancestor, without touching the configured checkout
or treating unregistered lookalikes as source. This supports repairing or
upgrading Environment while its main checkout contains uncommitted work and
preserves a clean last-known-good revision during controlled activation.

Use the bounded source CLI for diagnostics and activation:

```bash
mncs-control-mcp environment-source status --config control.toml
mncs-control-mcp environment-source activate --config control.toml
mncs-control-mcp environment-source activate --config control.toml \
  --revision <local-main-or-ancestor>
```

Activation creates or updates a clean detached registered worktree under
`$workspace/.mncs/operational/mncs-environment` (or another path below
`.mncs/operational`), records the active and last-known-good revisions in a
private state file beside the audit log, and refuses dirty checkouts,
unregistered paths, symlinks, or revisions that are not local main or an
ancestor of it. The configured Environment checkout is never modified. Status
reports the selected path, revision, reason, and active/last-known-good records,
and the doctor includes the same source check.

For `claims --worktree`, Control accepts either a `/workspace/<project>/...`
path or the matching absolute host path reported by Environment. Host paths are
mapped back through the current project sandbox only when they remain inside the
configured workspace; project-grant, registered-checkout, Git identity, and
symlink checks still apply. This is path translation for the same checkout, not
additional repository authority.

The authenticated Environment subprocess keeps its configured Environment
checkout first on `PYTHONPATH`. When the configured Rights repository contains
`src/mncs_rights_provenance/__init__.py`, Control adds that package source after
Environment so Rights context resolution can use the selected provider. The
repository defaults to `mncs-rights-provenance` and can be changed with
`[mncs.repos].rights_provenance`; if the package is unavailable, Environment
keeps Rights state unresolved and reports the missing provider.

Claim recovery uses the persisted, project-scoped Environment audit trail as
host liveness evidence. It binds a live process to its recorded PID start time
and boot ID, and recognizes only the same-user launcher ancestry that can be
verified from the current `/proc` tree. A hidden working directory is not
treated as proof that an owner is gone; an uncorrelated unreadable process
still makes recovery incomplete and fails closed.

For an exact configured operator-approved recovery only, Control can classify
the detached, user-systemd-managed Codex app-server as a resident shared agent
host. Its PID and start time are preserved in the v3 recovery observation. This
does not exempt Environment client processes, their active descendants,
repository workers, jobs, active owner requests, or user services. Automatic
same-principal recovery cannot use this exception.

## Workspace and scope model

The sandbox also aliases the host workspace path to `/workspace`. Project
virtualenv scripts that embed a host-absolute interpreter shebang therefore
still resolve, without mounting the real home directory.

All MCP filesystem paths are POSIX-style paths relative to the workspace:

```text
mncs-language/src/main.rs
some-project/README.md
new-project/
```

Absolute paths, `..`, NUL bytes, backslash path syntax, resolved symlink escapes, workspace-root deletion, and writes through symlinks are rejected.

Terminal tools have two scopes:

- `project` is the default. The selected immediate child is writable at `/workspace/<project>` and siblings are mounted read-only.
- `workspace` makes the whole Projects tree writable. It is intentionally powerful and separately configurable.

Workspace-wide arbitrary shell is destructive-capable. MCP annotations reflect that; clients should keep approval prompts enabled for mutating tools.

## Isolated compiler campaign assembly

Compiler campaigns are assembled from explicit source checkouts. The launcher
does not accept a Projects-family root and never silently scans one. It creates
fresh repository administration areas, invokes the pinned Control worktree
provider, and can enter through the selected `mncs-environment` checkout:

```bash
python3 src/mncs_control_mcp/campaign_launcher.py \
  --definition /path/to/mncs-environment/examples/compiler-campaign/environment.json \
  --workspace-root /tmp/mncs-compiler-campaign \
  --state-dir /tmp/mncs-compiler-campaign-state \
  --source mncs-control-mcp=/path/to/mncs-control-mcp \
  --source mncs-environment=/path/to/mncs-environment \
  --source mncs-language=/path/to/mncs-language \
  --source mncs-compiler=/path/to/mncs-compiler \
  --source mncs-test=/path/to/mncs-test \
  --source mncs-store=/path/to/mncs-store \
  --source MNCS-Commons=/path/to/MNCS-Commons \
  --source RAVEL=/path/to/RAVEL \
  --enter
```

The state directory must be unique and outside both the campaign root and the
shared Environment state directory. Existing source checkouts are read-only
inputs; provider-owned worktree mutation is confined to the new campaign root.

## Sandbox design

The Fedora backend is Bubblewrap (`bwrap`). A terminal process receives:

- the authorized workspace mount at `/workspace`;
- `/usr` and `/etc` read-only, plus merged-`/usr` compatibility links;
- a new `/proc`, minimal `/dev`, tmpfs `/tmp`, and empty `/var` and `/run`;
- a dedicated writable `HOME` at `~/.local/share/mncs-control-mcp/sandbox-home`;
- optional read-only user tool trees such as `~/.local/bin`, Python packages in `~/.local/lib`, `~/.cargo/bin`, and `~/.rustup`;
- no mount of the real home directory, `.ssh`, `.gnupg`, `.aws`, `.kube`, browser profiles, or credential configuration.

The sandbox creates mount, PID, IPC, UTS, and user namespaces, attempts a separate cgroup namespace where supported, preserves the caller UID/GID, drops all capabilities, disables nested user namespaces, starts a new session, and dies with its parent. If a real sandbox is unavailable, terminal calls fail; the implementation never falls back to an unsandboxed shell.

`/etc/passwd` and other deliberately mounted system configuration can be read. The minimal `/dev` does not currently pass GPU devices into arbitrary terminal jobs; host GPU inventory remains available through `system_status`.

## Network and credentials

Ordinary terminal calls default to `network=false`, which adds a new network namespace. `network=true` retains host networking when `terminal_network_allowed` is enabled. This is a binary network policy, not domain-level egress filtering.

Remote Git tools request network access explicitly. Network-enabled terminal jobs
receive the same developer GitHub path so agents can finish `fetch` / `push` /
`gh pr` without leaving the sandbox.

GitHub authentication inside the sandbox uses the official GitHub CLI credential
helper. Control reads a token from, in order:

1. `~/.config/mncs-control-mcp/github.env` (`GH_TOKEN=...`, mode `0600`);
2. the host `gh auth token` login, typically the desktop keyring.

That token is written only into the dedicated sandbox home as a 0600
`~/.config/gh/hosts.yml` (inside `~/.local/share/mncs-control-mcp/sandbox-home`).
It is never placed on the Bubblewrap command line, never written into the
workspace, audit logs, Commons, or source-controlled config. Agent-supplied
environment overrides named like `TOKEN` remain rejected.
Interactive askpass (`ksshaskpass`) is unset in every sandbox command.

SSH agent forwarding remains available for remotes that already use SSH. Only
`SSH_AUTH_SOCK` and, if present, the regular `~/.ssh/known_hosts` file are
mounted. Private key files are never mounted. The current workstation SSH key is
not assumed to be registered with GitHub; HTTPS remotes therefore keep working
without rewriting them.

Optional dedicated token file:

```bash
umask 077
printf 'GH_TOKEN=%s\n' "$(gh auth token -h github.com)" > ~/.config/mncs-control-mcp/github.env
chmod 600 ~/.config/mncs-control-mcp/github.env
```

Revoke or rotate by deleting that file, running `gh auth logout` / `gh auth login`
on the host, or removing the GitHub token from the account. Restart the Control
tunnel afterwards.

`git push` has no force option, and hard reset is not exposed. The user service
recognizes Fedora's `/run/user/<uid>/ssh-agent.socket` and reports missing
GitHub or agent identities without weakening the service sandbox.

Before a large task, agents should call `developer_readiness` or run:

```bash
./scripts/doctor.sh --json
```

## MCP tools

### Workspace and files

- `workspace_info`, `list_projects`, `project_info`, `project_create`
- `file_stat`, `file_list`, `file_tree`, `file_read`, `file_write`
- `file_patch`, `file_mkdir`, `file_move`, `file_copy`, `file_delete`
- `file_glob`, `file_search`
- `workspace_storage_inventory`, `workspace_storage_plan`, `workspace_storage_reclaim`

Text reads are UTF-8; binary reads use base64. File sizes, listings, trees, search matches, patches, and responses are bounded. Unified patches are path-validated and checked before application.

Storage stewardship is a separate inspect → classify → plan → revalidate → reclaim workflow. The inventory reports common data classes and filesystem space. A plan can authorize only recognized Cargo target directories with a valid Cargo cache marker in a clean default-branch repository with one registered worktree, no tracked target files, symlinks, mountpoints, or hardlinks that escape the target, and no same-user process references. Other build trees, Python environments, MNCS runtime state, snapshots, traces, logs, and test outputs remain visible as preserved or unknown data. Reclamation requires a fresh plan ID plus `confirm=true`; the plan expires after 15 minutes and is invalidated by any detected repository, process, or artifact-tree change. Cargo's own clean operation performs removal. See [docs/STORAGE_STEWARDSHIP.md](docs/STORAGE_STEWARDSHIP.md).

### Terminal and processes

- `terminal_exec`
- `terminal_start`, `terminal_status`, `terminal_output`, `terminal_write`, `terminal_stop`, `terminal_jobs`, `control_jobs`
- backward-compatible `job_status`, `job_result`

Synchronous results include command, sandbox cwd, scope, project, timestamps, exit code, stdout, stderr, timeout/truncation state, duration, backend, and network state. Asynchronous jobs use random service-owned IDs, process groups, incremental bounded logs, stdin, termination, configurable concurrency/time limits, shutdown cleanup, and local restart metadata. A restarted server marks previously running metadata `orphaned`; it never signals a PID merely read from disk.

### Git

- `git_status`, `git_diff`, `git_log`, `git_show`, `git_branches`
- `git_create_branch`, `git_checkout`, `git_merge`, `git_add`, `git_commit`
- `git_fetch`, `git_pull`, `git_push`, `git_clone`
- `git_remotes`, `git_restore`, `git_stash`
- backward-compatible MNCS-alias `repo_status`

Every Git command runs inside the same project sandbox, including repository hooks. Branch checkout uses a normal `git switch` and refuses to overwrite conflicting work. `git_merge` merges a named local branch into the checked out branch only when the target worktree is clean; conflicts are aborted and reported. Neither operation resets or force-updates a branch. Repository and path inputs resolve inside the workspace. Clone destinations cannot escape. Remote failures return bounded diagnostics without exposing host credential variables. Push remains a normal network-enabled mutation and force push is not exposed.

### System and MNCS

- `tool_inventory`, `system_status`, `control_capabilities`, `developer_readiness`, `list_repositories`
- `forge_candidate_status`, `forge_candidate_refresh`
- `project_review`, `test_discover`, `test_run`, `project_check`
- `fabric_status`, `model_status`, `run_mncs_evaluation`, `dispatch_fabric_job`
- `commons_status`, `commons_work`, `commons_query`, `commons_get`, `commons_conversation`, `commons_evidence`, `commons_sync`
- `env_status`, `env_enter`, `env_campaign_continuation`, `env_inspect`, `env_resume`, `env_claim_acquire`, `env_claim_release`, `env_claims`
- `control_job_status`, `control_job_result`, `control_job_stop`

`env_campaign_continuation` derives its repository selector from the caller's
single-project grant and the authenticated Control principal. Its bounded
capsule includes the latest Environment checkpoint's progress and pending
items alongside durable campaign evidence and claims. A project-scoped grant
can select one exact continuation when the Environment definition identity and
mapped workspace identify a unique linked session with no competing claim on
that repository. Direct lookup uses the canonical project definition; an entry
projection uses the exact definition returned by Environment. Other
same-campaign contexts remain visible and unchanged. Duplicate exact sessions,
truncated results, and competing
claims remain explicit for owner resolution; Control does not adopt their
work. Each session capsule reports a bounded
`project_reference` status and the persisted facts that link it to the selected
repository. A same-principal session shown only because it shares the campaign
identity is labeled `same_campaign_only` and is not implicitly selected. When
the Environment evidence includes
a campaign-charter reference, Control reads the bounded blob from the exact
recorded Git commit in the configured Environment project, verifies its SHA-256
and campaign identity, and then projects the charter's objective. Invalid or
ambiguous charter references are omitted from the capsule.

The protected CLI command `mncs-env continuation` uses a compact first-use
projection: it keeps duplicate session identities, project-link facts, claims,
the latest checkpoint, current checkout observation, and the six newest
evidence references. Use the typed `env_campaign_continuation` capability when
the complete bounded evidence-reference list is needed.
Both continuation surfaces accept an optional `task_identity` (or
`--task-identity`) to resolve an existing Environment-owned task-selector
binding for the authenticated principal and exact Environment definition and
workspace. An unbound selector returns project campaign choices without
selecting or adopting one. Binding an existing session with
`env_campaign_task_bind` (or protected CLI `mncs-env campaign-bind`) requires
an exact campaign, session, and task identity; Environment derives selector
scope from the saved session, and Control verifies the authenticated principal
and project link. A resolved binding selects that exact saved context even when
the project default has changed; sibling contexts remain visible, and project
claims and lifecycle checks still apply.

The Journal Context surface consists of `journal_context_status`,
`journal_context_collect`, and `journal_context_get`. It creates an immutable,
paginated local MNCS evidence bundle for an explicit interval, including
local-only Git work, uncommitted state, durable experiments, public
Commons/Fabric/Forge references, redacted Control activity, and configured
local notes. Source completeness is explicit; the projection remains evidence
and never becomes the journal author. See [docs/ATLAS-JOURNAL-INTEGRATION.md](docs/ATLAS-JOURNAL-INTEGRATION.md).

`tool_inventory` reports safe executable paths and first-line versions for common Python, Rust, Node, C/C++, Go, Java, container, shell, search, Ollama, NVIDIA/CUDA, and sandbox tools. Each entry distinguishes absent, broken, healthy, and project-local candidates; a broken global wrapper does not hide a usable project virtualenv. It does not return the environment.

`project_review` provides bounded project/Git/test/CI/documentation context. `test_discover`, `test_run`, and `project_check` cover detected pytest, Cargo, Node, Go, and CTest workflows. Test operations report a structured toolchain choice: Python prefers a safe project `.venv/bin/python`/`python3`, then an explicitly declared bounded path, then the approved system interpreter; Rust, Node, Go, and CMake use the same resolver shape with approved system tools. Runner-aware parsers annotate supported output, but process exit status remains authoritative. When the control repository tests itself, Bubblewrap integration tests are marked `requires_bwrap_namespace` and reported as an explicit skip because the outer production sandbox is already the security boundary; they are not falsely reported as passing. `developer_readiness` observes whether Git, GitHub, Forge, Fabric, Commons, and local models are actually usable from the sandbox. It does not grant those capabilities. `control_capabilities` exposes the current dependency graph and compute topology for agent planning. `forge_candidate_refresh` registers a successor candidate when working-tree content has drifted; prior evidence stays bound to the previous identity. Their Forge entry reports `configuration_missing`, `executable_missing`, `process_start_failed`, `mcp_initialization_failed`, `capability_unavailable`, or `healthy` after a real stdio MCP probe. There is no generic workflow runner: multi-step work composes the individual typed tools. `run_mncs_evaluation` uses Forge's current typed operation registry for declared development workflows. `dispatch_fabric_job` negotiates the connected controller's public service feature projection; when the controller-owned authenticated worker backend is configured it uses `FabricClient.connect()` and reports `execution_transport=persistent-service`, otherwise service mode returns `FABRIC_SERVICE_EXECUTION_UNSUPPORTED` and never silently creates an embedded client. Fabric owns fleet authority; Harness owns model/agent routing.

In persistent service mode, `dispatch_fabric_job(wait=false)` delegates to Fabric's
durable detached queue instead of a Control-owned background thread. It returns a
persistent Fabric `work_id`; later clients call `fabric_work_status`,
`fabric_work_result`, or `fabric_work_list`. Raw jobs must name a bounded
`artifact_path` below the project, cannot use the project root, and detached jobs
must provide a stable `idempotency_key`.

Service mode configures `integration.fabric_socket` and an ordinary consumer identity. It does not require a Control-owned registry, controller lifecycle, or worker trust material. `fabric_controller_id` remains only for explicit embedded compatibility.

Commons integration is also a consumer boundary. Control connects directly to
the configured persistent Commons consumer socket through the public
`CommonsClient`; it neither launches a Harness subprocess nor opens the Commons
store or operator socket. `commons_work` and `commons_work_status` read durable
append-only coordination history; `commons_opportunities` retains the legacy open
request projection. Publication and recovery are absent, and record content is
always returned as untrusted inert data.

Use `./scripts/mcp-smoke.py --config control.toml` for a local, read-only
protocol/deployment check. It cannot verify ChatGPT-side connector reachability;
the doctor reports that layer as `UNKNOWN`.

`dispatch_fabric_job` waits for the upstream receipt by default. In compatibility
modes only, `wait=false` retains the older Control-local background job behavior.
Persistent service mode always returns Fabric's durable work identity. Control does
not claim cancellation when Fabric has not exposed a matching persistent operation.

Long-running multi-model experiments use `experiment_start` rather than `terminal_start`.
Control persists the semantic coordinator outside the bounded terminal sandbox, Harness owns
exact model/worker resolution and model-tool authorization, and each inference (including
tool-followup steps inside a turn) is submitted as detached Fabric work. Actors may name a
Harness `role` to select tools without weakening the exact worker/model pin.
`experiment_status`, `experiment_result`, `experiment_list`, and `experiment_stop` remain
reconnectable after the initiating MCP client disconnects; unfinished experiment state is
resumed when the Control server process starts again. See
[docs/DURABLE-EXPERIMENTS.md](docs/DURABLE-EXPERIMENTS.md) for the lifecycle, restart,
idempotency, and claim-boundary contract.

Frozen Concept Experiment replication uses `experiment_replicate`, `replication_status`,
and `replication_list`: Control verifies a frozen language realization through the language
CLI, executes the exact bundle on one explicitly requested Fabric worker via the no-fallback
exact-target boundary, records comparison evidence in Forge, and publishes a Commons Family
Record replication. Every identity mismatch fails closed; see
[docs/EXPERIMENT-REPLICATION.md](docs/EXPERIMENT-REPLICATION.md).

Only explicit embedded/transitional compatibility uses the private Control
Fabric state tree for registry migration, network ledger, and bundle staging.
Service mode reads the Fabric-owned consumer socket and leaves those files under
the persistent Fabric controller's authority.

`file_patch` intentionally accepts standard Git-style unified diffs. Include
both `--- a/path` and `+++ b/path` headers; an error response explains this
format when they are absent. Patch paths are still validated against the
workspace before Git applies the patch.

## Audit and limits

The default audit log is `~/.local/state/mncs-control-mcp/audit.jsonl`, outside the exposed workspace, with directory mode 0700 and file mode 0600. It records tool, timestamps, success/failure, duration, scope/project/cwd/network, exit status, and job ID where relevant. Commands are bounded and obvious token/password forms are redacted.

Configurable safeguards include synchronous/asynchronous timeouts, output and response sizes, file/list/search limits, job concurrency, and job metadata retention. Bubblewrap provides namespace and capability isolation. Per-job memory and CPU quotas are not yet enforced; long builds are bounded by time and concurrency, and this limitation should inform client approvals.

## Secure MCP Tunnel and ChatGPT Developer Mode

OpenAI's current Secure MCP Tunnel supports local stdio commands over outbound-only HTTPS. Create a tunnel in Platform tunnel settings, associate both the intended Platform organization and ChatGPT workspace, and obtain `Tunnels Read + Use` (plus `Manage` to create/edit). ChatGPT Developer Mode is a separate workspace permission.

```bash
export CONTROL_PLANE_API_KEY="<runtime-key>"

tunnel-client init \
  --sample sample_mcp_stdio_local \
  --profile mncs-fedora \
  --tunnel-id tunnel_... \
  --mcp-command "$HOME/Documents/Projects/mncs-control-mcp/.venv/bin/mncs-control-mcp --config $HOME/Documents/Projects/mncs-control-mcp/control.toml"

tunnel-client doctor --profile mncs-fedora --explain
tunnel-client run --profile mncs-fedora
```

Keep the runtime key out of this repository. In ChatGPT, create a developer-mode app, choose **Tunnel** as the connection, and select the associated tunnel. The official guide is: <https://developers.openai.com/api/docs/guides/secure-mcp-tunnels>.

The checked-in user-systemd unit is installed automatically by the installer. The environment template is `deploy/systemd/tunnel.env.example`; never commit the real key. The current OpenAI instructions use the Platform download or latest official `openai/tunnel-client` release rather than an arbitrary third-party binary: <https://developers.openai.com/api/docs/guides/secure-mcp-tunnels>.

## Tests

```bash
pytest
ruff check .
python -m compileall -q src
uv lock --check
git diff --check
```

CI runs the Python 3.11/3.12/3.13 matrix, lockfile and diff checks, and a
separate Bubblewrap namespace subset when the hosted kernel permits user
namespaces. A hosted skip is printed explicitly; it does not claim to validate
the Fedora kernel/security integration, which remains a local or self-hosted
responsibility.

The operational tests also cover unit rendering, private environment-file permissions and preservation, idempotent deployment helpers, and the real local MCP stdio doctor handshake. The installer itself can be rerun safely; it returns a nonzero doctor result until required tunnel credentials and profile configuration exist.

The suite uses temporary workspaces. Bubblewrap integration tests skip cleanly where the binary is absent. Coverage includes path and nested-symlink escapes, root protection, file operations, output/time bounds, secret environment filtering, real project/workspace mounts, Bash/Python/subprocess home probes, asynchronous input/output/stop, local Git branch/add/commit/diff/log, dynamic discovery, annotations, and a full stdio MCP workflow.

## Security assumptions and limitations

- The MCP/tunnel identity is authorized to act as the local Fedora user inside the configured workspace.
- Workspace content is untrusted. The sandbox boundary, not command filtering, contains arbitrary commands.
- Network-enabled commands can exfiltrate anything visible inside their sandbox, including workspace content and SSH-agent signing capability. Enable them deliberately.
- The SSH agent protects key files but will honor signing requests according to its own confirmation/lifetime policy. Consider `ssh-add -c` or short lifetimes.
- `/usr` and `/etc` are intentionally readable; the real user home is not.
- The minimal device mount does not expose CUDA devices to general commands.
- No domain egress filter, per-project access-control identity, seccomp profile beyond Bubblewrap defaults, or memory/CPU cgroup quota is claimed.
- Forge local results do not establish independent evaluation, custody, certification, or promotion.

See `docs/SECURITY.md` and `docs/UPSTREAM-INTERFACES.md` for the detailed boundaries.

### Environment first-contact and detail views

Use `mncs_environment` with `operation: continuation` to select existing
project-scoped work, or `enter` for an independent Work Intent. Control assigns
the authenticated consumer. The returned context retains Environment's selected
configuration, workspace, continuation, actions, and unavailable/unknown reasons;
context is recorded state, while `health` probes live readiness.

`capabilities` accepts `summary: true` with `limit` (1..100) and `offset` for a
bounded binding page, or `capability: ID` for the complete original binding.
`preflight: ID` remains advisory effect/claim inspection with its existing
admission requirements. `inspect` accepts `section` (`workspace`, `bindings`,
`authority`, `readiness`, `events`) and `compact: true`. The compact form uses
lossless RFC 6901 references within its response; omit it for expanded details.
Explicit inspection views pass through without a second context compaction.
The legacy string capability list and listed count remain, with separate total,
omission, and availability counts. Session/principal/campaign selection is unchanged.

`retire` exposes the existing lifecycle retirement operation through the same
authenticated project context. It requires a repository identity and exactly
one explicit branch or repository-relative worktree target. Send
`dry_run: true` to inspect eligibility. A mutation requires `dry_run: false`
and a caller-stable `request_id` so an interrupted response can be reconciled;
Environment still checks project scope, session ownership, claims, canonical
merge evidence, and current repository state before changing anything. The
optional `squash_merge_commit` must be a full commit SHA proving a squash merge.

These options require the matching Environment response-view implementation.
Restart/reconnect the local Environment MCP bridge to load updated argument
metadata and presentation code. The bridge emits new value options in equals
form, preserving selected-session parsing on existing Control owner processes;
the owner parser also supports split value options after its next normal restart.
No running owner service needs to be interrupted to use the new bridge views.

### Signed observations

Set MNCS_RELATIONS_CONFIG in the Control service environment only after
provisioning the Rights provider described in mncs-rights-provenance/docs/signed-provider.md.
Control forwards the service setting to authenticated Environment subprocesses
and checks the configured Rights source during activation and fallback.
A runtime missing the configured adapter is ineligible for that deployment.
Use compatible operational revisions before enabling this setting.

### Project discovery and campaign selection

Use the immediate checkout name (for example, `mncs-compiler`) as the project.
When known, supply the exact campaign ID. A fresh session-scoped inspection
first runs continuation. Discovery excludes unrelated participants' sessions,
including references to the same checkout with no overlapping active claim.
Explicit foreign campaigns, mixed-principal campaign identities and overlapping
active claims retain their existing checks. Ambiguous results require an exact
selector. Discovery never transfers a session or reserves a checkout.

The protected terminal mounts the configured Rights package read-only beside
the Environment CLI for project executions with an RPC grant.
