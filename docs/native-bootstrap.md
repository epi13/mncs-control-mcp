# Gen-10 Native MNCS Control Bootstrap & 12-Repository Qualification

`mncs-control-mcp` (the authoritative MNCS Control interaction and authorization mediation repository; distinct from the PID/loop control-theory repository `mncs-control`) is implemented in pure MNCS (`src/control/*.mncs` and `tests/native/*.mncs`) with zero maintained host-language implementation files. All 60 preserved JSON schemas, contracts, and `.mncs/` artifacts remain intact.

## Native Modules & 12-Repository Ecosystem Integration

- `src/control/mediation.mncs` (`mncs.control.mediation.v1`) — transport-independent interaction and Rights & Provenance mediation core:
  - Separates transport projections (`0=MCP`, `1=CLI`, `2=AlpineTUI`, `3=NativeApp`) from authoritative interaction semantics (`outcomes_semantically_equivalent`).
  - Separates capability visibility (`0=DeclaredOnly`..`5=Blocked`) from invocation authorization.
  - Guarantees read-only inspection is never locked out by campaign ownership or writable-scope requirements.
  - Preserves exact-effect Rights & Provenance mediation across all 45 mutation-capable tools while strictly distinguishing an unavailable Rights provider (`disposition=3`, `UNKNOWN`) from an evaluated Control refusal (`disposition=2`, `REFUSED`) with actionable continuation guidance (`continuation_guidance`).
  - Enforces model-tier fairness (`agent_capability_tier` is never consulted to restrict or elevate authorization).
  - Supports restart/interruption session recovery (`recover_control_session`) retaining committed sessions and blocking replay of uncommitted mutating requests.
- `src/control/orchestrator.mncs` (`mncs.control.orchestrator.v1`) — composes **ALL 12 Gen-10 repositories** (`mncs-control-mcp`, `mncs-doc`, `MNCS-Commons`, `RAVEL`, `mncs-atlas`, `mncs-doctor`, `mncs-debug`, `mncs-vm`, `mncs-environment`, `mncs-fabric`, `mncs-platform`, `mncs-stdlib`), native CLI/MCP command parser (`initialize`, `tools-list`, `tools-call`, `enter`, `continue`, `inspect`, `dispatch`, `status`), and standalone `control_mediate_and_execute` entry point.
- `tests/native/mediation_auth_tests.mncs` (`1/1 PASS` via `mncs-gen10 test`) & `tests/native/orchestrator_twelve_repo_tests.mncs` (`1/1 PASS` via 12-repo Gen-10 VM).

## Standalone Bootstrap & Local Measurements

- **Full 12-repository VM artifact** (`mncs.control.orchestrator.v1::control_mediate_and_execute`): `sha256:557ba19553e0114f4b8882581865719da4bb6392b5e546abeeacb5e628e258b8` (14.048 s MNCS → VM artifact).
- **Transitional standalone ELF** (Gen-10 → transitional C11 → `gcc -O2 -lm`, 51.808 s):
  - Footprint: **721,776 bytes** (~704.9 KiB)
  - Peak RSS: **4,640 KiB** (~4.5 MiB)
  - Zero-toolchain throughput (`env -i PATH=/nonexistent`, 50-run average): **1.69 ms/call** (**590.7 calls/s**)
  - Cross-surface transition digest: `2526640510994631183`
- **Compact constrained-worker artifact** (`mncs.control.mediation.v1::evaluate_control_admission`): `sha256:60885104e3db66321dbaffa35c3e816d59aa9345e036aa6cb209db3dc3fd4dfd` (22,245 bytes generated C11).

## Live Heterogeneous Qualification (4 Surfaces)

All remote workers executed the native binary phase under `PATH=/nonexistent` via the enrolled Fabric controller (`mncs-fabric` `0.2.0a31`):

| Surface | Worker ID | Artifact | Outcome | Receipt Identity | Notes |
| --- | --- | --- | --- | --- | --- |
| Fedora Linux (x86_64/glibc) | local | Full 12-repo ELF (`721,776 B`) | **PASS** | local verified | `1.69 ms/call`, `4,640 KiB` RSS |
| Alpine Linux (x86_64/musl) | `collamore02-alpine` | Full 12-repo ELF | **PASS** | `fed75afcf6137e2407840276d1adc5b5317649e40c0a9742afb5778827102f2b` | `exit_code=0`, `55,652.0 ms` e2e, `95 B` stdout |
| FreeBSD (amd64) | `worker-04` | Full 12-repo ELF | **PASS** | `a64b8ed7b9ff4411b7922564bf7c57461d077a218ab9ddb7cc96c4fdea923d9a` | `exit_code=0`, `38,351.8 ms` e2e, `95 B` stdout |
| Raspberry Pi Zero 2 W (ARM64) | `raspberry-pi` | Compact artifact (`22.2 KB` C11) | **PASS** | `df6824c6828de4e85c8e97edfb348936b093c4bcc59db16dfda3b7e12922fc4d` | `exit_code=0`, `5,079.1 ms` e2e, `117 B` stdout |

## Genuine External Blockers (Tracked Explicitly)

1. **Resident MCP/JSON-RPC Stdio & Socket Daemon Operation**: Long-running native stdio framing, TCP/TLS/Unix-socket serving, polling/event-loop concurrency, and durable on-disk session/audit persistence remain gated on native I/O, socket, and durable file capability bindings in `mncs-language` / `mncs-compiler` / `mncs-platform`.
2. **Transitional Standalone ELF Construction**: Standalone native ELF construction remains transitional via C11 emission + GCC/Clang pending direct native machine-code emission in `mncs-compiler`.
3. **Live Fabric Controller Transport**: Verify the active controller separately. Fedora uses native-controller with a compatibility client in the Control environment.

## Installed Control transport

For a configured Fedora profile retain the installed Fabric client. Select the exact
transport from this main branch, including packaged MNCS policy and constrained
receipt. Fetch full Git history first. The historical Fabric --control recipe can
downgrade the Control wheel. Do not use it for standalone Control upgrades.

```bash
set -euo pipefail
rev=$(cat deploy/installed-control.rev)
git merge-base --is-ancestor "$rev" HEAD
stage=$(mktemp -d)
git archive "$rev" pyproject.toml LICENSE README.md src | tar -x -C "$stage"
cmp src/control/residency.mncs "$stage/src/mncs_control_mcp/resources/residency.mncs"
uv build --no-config --wheel "$stage" -o "$stage/wheels"
sha256sum "$stage"/wheels/*.whl
```

Follow [qualification, installation and recovery](residency.md) before activation.
The tunnel starts the installed virtual environment. Verify residency mode, artifact
identity and a fresh authenticated continuation after handoff. Package version alone
cannot distinguish compatibility builds. Recheck the pin after Fabric updates.

## Operational transport residency

The compatibility revision in deploy/installed-control.rev queues entry,
claim mutations, checkpoint and completion frames before they borrow a Store lease.
The queue is local to the authenticated socket owner. Separate CLI users
still coordinate through Store. Invocation and discovery can reenter the
owner independently. The existing per-grant and session checks run after
admission. Never replay an interrupted publication on a new request ID.

For the Fedora user tunnel select an owner-private native application cache
with MNCS_NATIVE_APPLICATION_CACHE_DIR. The tested policy uses eight entries
and 64 MiB on disk. The compiler verifies its own compiled artifacts. The
transport separately retains at most 32 serialized compiler products in
512 KiB. Source, direct dependency, compiler identity and packaged inputs
are checked on lookup. Client grants and session responses do not enter
this cache. Missing or changed files still require a new observation.
The saved-file adapter is a subset of Language Service functionality.

### Shared claims reads

The local SDK repository page can use the Store lease already authorized
for the selected session. Native claim_read checks the provider match,
offset and count, returning a 48 KiB response ceiling. Only the exact read
frame can enter this path. Control passes a read-only interface to the
qualified Environment CLI projection at f20c5337dcfd. An unrecognized CLI
source, mismatched runtime or different request uses the isolated owner.
The same per-request grant, principal, session, audit and replay checks
apply in both paths. The installed owner may promote its lease for audit.
After promotion Store can release the retired reader's derived data while
keeping its shared VM and maintenance lock until close.

This adapter retains the existing Environment projection and lifecycle.
It does not implement native claim ownership or workspace event delivery.
