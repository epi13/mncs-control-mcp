# Installed Control residency

The native source in src/control/residency.mncs owns the service-wide limits. Keep the installed compatibility workflow pinned to the transport commit containing an identical packaged source. Build the wheel from that revision in isolation. Verify its digest, run the replay and shutdown tests and qualify both wheels through separate private sockets before changing the active installation. Install the qualified wheel with uv pip install --offline --no-deps --reinstall-package mncs-control-mcp --python .venv/bin/python WHEEL. Keep the previous wheel and a separate authenticated recovery connection available during handoff. Restore it using the same command and restart the user tunnel if an independent client cannot recover its exact session.

Check RPC status for native-startup or packaged-constrained mode, artifact digest and replay occupancy. Missing Gen-10 selects only the conservative packaged receipt. The byte limits describe charged cache entries, not process RSS. A request can still load the operational Environment and Store VM for durable audit. The compatibility transport is still required for authenticated dispatch.

Preserve the private mutation-receipts directory with the socket parent across upgrades. An evicted or interrupted mutation requires reconciliation against durable state. Do not erase receipts to retry. This fence cannot recover requests predating its installation or protect retries routed to a previous version. Retain digests until an authoritative retry expiry protocol exists. Monitor disk usage. A fallback to older clients must reconcile in-flight mutations before accepting retries.

## Short-lived reuse and selected observations

On hosts reporting at least 2048 MiB the native limits allow a single exclusive
Store handoff for 3500 ms after a request. Expiry closes it. Small and unknown
hosts receive no inter-request lease. Every operation still requires its own
grant, principal and canonical snapshot. Test elapsed time and private memory
after expiration as well as within a burst. The cap on replay data does not
bound historical index construction, native admission or allocator retention.

The optional operator environment variable MNCS_CONTROL_DECLARATIONS contains a
JSON mapping from absolute project roots to at most four source names and their
direct input names. Names are project relative. Use the module itself as input
for a leaf. Activate the corresponding mncs-declarations path units first.
The authenticated context path compares fresh compiler inventories with the
shared views. The installed package includes exact Language Service context
and Environment ambience sources, checked in compatibility CI. A missing
projection is unknown. Missing language_observations does not establish health.
This is a source declaration view with one configured input per module. It
does not infer an import graph, type-check unsaved buffers or grant edit rights.

Capability page boundaries and freshness decisions are native. The installed
Environment still constructs session status and durably audits reads. A
capability summary is a projection of a recorded snapshot only. Preflight,
rights checks and mutations continue through their existing owner interfaces.

### Local stdio carrier

New local Environment connections use a single-tool JSON-lines carrier.
The packaged schema is the SDK projection of the same callable. The carrier
serializes access to one mutable session selection and bounds queued calls by
the native outstanding limit. Cancellation can withdraw queued work. Reconcile
a dispatched mutation before retrying after a disconnect. Existing processes
keep their loaded code until their owning client opens a new connection.
Inspect bridge and owner memory separately and include both in capacity planning.

The Fedora owner serializes context, continuation and capability discovery
after peer and grant admission. It returns the lease before unlocking and
before sending the reply. Provider invocation and slow socket reads remain
outside this lock. Queue capacity is still governed by native limits.

### Separate Environment owners

The transport passes only exact section inspection arguments to the
authenticated session's existing inspect method. It uses the same snapshot,
principal and outer audit as context. Full inspection, mutations and
preflight retain the provider CLI route. Before opening an isolated owner,
Control relinquishes its idle request handle and the pending burst lease.
An active borrower in another thread keeps its own lease. Audit reopens
current state after the child returns. Never share a writable handle across
processes. Observe the complete cgroup, including compiler and CLI processes,
during entry, claims, inspection and checkpoint. The activation lock requires
Unix ownership and no-follow file operations even when imported on Windows.

For each configured direct dependency, add a PathChanged entry on the
upstream compiler receipt to the dependent path unit. Use its existing
systemd-escaped absolute path instance in %t/mncs-declarations-INSTANCE.current.json.
Do not add a self-watch or a cycle. Confirm that replacing the upstream
receipt regenerates the dependent and leaves unrelated views unchanged.
The Environment ambience, binding_cache and workspace sources can each
be watched as independent leaves. This gives saved-source declarations,
without granting workspace mutation or replacing the session owner.

### Resident saved-source projection

Use the exact installed-control revision. Verify the packaged observation
and its two imports against the native checkout and the two revisions in
installed-compatibility.yml. Keep the service's existing declaration watches.
Compile once in an operator-owned private staging directory. With resources
as the working directory, use the selected Gen-10 toolchain as follows.

```bash
MNCS_LIBRARY_PATH="$PWD/library" mncs-gen10 compile "$PWD/observation.mncs" \
  --emit backend --target mncs-research-bytecode --output-dir "$stage" --quiet
jq -e '.status=="PASS"' "$stage/backend.json"
sha256sum "$stage/backend.json" "$runtime"
```

Compare the backend bytes_sha256 with a separate Gen-10 call on these
sources and verify both accepted and refused inputs. Install backend.json
as a private read-only input outside the repository. Use absolute paths for
MNCS_CONTROL_VIEW_ARTIFACT and MNCS_CONTROL_VIEW_RUNTIME. Bind their
whole-file SHA-256 digests in MNCS_CONTROL_VIEW_SHA256 and
MNCS_CONTROL_VIEW_RUNTIME_SHA256. Set MNCS_CONTROL_VIEW_SOURCE to the
hex output of observation._view_identity on the resolved packaged resources
directory. No client selects any of these values. Choose the embedding library
already qualified for Store when its digest matches the Gen-10 runtime.
Pin the operator's Store root, Language root, MNCS_BIN and MNCS_EMBED_LIB to
the exact session toolchain for reuse of explicitly bound claims reads.

Admission is lazy. Confirm residency.view.resident and an increasing project
counter after authenticated context. Confirm claim_read on exact repository
pages and capability_page on bounded summaries. Changed inputs refuse reuse.
After a toolchain change, rebuild and qualify a new pair before reactivation.
The compiler still supplies declaration inventories. This VM covers the
saved-file projections, page boundaries and read admission only. Editor
overlays and general workspace event delivery still need an owner.

Keep the prior wheel and private recovery socket until an independent client
has continued the same session after restart. Roll back the activation file
and wheel together. Preserve the socket's durable replay state throughout.

The exact SDK repository claims page queues with context, capabilities, inspection and continuation. Its durable audit may promote the shared handle. All mutation forms retain the publication queue. Reentrant provider invocations remain independent.

## Authenticated checkpoint and completion

For a selected session the installed bridge can lend its authorized Store
handle to the pinned Environment command. It serializes these forms with
publication and discovery, in that order, before taking session locks.
The lifecycle_lease export admits matching providers, selected sessions
and authenticated owners within the SDK frame limits. Reentrant calls,
entry and other mutations are outside this path.

The bridge supplies request-local arguments, streams and identity. The
installed Environment provider still performs checkpoint, completion,
claim release and durable replay. Changes to the provider or unsupported
forms retain isolated dispatch before execution. Once execution starts,
reconcile an ambiguous reply by its original request identity. Never
retry through a second writer. A lifecycle_lease counter records policy
execution only. Confirm the returned checkpoint and claim state separately.
