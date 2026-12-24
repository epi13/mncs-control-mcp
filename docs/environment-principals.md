# Environment principal continuity

The default service identity still uses the operator UID and canonical state
directory. Clients on a shared service share that principal. RPC status
exposes principal_id and principal_scope.

To separate trusted Control instances using one Store, assign a stable
namespace in each operator-managed control.toml file.

```toml
[integration]
environment_principal_namespace = "worker-03"
```

Give each instance a private RPC socket directory and restrict access to its
intended callers. The namespace partitions instances. It cannot authenticate
individual clients of one shared service. Request labels never select it.

Keep the original instance available for migration. Read the receiver's
principal_id from status and issue the existing receiver-bound handoff from
the owner. Accept on the receiving instance. Renaming or removing a namespace
changes identity without transferring ownership.
