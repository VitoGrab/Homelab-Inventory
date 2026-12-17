# Tailscale inventory — Stage 6a

Collect the network views available to existing, authorized Tailscale clients.
Devices must be visible to at least one configured observer under that
client's access policy. Visibility is not proof of SSH reachability or
administrative ownership. Do not broaden network policies merely to make
inventory collection more comprehensive.

No Tailscale API token, OAuth client, daemon reconfiguration, account switching,
active scan or additional Python package is required.

## Configuration

The optional `tailscale` section in inventory-targets.yaml defaults to one local
observer. The command is opt-in. The output defaults to the existing
`out_dir` plus `tailscale/`. Paths are relative to the config file.

```yaml
tailscale:
  enabled: true
  timeout: 30
  sources:
    controller:
      transport: local
    nas:
      transport: ssh
      address: nas.example
      credentials: LINUX
    remote-container:
      transport: ssh
      address: docker.example
      credentials: LINUX
      container: tailscale
      expected_magic_dns_suffix: other.example
    local-container:
      transport: local
      container: tailscale
```

All names above are illustrative. Configure only observers you administer
or are authorized to query. Each source can be disabled with `enabled: false`;
SSH options are `address`, `credentials`, `port` (22) and `connect_timeout`
(5 seconds). A source may override the collection timeout and expected
MagicDNS suffix. An optional global suffix guard is inherited by sources.
SSH uses the same verified known_hosts and password credential prefixes as
the infrastructure collector, with the existing `--env` option. Local
sources never load SSH credentials. No sudo escalation is implemented.
Docker access must already be authorized, and the container must be running.
Commands are limited to `tailscale status --json` or
`docker exec <container> tailscale status --json`. Remote output is bounded.

From a parent checkout with the tools submodule:

```bash
tools/.venv/bin/python tools/homelab/collect-inventory.py --config config/homelab/inventory-targets.yaml --env config/homelab/.env collect-tailscale
```

For a standalone checkout, use `.venv/bin/python homelab/collect-inventory.py`
and your own config and env paths.

## Output and identity

Each observed MagicDNS suffix gets a separate mode-0600 JSON report
(`tailscale-observer-inventory-v2`). Within that namespace, devices are
deduplicated by stable node ID, never by hostname or IP. Conflicting available
stable tailnet IDs for the same suffix abort collection. Each node has a
`seen_by` list and per-source `observations`; observer-relative online/active
status, routes, exit node selection and conflicting values remain separate.
Consistent identity fields are also exposed at the device level. The source
metadata identifies the observer node, timestamp and client version when
available. Missing fields are not inferred. A shared node may be observed
in more than one namespace; no cross-tailnet identity merge is attempted.

Collection must succeed for all enabled observers before any snapshot is
written. A failed observer does not cause a previously complete union to be
replaced by a smaller one. Each report is atomically replaced individually;
publishing multiple reports is not a single filesystem transaction. A
successfully collected view may legitimately shrink with changes in visibility.
Old reports for unobserved namespaces are not deleted automatically.

No raw status, user identities, node keys, endpoints, authentication URLs
or capability maps are saved. Reports still contain private network metadata.
Do not publish them publicly. By default collection does not mutate the Device Registry.
Coverage is the union of configured observer views, not an authoritative list
of every registered device. Full policy files and DNS-server settings remain
out of scope. An administrative API is deferred unless a demonstrated need
justifies it.

## Stage 6b: explicit registry integration

Add `--registry` to collect-tailscale to persist normalized observations
in the existing SQLite registry metadata, after all reports are published.
No schema migration is necessary. A failed observer leaves the registry
unchanged. Report publication and SQLite persistence are separate operations;
a database failure may leave a newer report on disk.

Use these subcommands with collect-inventory.py:

```bash
collect-tailscale --registry
registry-tailscale-list
registry-tailscale-bind lab.example node-id target:host
registry-tailscale-bind lab.example node-id target:host --apply
registry-tailscale-unbind lab.example node-id --apply
```

The bind command requires an exact existing active logical device key or UUID.
An operator must independently verify the association. Rebinding requires
`--replace --apply`; the default is preview. Bindings store the logical
device UUID, not just its key. A retired, merged, archived or deleted device
is reported as such, never silently redirected or reactivated. Missing
observations are retained and labelled not-seen, not offline. No synthetic
MACs, new logical devices, LAN lifecycle updates or hostname/IP-based merges
are performed.

## Authenticated Linux correlation

After collecting Tailscale observations with `collect-tailscale --registry`,
normal `collect-linux` invocations automatically probe and link Tailscale identities:

```bash
collect-linux --host lab-pve:100
collect-linux --host lab-pve:100 --no-tailscale
```

The existing Linux collector verifies the SSH host key, checks the configured
host identity and, for guests, verifies MAC evidence. After successfully
validating the Linux report, it checks `command -v tailscale` and, if present,
probes `tailscale status --json` over the same
authenticated session and retains only the local Self.ID and tailnet
namespace. It can bind an already observed Tailscale identity to that logical
device UUID. No binding is made solely from DNS, ARP or hostname matches.

The authenticated SSH session also reads `ip -j address show`, even when
the native Self.ID was resolved. Global local overlay addresses on active
point-to-point, no-ARP interfaces named `tailscale0`, `tailscale1`, etc.
are considered within `100.64.0.0/10` and `fd7a:115c:a1e0::/48`.
Optional exact custom interface names can be added per target or guest:

```yaml
tailscale_interfaces: [ts-custom]
```

All addresses on each interface must match one currently visible node across
all stored namespaces, with consistent observer views and an observation no
older than one hour. Recheck under the registry lock before binding.
Divergent IPv4/IPv6, duplicate addresses, or stale data prevent binding for
that interface only; other interfaces are processed independently.
One address is sufficient when only one is present. If the native daemon is
stopped, skip the default tailscale0 address fallback but consider independent
numbered/custom tunnels. The same logical device UUID may be associated with
multiple distinct namespace/node ID pairs. Repeated evidence for the same
pair is deduplicated and direct Self.ID evidence takes priority.

The UUID binding records `verified_ssh_tunnel_addresses`, the actual local
interface name, addresses and matched observation timestamp rather than
claiming a Self.ID probe. This is weaker evidence than direct Self.ID and
requires a fresh `collect-tailscale --registry`. Userspace-only networking
cannot be detected by the interface probe. Each tailnet must already be
observed by a configured collector; no daemon socket discovery or account
switching is attempted.
Conflicting existing bindings or known MAC ownership block automatic linking;
a missing CLI is silently skipped; empty, failed, malformed or stopped client
status is nonfatal. Use `--no-tailscale` to disable both the probe and binding.
The explicit `--tailscale` option remains supported for compatibility.
This does not automatically run tailnet discovery or persist peer lists.
The HAOS-specific collector is not included in this probe. Manual unbinding
suppresses future automatic binding until the operator explicitly binds again.
For a containerized client that represents the host itself (not an unrelated
sidecar or application identity), set the exact running container name in the
corresponding target or guest configuration:

```yaml
targets:
  nas01:
    # Existing SSH settings omitted.
    tailscale_container: tailscale
```

When no identity is resolved, or an additional tunnel remains unresolved,
this permits `docker exec <container> tailscale status --json` as a
fallback. A direct Docker Self.ID takes precedence for the same node and
independent interface matches are retained. If the target already uses `escalation: sudo`, the
same configured sudo credential is reused, through stdin, not the command
line. No automatic container discovery, new privileges or container startup
is performed. Failed Docker probes are nonfatal. The binding evidence records
the configured container name; the operator is responsible for confirming
that its Tailscale identity represents the logical host. The setting is
independent of the optional Docker observers in `tailscale.sources`.


## Tests

```bash
.venv/bin/python -m unittest discover -s homelab -p 'test_tailscale*.py'
```

References:
- https://tailscale.com/docs/reference/tailscale-cli#status
- https://tailscale.com/docs/concepts/device-visibility
- https://tailscale.com/docs/features/containers/docker/how-to/connect-docker-container
- https://github.com/tailscale/tailscale/blob/main/ipn/ipnstate/ipnstate.go
