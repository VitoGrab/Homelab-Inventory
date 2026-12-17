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
Do not publish them publicly. No Device Registry mutations occur in this stage.
Coverage is the union of configured observer views, not an authoritative list
of every registered device. Full policy files and DNS-server settings remain
out of scope. An administrative API is deferred unless a demonstrated need
justifies it.

## Tests

```bash
.venv/bin/python -m unittest discover -s homelab -p 'test_tailscale_collection.py'
```

References:
- https://tailscale.com/docs/reference/tailscale-cli#status
- https://tailscale.com/docs/concepts/device-visibility
- https://tailscale.com/docs/features/containers/docker/how-to/connect-docker-container
- https://github.com/tailscale/tailscale/blob/main/ipn/ipnstate/ipnstate.go
