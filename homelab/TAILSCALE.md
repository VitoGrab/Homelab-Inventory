# Tailscale inventory — Stage 6a

Collect the network view already available to the controller's running
Tailscale client. No extra credentials, API token, OAuth client, daemon
configuration changes, account switching, active network scanning or
additional Python packages are required.

From the tooling checkout:

```bash
.venv/bin/python homelab/collect-inventory.py --config /path/to/private/inventory-targets.yaml collect-tailscale
```

With a submodule at `tools/`, use `tools/.venv/bin/python` and
`tools/homelab/collect-inventory.py` instead. The standard config default
also works when a private config is already beside the collector.

The command is opt-in. No configuration change is needed for an existing
config unless `tailscale.enabled` is false. It defaults to the existing
`out_dir` plus `tailscale/`. The optional `tailscale` mapping can override
`out_dir`, `timeout` and `expected_magic_dns_suffix`; paths are relative
to the config file. The example disables the collector until enabled.

The result is a mode-0600 JSON snapshot named after the active MagicDNS
suffix, with the local node and peers visible to it. Stable Tailscale node
IDs, names, overlay addresses, OS, observed online/active status, available
tags, routes, exit-node status, and key expiry fields are allowlisted when
present. MagicDNS preferences and the observer's client version are recorded
when available. Missing fields are not inferred. An unknown DNS suffix is
not proof of administrative ownership; `share_recipient` describes a peer
visible due to outgoing sharing, not an incoming shared machine. Peers with
other DNS suffixes are identified as observations only. Do not equate this
network view with an authoritative list of all registered devices.

A failed command, disconnected client, invalid response or unexpected
configured DNS suffix preserves the previous snapshot. Different observed
suffixes produce separate snapshots. No raw status, user identities, node
keys, endpoints, authentication URLs or capability maps are saved. Reports
still contain private network metadata and must not be published publicly.
No registry mutations or automatic host merges occur in this stage.

The client JSON schema may change between Tailscale releases. Full ACLs,
DNS server configuration, all registered devices and peer client versions
may require the administrative API. Multiple tailnets require independent
authorized sources; do not switch the local controller's active profile
automatically.

Run offline tests:

```bash
.venv/bin/python -m unittest discover -s homelab -p 'test_tailscale_collection.py'
```

References:
- https://tailscale.com/docs/reference/tailscale-cli#status
- https://tailscale.com/docs/concepts/device-visibility
- https://github.com/tailscale/tailscale/blob/main/ipn/ipnstate/ipnstate.go
