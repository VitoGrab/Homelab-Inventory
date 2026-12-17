"""Conservative address-based Tailscale correlation tests."""
from datetime import datetime, timedelta, timezone
import json
import unittest
from unittest.mock import Mock, patch

import tailscale_registry as tr

V4 = "100.72.10.11"
V6 = "fd7a:115c:a1e0::1234"
OTHER = "100.72.10.12"


def interface(name="tailscale0", flags=None):
    return {"ifname": name, "link_type": "none",
            "flags": flags if flags is not None else ["UP", "POINTOPOINT", "NOARP"],
            "addr_info": [{"family": "inet", "local": V4, "scope": "global"},
                          {"family": "inet6", "local": V6, "scope": "global"},
                          {"family": "inet6", "local": "fe80::1", "scope": "link"}]}


def node(stamp, addresses, visible=True):
    return {"last_seen": stamp, "visible_in_last_collection": visible,
            "observation": {"addresses": addresses,
                            "observations": {"observer": {"addresses": addresses}}}}


class AddressTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.stamp = self.now.isoformat()
        self.reg = {"devices": {"target:nas": {"id": "uuid-nas", "kind": "target"}},
                    "interfaces": {},
                    "tailscale": {"lab.example": {"nodes": {
                        "node-one": node(self.stamp, [V4, V6]),
                        "node-two": node(self.stamp, [OTHER])}}}}
        self.arc = {"devices": {}}

    def match(self, addresses):
        return tr.match_addresses(self.reg, addresses, self.now)

    def test_only_active_standard_tunnel(self):
        self.assertEqual(tr.local_tunnel_addresses([
            interface("eth0"), interface(flags=["POINTOPOINT", "NOARP"])]), {})
        self.assertEqual(tr.local_tunnel_addresses([interface()]), {"tailscale0": sorted([V4, V6])})

    def test_ip_probe(self):
        client = object()
        run = Mock(return_value=(0, json.dumps([interface()])))
        self.assertEqual(tr.probe_addresses(client, run, 30), ({"tailscale0": sorted([V4, V6])}, None))
        run.assert_called_once_with(client, "ip -j address show", 10,
                                    max_output=2 * 1024 * 1024)

    def test_dual_stack_unique_and_evidence(self):
        identity, issue = self.match([V4, V6])
        self.assertIsNone(issue)
        self.assertEqual(identity["id"], "node-one")
        self.assertEqual(tr.bind_verified(self.reg, self.arc, identity,
                                         {"key": "target:nas"}, set())[0], "LINKED")
        binding = self.reg["tailscale"]["lab.example"]["nodes"]["node-one"]["binding"]
        self.assertEqual(binding["method"], "verified_ssh_tunnel_addresses")
        self.assertNotIn("remote_self_id", binding["evidence"])
        self.assertEqual(binding["evidence"]["local_addresses"], sorted([V4, V6]))

    def test_single_address_allowed(self):
        self.assertEqual(self.match([V4])[0]["id"], "node-one")

    def test_conflicting_addresses(self):
        self.assertIsNone(self.match([V4, OTHER])[0])
        self.assertIsNone(self.match([V4, "fd7a:115c:a1e0::9999"])[0])

    def test_duplicate_across_tailnets(self):
        self.reg["tailscale"]["other.example"] = {"nodes": {
            "node-three": node(self.stamp, [V4])}}
        self.assertIsNone(self.match([V4, V6])[0])

    def test_stale_and_not_seen(self):
        n = self.reg["tailscale"]["lab.example"]["nodes"]["node-one"]
        n["last_seen"] = (self.now - timedelta(hours=2)).isoformat()
        self.assertIsNone(self.match([V4])[0])
        n["last_seen"] = self.stamp
        n["visible_in_last_collection"] = False
        self.assertIsNone(self.match([V4])[0])

    def test_observer_disagreement(self):
        obs = self.reg["tailscale"]["lab.example"]["nodes"]["node-one"]["observation"]
        obs["observations"]["other"] = {"addresses": [V4, "fd7a:115c:a1e0::9999"]}
        self.assertIsNone(self.match([V4])[0])

    def test_conflicting_existing_binding(self):
        self.reg["devices"]["target:other"] = {"id": "uuid-other", "kind": "target"}
        tr.bind(self.reg, self.arc, "lab.example", "node-one", "target:other")
        identity, _ = self.match([V4, V6])
        self.assertEqual(tr.bind_verified(self.reg, self.arc, identity,
                                         {"key": "target:nas"}, set())[0], "CONFLICT")

    def test_failed_probe_nonfatal(self):
        for result in ((1, ""), (0, "invalid"), (0, "{}")):
            addresses, issue = tr.probe_addresses(object(), Mock(return_value=result), 30)
            self.assertEqual(addresses, {})
            self.assertTrue(issue)


    def test_numbered_and_configured_tunnels(self):
        second = interface("tailscale1")
        second["addr_info"] = [{"family": "inet", "local": OTHER, "scope": "global"}]
        custom = interface("ts-custom")
        rows = [interface(), second, custom, interface("tailscale-test"), interface("eth0")]
        self.assertEqual(tr.local_tunnel_addresses(rows), {
            "tailscale0": sorted([V4, V6]), "tailscale1": [OTHER]})
        self.assertEqual(tr.local_tunnel_addresses(rows, ["ts-custom"]), {
            "tailscale0": sorted([V4, V6]), "tailscale1": [OTHER],
            "ts-custom": sorted([V4, V6])})

    def test_bad_custom_names_rejected_without_command(self):
        for value in ("custom", ["bad name"], ["too-long-interface-name"], [42]):
            run = Mock()
            result, issue = tr.probe_addresses(object(), run, 30, value)
            self.assertEqual(result, {})
            self.assertTrue(issue)
            run.assert_not_called()

    def test_independent_tailnets_bound_to_same_device(self):
        self.reg["tailscale"]["other.example"] = {"nodes": {
            "node-three": self.reg["tailscale"]["lab.example"]["nodes"].pop("node-two")}}
        identities, issues = tr.resolve_host_identities(
            self.reg, [], {"tailscale0": [V4, V6], "tailscale1": [OTHER]}, self.now)
        self.assertFalse(issues)
        self.assertEqual(len(identities), 2)
        for identity in identities:
            self.assertEqual(tr.bind_verified(self.reg, self.arc, identity,
                                             {"key": "target:nas"}, set())[0], "LINKED")
        for suffix, node_id, iface in (("lab.example", "node-one", "tailscale0"),
                                       ("other.example", "node-three", "tailscale1")):
            binding = self.reg["tailscale"][suffix]["nodes"][node_id]["binding"]
            self.assertEqual(binding["device_uuid"], "uuid-nas")
            self.assertEqual(binding["evidence"]["local_interface"], iface)

    def test_native_identity_priority_and_additional_tunnel(self):
        native = {"suffix": "lab.example", "id": "node-one", "stable_id": None}
        identities, issues = tr.resolve_host_identities(
            self.reg, [native], {"tailscale0": [V4, V6], "tailscale1": [OTHER]}, self.now)
        self.assertFalse(issues)
        self.assertEqual(len(identities), 2)
        self.assertEqual(identities[0], native)
        self.assertEqual(identities[1]["local_interface"], "tailscale1")

    def test_unresolved_tunnel_does_not_block_independent_match(self):
        identities, issues = tr.resolve_host_identities(
            self.reg, [], {"tailscale0": [V4, OTHER], "tailscale1": [OTHER]}, self.now)
        self.assertEqual([i["id"] for i in identities], ["node-two"])
        self.assertEqual(issues[0][0], "tailscale0")

    def test_probe_still_reads_tunnels_after_native_success(self):
        native = {"suffix": "lab.example", "id": "node-one", "stable_id": None}
        tunnels = {"tailscale0": [V4, V6], "tailscale1": [OTHER]}
        with patch.object(tr, "probe_self", return_value=(native, None)) as self_probe, \
                patch.object(tr, "probe_addresses", return_value=(tunnels, None)) as addr_probe:
            direct, result, issues = tr.probe_host(
                object(), Mock(), 30, self.reg, {"tailscale_interfaces": ["custom"]})
        self.assertEqual(direct, [native])
        self.assertEqual(result, tunnels)
        self.assertFalse(issues)
        self_probe.assert_called_once()
        addr_probe.assert_called_once()
        self.assertEqual(addr_probe.call_args.args[-1], ["custom"])

    def test_stopped_native_does_not_suppress_additional_tunnels(self):
        with patch.object(tr, "probe_self", return_value=(None, "client not running")), \
                patch.object(tr, "probe_addresses", return_value=(
                    {"tailscale0": [V4], "tailscale1": [OTHER]}, None)):
            direct, tunnels, issues = tr.probe_host(object(), Mock(), 30, self.reg, {})
        self.assertEqual(direct, [])
        self.assertEqual(tunnels, {"tailscale1": [OTHER]})
        self.assertEqual(issues, [("native", "client not running")])

    def test_docker_fallback_keeps_independent_tunnel_evidence(self):
        docker = {"suffix": "lab.example", "id": "node-one", "container": "ts"}
        tunnels = {"tailscale1": [OTHER]}
        with patch.object(tr, "probe_self", side_effect=[(None, None), (docker, None)]) as probe, \
                patch.object(tr, "probe_addresses", return_value=(tunnels, None)), \
                patch.object(tr, "resolve_host_identities", return_value=([], [("tailscale1", "stale")])):
            direct, observed, issues = tr.probe_host(
                object(), Mock(), 30, self.reg, {"tailscale_container": "ts"}, "secret")
        self.assertEqual(direct, [docker])
        self.assertEqual(observed, tunnels)
        self.assertFalse(issues)
        self.assertEqual(probe.call_args.kwargs, {"container": "ts", "sudo_password": "secret"})


if __name__ == "__main__":
    unittest.main()
