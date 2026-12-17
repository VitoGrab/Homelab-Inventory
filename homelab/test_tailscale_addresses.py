"""Conservative address-based Tailscale correlation tests."""
from datetime import datetime, timedelta, timezone
import json
import unittest
from unittest.mock import Mock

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
            interface("eth0"), interface(flags=["POINTOPOINT", "NOARP"])]), [])
        self.assertEqual(tr.local_tunnel_addresses([interface()]), sorted([V4, V6]))

    def test_ip_probe(self):
        client = object()
        run = Mock(return_value=(0, json.dumps([interface()])))
        self.assertEqual(tr.probe_addresses(client, run, 30), (sorted([V4, V6]), None))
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
            self.assertEqual(addresses, [])
            self.assertTrue(issue)


if __name__ == "__main__":
    unittest.main()
