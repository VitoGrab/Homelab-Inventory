"""Network readiness observes fixed endpoints without authenticated OS access."""
import errno
import socket
import unittest
from unittest.mock import Mock, patch

import host_wait as hw


class WaitTests(unittest.TestCase):
    def test_network_observations_and_offline_evidence(self):
        initial = hw.Observation("reply", "open")
        self.assertTrue(initial.reachable)
        self.assertTrue(hw.Observation("silent", "silent").offline_after(initial))
        for bad in (hw.Observation("reply", "silent"), hw.Observation("silent", "open"),
                    hw.Observation("silent", "refused"), hw.Observation("error", "silent"),
                    hw.Observation("unresolved", "unresolved"), hw.Observation("unavailable", "silent"),
                    hw.Observation("silent", "unavailable")):
            with self.subTest(bad=bad):
                self.assertFalse(bad.offline_after(initial))
        # TCP-only fallback when ping is not installed; never claim physical power.
        tcp_only = hw.Observation("unavailable", "open")
        self.assertTrue(hw.Observation("unavailable", "silent").offline_after(tcp_only))
        self.assertFalse(hw.Observation("silent", "refused").reachable)

    def test_dual_stack_inactive_route_does_not_mask_silence_on_prior_working_route(self):
        ipv4 = (socket.AF_INET, "192.0.2.10", 0)
        ipv6 = (socket.AF_INET6, "2001:db8::10", 0)
        initial = hw.Observation("reply", "open", ((ipv4, "reply", "open"), (ipv6, "error", "error")))
        silent = hw.Observation("error", "error", ((ipv4, "silent", "silent"), (ipv6, "error", "error")))
        self.assertTrue(silent.offline_after(initial))
        broken_route = hw.Observation("error", "error", ((ipv4, "error", "error"), (ipv6, "error", "error")))
        self.assertFalse(broken_route.offline_after(initial))
        other_route = hw.Observation("reply", "open", ((ipv4, "silent", "silent"), (ipv6, "reply", "open")))
        self.assertFalse(other_route.offline_after(initial))

    def test_endpoint_pinned_and_dns_failure_not_silence(self):
        probe = hw.NetworkProbe({"address": "test.example", "transport": "winrm", "port": 5986})
        endpoints = [(socket.AF_INET, "192.0.2.10", 0)]
        with patch.object(hw, "resolve", side_effect=[[], endpoints]) as resolve, patch.object(
                hw, "ping_one", return_value="reply"), patch.object(
                hw, "tcp_one", return_value="silent") as tcp:
            self.assertEqual(probe.sample(5), hw.Observation("unresolved", "unresolved"))
            self.assertTrue(probe.sample(5).reachable)
            self.assertTrue(probe.sample(5).reachable)
            self.assertEqual(resolve.call_count, 2)
            self.assertEqual(tcp.call_args.args[1], 5986)

    def test_tcp_refusal_distinguished_from_silence_and_route_error(self):
        endpoint = (socket.AF_INET, "192.0.2.10", 0)
        with patch.object(hw.socket, "socket") as sock:
            conn = sock.return_value.__enter__.return_value
            for code, result in [(0, "open"), (errno.ECONNREFUSED, "refused"),
                                 (errno.ETIMEDOUT, "silent"), (errno.ENETUNREACH, "error")]:
                conn.connect_ex.return_value = code
                self.assertEqual(hw.tcp_one(endpoint, 5986, 1), result)

    def test_ping_unavailable_and_errors_are_distinct(self):
        endpoint = (socket.AF_INET, "192.0.2.10", 0)
        with patch.object(hw.shutil, "which", return_value=None):
            self.assertEqual(hw.ping_one(endpoint, 1), "unavailable")
        with patch.object(hw.shutil, "which", return_value="/usr/bin/ping"), patch.object(hw.subprocess, "run") as run:
            for rc, result in ((0, "reply"), (1, "silent"), (2, "error")):
                run.return_value.returncode = rc
                self.assertEqual(hw.ping_one(endpoint, 1.5), result)

    def test_poll_streak_reset_and_deadline(self):
        class Clock:
            now = 0.0
            def monotonic(self):
                return self.now
            def sleep(self, seconds):
                self.now += seconds
        clock = Clock()
        probe = Mock(side_effect=[True, False, True, True, True])
        with patch.object(hw.time, "monotonic", clock.monotonic), patch.object(hw.time, "sleep", clock.sleep):
            self.assertTrue(hw.poll(probe, bool, 20, "test", consecutive=3, interval=1))
            self.assertEqual(probe.call_count, 5)
            clock.now = 0
            probe = Mock(return_value=False)
            self.assertFalse(hw.poll(probe, bool, 3, "test", interval=1))
            self.assertEqual(probe.call_count, 3)

    def test_timeout_validation(self):
        for value in (0, 601, True, float("nan"), "30"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                hw.timeout_value(value, 180)
        self.assertEqual(hw.timeout_value(None, 180), 180)
        self.assertEqual(hw.timeout_value(30, 180), 30)


if __name__ == "__main__":
    unittest.main()
