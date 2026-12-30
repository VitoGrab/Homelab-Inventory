"""Unit tests for configuration, collection and safe publication."""
import importlib.util
import contextlib
import io
import json
from pathlib import Path
import subprocess
import shlex
import tempfile
import unittest
from unittest.mock import MagicMock, patch

SPEC = importlib.util.spec_from_file_location(
    "kept_export", Path(__file__).with_name("kept-export.py")
)
exporter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(exporter)


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cfg = self.root / "config.yaml"
        self.cfg.write_text(
            "connection: {container: db, database: kept, username: reader}\n"
            "profiles:\n"
            "  legacy: {fields: {container_volume: volume}, include_notes: true}\n"
            "exports:\n"
            "  - {tag: Photography, output: photo.json, profile: legacy, format: kept-photography-v3}\n"
            "  - {tag: Hardware, output: hardware.json}\n",
            encoding="utf-8",
        )

    def response(self, args, **kwargs):
        options = dict(a[6:].split("=", 1) for a in args if a.startswith("--set="))
        report = {"format": options["format"], "filter_tag": options["tag"],
                  "exported_at": "2026-01-01T00:00:00Z", "items": []}
        return subprocess.CompletedProcess(args, 0, json.dumps(report), "")

    def test_multiple_exports_and_profiles(self):
        with patch.object(exporter.subprocess, "run", side_effect=self.response) as mock:
            self.assertEqual(exporter.run(self.cfg), 0)
        self.assertEqual(mock.call_count, 2)
        self.assertIn('--set=fields={"container_volume": "volume"}', mock.call_args_list[0].args[0])
        self.assertIn("--set=include_notes=true", mock.call_args_list[0].args[0])
        self.assertIn("--set=include_notes=false", mock.call_args_list[1].args[0])
        self.assertEqual(json.loads((self.root / "photo.json").read_text())["format"], "kept-photography-v3")
        self.assertEqual(json.loads((self.root / "hardware.json").read_text())["filter_tag"], "Hardware")

    def test_failed_collection_preserves_existing_report(self):
        path = self.root / "photo.json"
        path.write_text("previous")
        with patch.object(exporter.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")):
            self.assertEqual(exporter.run(self.cfg, "Photography"), 1)
        self.assertEqual(path.read_text(), "previous")
        self.assertFalse((self.root / "hardware.json").exists())

    def test_bad_json_preserves_report(self):
        path = self.root / "photo.json"
        path.write_text("previous")
        with patch.object(exporter.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "not json", "")):
            self.assertEqual(exporter.run(self.cfg, "Photography"), 1)
        self.assertEqual(path.read_text(), "previous")

    def test_partial_failure_does_not_stop_other_exports(self):
        def respond(args, **kwargs):
            if "--set=tag=Photography" in args:
                raise subprocess.CalledProcessError(1, args, stderr="test error")
            return self.response(args, **kwargs)
        with patch.object(exporter.subprocess, "run", side_effect=respond):
            self.assertEqual(exporter.run(self.cfg), 1)
        self.assertTrue((self.root / "hardware.json").exists())

    def test_duplicate_destination_rejected(self):
        self.cfg.write_text(self.cfg.read_text().replace("hardware.json", "photo.json"))
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            exporter.load_config(self.cfg)

    def test_unknown_profile_rejected(self):
        self.cfg.write_text(self.cfg.read_text().replace("profile: legacy", "profile: unknown"))
        with self.assertRaisesRegex(ValueError, "Unknown profile"):
            exporter.load_config(self.cfg)

    def test_duplicate_yaml_key_rejected(self):
        self.cfg.write_text(self.cfg.read_text() + "exports: []\n")
        with self.assertRaisesRegex(ValueError, "duplicate YAML"):
            exporter.load_config(self.cfg)

    def test_tag_is_passed_as_literal_variable(self):
        conn, jobs = exporter.load_config(self.cfg)
        jobs[0]["tag"] = "O'Reilly; DROP TABLE things; --"
        with patch.object(exporter.subprocess, "run", side_effect=self.response) as mock:
            exporter.collect(conn, jobs[0], exporter.SQL.read_text())
        self.assertIn("--set=tag=" + jobs[0]["tag"], mock.call_args.args[0])
        self.assertNotIn(jobs[0]["tag"], mock.call_args.kwargs["input"])


    def test_default_config_is_relative_to_script(self):
        with patch.object(exporter, "run", return_value=0) as run:
            with patch("sys.argv", ["kept-export.py"]):
                self.assertEqual(exporter.main(), 0)
        run.assert_called_once_with(exporter.BASE / "kept-targets.yaml", None)

    def test_config_override(self):
        with patch.object(exporter, "run", return_value=0) as run:
            with patch("sys.argv", ["kept-export.py", "--config", str(self.cfg)]):
                self.assertEqual(exporter.main(), 0)
        run.assert_called_once_with(self.cfg, None)

    def test_localhost_bypasses_ssh(self):
        for address in ("localhost", "127.0.0.1", "::1"):
            with self.subTest(address=address):
                conn, jobs = exporter.load_config(self.cfg)
                conn["server"]["address"] = address
                with patch.object(exporter.subprocess, "run", side_effect=self.response):
                    with patch.object(exporter, "run_remote") as remote:
                        exporter.collect(conn, jobs[0], exporter.SQL.read_text())
                remote.assert_not_called()

    def test_remote_dispatch_and_local_publication(self):
        self.cfg.write_text("server: {address: inventory, credentials: LINUX, env_file: ../shared.env}\n" + self.cfg.read_text())
        def remote(server, args, sql, timeout):
            self.assertEqual(server["address"], "inventory")
            self.assertEqual(server["env_file"], (self.root / "../shared.env").resolve())
            return self.response(args)
        with patch.object(exporter, "run_remote", side_effect=remote) as mock:
            with patch.object(exporter.subprocess, "run") as local:
                self.assertEqual(exporter.run(self.cfg, "Photography"), 0)
        mock.assert_called_once()
        local.assert_not_called()
        self.assertTrue((self.root / "photo.json").exists())

    def test_remote_command_quoted_and_sql_streamed(self):
        conn, jobs = exporter.load_config(self.cfg)
        server = conn["server"]
        server["address"] = "inventory"
        args = ["docker", "exec", "-i", "db", "psql", "--set=tag=O'Reilly; echo bad"]
        sql = "SELECT 1;"
        client = MagicMock()
        channel = client.get_transport.return_value.open_session.return_value
        channel.recv_ready.return_value = False
        channel.recv_stderr_ready.return_value = False
        channel.exit_status_ready.return_value = True
        channel.recv_exit_status.return_value = 0
        with patch.object(exporter.paramiko, "SSHClient", return_value=client):
            with patch.object(exporter, "read_secrets", return_value={"LINUX_USERNAME": "root", "LINUX_PASSWORD": "test"}):
                exporter.run_remote(server, args, sql, 120)
        self.assertEqual(shlex.split(channel.exec_command.call_args.args[0]), args)
        channel.sendall.assert_called_once_with(sql.encode("utf-8"))
        channel.shutdown_write.assert_called_once()
        client.load_system_host_keys.assert_called_once()
        self.assertIsInstance(client.set_missing_host_key_policy.call_args.args[0], exporter.paramiko.RejectPolicy)
        channel.close.assert_called_once()
        client.close.assert_called_once()

    def test_remote_failure_preserves_report(self):
        self.cfg.write_text("server: {address: inventory}\n" + self.cfg.read_text())
        path = self.root / "photo.json"
        path.write_text("previous")
        with patch.object(exporter, "run_remote", side_effect=exporter.paramiko.SSHException("test failure")):
            self.assertEqual(exporter.run(self.cfg, "Photography"), 1)
        self.assertEqual(path.read_text(), "previous")


    def add_wishlist(self):
        self.cfg.write_text(self.cfg.read_text() + (
            "wishlist:\n"
            "  url: https://www.thingstogetme.com/example-list\n"
            "  exports:\n"
            "    - {categories: [Photo], output: photo-wishlist.json}\n"
            "    - {categories: [Computers, Computrs], output: pc-wishlist.json}\n"
        ), encoding="utf-8")

    def test_combined_run_fetches_wishlist_once(self):
        from test_wishlist_export import example_payload
        self.add_wishlist()
        with patch.object(exporter.subprocess, "run", side_effect=self.response) as kept:
            with patch.object(exporter.wishlist_export, "fetch_list", return_value=example_payload()) as fetch:
                self.assertEqual(exporter.run(self.cfg), 0)
        self.assertEqual(kept.call_count, 2)
        fetch.assert_called_once_with("https://www.thingstogetme.com/example-list", 30)
        photo = json.loads((self.root / "photo-wishlist.json").read_text())
        pc = json.loads((self.root / "pc-wishlist.json").read_text())
        self.assertEqual(len(photo["items"]), 1)
        self.assertEqual(len(pc["items"]), 2)
        self.assertEqual(photo["exported_at"], pc["exported_at"])
        self.assertEqual((self.root / "photo-wishlist.json").stat().st_mode & 0o777, 0o600)
        self.assertTrue((self.root / "photo.json").exists())

    def test_wishlist_only_skips_kept(self):
        from test_wishlist_export import example_payload
        self.add_wishlist()
        with patch.object(exporter.subprocess, "run") as kept:
            with patch.object(exporter.wishlist_export, "fetch_list", return_value=example_payload()):
                self.assertEqual(exporter.run(self.cfg, wishlist_only=True), 0)
        kept.assert_not_called()
        self.assertFalse((self.root / "photo.json").exists())
        self.assertTrue((self.root / "pc-wishlist.json").exists())

    def test_kept_only_and_tag_do_not_fetch_wishlist(self):
        self.add_wishlist()
        with patch.object(exporter.subprocess, "run", side_effect=self.response):
            with patch.object(exporter.wishlist_export, "fetch_list") as fetch:
                self.assertEqual(exporter.run(self.cfg, kept_only=True), 0)
                self.assertEqual(exporter.run(self.cfg, "Photography"), 0)
        fetch.assert_not_called()

    def test_wishlist_failure_preserves_previous_and_kept_succeeds(self):
        self.add_wishlist()
        previous = self.root / "photo-wishlist.json"
        previous.write_text("previous")
        with patch.object(exporter.subprocess, "run", side_effect=self.response):
            with patch.object(exporter.wishlist_export, "fetch_list", side_effect=ValueError("test")):
                self.assertEqual(exporter.run(self.cfg), 1)
        self.assertEqual(previous.read_text(), "previous")
        self.assertFalse((self.root / "pc-wishlist.json").exists())
        self.assertTrue((self.root / "photo.json").exists())

    def test_kept_failure_does_not_stop_wishlist(self):
        from test_wishlist_export import example_payload
        self.add_wishlist()
        with patch.object(exporter.subprocess, "run", side_effect=subprocess.TimeoutExpired([], 1)):
            with patch.object(exporter.wishlist_export, "fetch_list", return_value=example_payload()):
                self.assertEqual(exporter.run(self.cfg), 1)
        self.assertTrue((self.root / "photo-wishlist.json").exists())
        self.assertTrue((self.root / "pc-wishlist.json").exists())

    def test_missing_category_preserves_previous_and_other_category_succeeds(self):
        from test_wishlist_export import example_payload
        self.add_wishlist()
        self.cfg.write_text(self.cfg.read_text().replace("categories: [Photo]", "categories: [Missing]"))
        previous = self.root / "photo-wishlist.json"
        previous.write_text("previous")
        with patch.object(exporter.wishlist_export, "fetch_list", return_value=example_payload()):
            self.assertEqual(exporter.run(self.cfg, wishlist_only=True), 1)
        self.assertEqual(previous.read_text(), "previous")
        self.assertTrue((self.root / "pc-wishlist.json").exists())

    def test_wishlist_config_cross_source_collision_and_duplicates(self):
        self.add_wishlist()
        cfg = self.cfg.read_text()
        for bad in (
            cfg.replace("photo-wishlist.json", "photo.json"),
            cfg.replace("[Computers, Computrs]", "[Photo]"),
            cfg.replace("pc-wishlist.json", "photo-wishlist.json"),
            cfg.replace("https://www.thingstogetme.com/example-list", "http://example.test/list"),
        ):
            self.cfg.write_text(bad)
            with self.assertRaises(ValueError):
                exporter.load_config(self.cfg, include_wishlist=True)

    def test_wishlist_only_without_config_is_configuration_error(self):
        with self.assertRaisesRegex(ValueError, "No wishlist configured"):
            exporter.run(self.cfg, wishlist_only=True)

    def test_cli_wishlist_only(self):
        with patch.object(exporter, "run", return_value=0) as run:
            with patch("sys.argv", ["kept-export.py", "--config", str(self.cfg), "--wishlist-only"]):
                self.assertEqual(exporter.main(), 0)
        run.assert_called_once_with(self.cfg, None, wishlist_only=True, kept_only=False)


    def test_removed_item_reported_once_and_snapshot_refreshed(self):
        from test_wishlist_export import example_payload

        self.add_wishlist()
        payload = example_payload()
        with patch.object(exporter.wishlist_export, "fetch_list", return_value=payload):
            first = io.StringIO()
            with contextlib.redirect_stdout(first):
                self.assertEqual(exporter.run(self.cfg, wishlist_only=True), 0)
        self.assertIn("No previous snapshot", first.getvalue())
        payload["items"] = [i for i in payload["items"] if i["key"] != "photo1"]
        photo_section = next(s for s in payload["sections"] if s["key"] == "p")
        photo_section["items"] = [i for i in photo_section["items"] if i["key"] != "photo1"]
        with patch.object(exporter.wishlist_export, "fetch_list", return_value=payload):
            second = io.StringIO()
            with contextlib.redirect_stdout(second):
                self.assertEqual(exporter.run(self.cfg, wishlist_only=True), 0)
            third = io.StringIO()
            with contextlib.redirect_stdout(third):
                self.assertEqual(exporter.run(self.cfg, wishlist_only=True), 0)
        self.assertIn("CHECK IN KEPT", second.getvalue())
        self.assertIn('MISSING: "Camera — żółty"', second.getvalue())
        self.assertIn('id: "photo1"; quantity: 2', second.getvalue())
        self.assertNotIn("CHECK IN KEPT", third.getvalue())
        self.assertIn("No items removed or received", third.getvalue())
        self.assertEqual(json.loads((self.root / "photo-wishlist.json").read_text())["items"], [])

    def test_invalid_baseline_is_not_overwritten(self):
        from test_wishlist_export import example_payload

        self.add_wishlist()
        old = self.root / "photo-wishlist.json"
        old.write_text("invalid")
        with patch.object(exporter.wishlist_export, "fetch_list", return_value=example_payload()):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(exporter.run(self.cfg, wishlist_only=True), 1)
        self.assertEqual(old.read_text(), "invalid")
        self.assertIn("Invalid previous wishlist snapshot", err.getvalue())
        self.assertTrue((self.root / "pc-wishlist.json").exists())


if __name__ == "__main__":
    unittest.main()
