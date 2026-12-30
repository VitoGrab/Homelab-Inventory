"""Regression tests for the shared-page adapter, using synthetic data only."""
import copy
import contextlib
import io
from pathlib import Path
import tempfile
from email.message import Message
import json
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

import wishlist_export as wishlist


URL = "https://www.thingstogetme.com/example-list"
STAMP = "2026-01-01T00:00:00Z"


def item(key, section, **fields):
    return {"key": key, "section": section, "name": f"Item {key}",
            "price": "", "url": "", "note": "", "quantity": 1,
            "priority": 0, "received": None, **fields}


def example_payload():
    items = [
        item("photo1", "p", name="Camera — żółty", quantity=2, priority=3,
             price="OK 300 PLN /szt.", url="https://example.test/shop?x=1&y=2",
             note="Full note\nwith another line", item_users=[{"email": "private@example.test"}],
             image="private-image", shipping={"private": True}),
        item("pc1", "c", name="Patch panel"),
        item("pc2", "corrected", name="Network switch"),
        item("gift", "other", name="Other category"),
        item("free", None, name="No category"),
        item("free-zero", 0),
        item("free-empty", ""),
        item("received", "p", received="2026-01-01"),
    ]
    missing_section = item("free-missing", None)
    del missing_section["section"]
    items.append(missing_section)
    sections = [
        {"key": key, "name": name,
         "items": [dict(it) for it in items if it.get("section") == key]}
        for key, name in (("p", "Photo"), ("c", "Computrs"),
                          ("corrected", "Computers"), ("other", "Other"), ("empty", "Empty"))
    ]
    return {"name": "Private list title", "visitor": {"key": "private"},
            "street": "Private address", "sections": sections, "items": items}


def html_for(payload, name="ttgmList"):
    return ('<!doctype html><html><script>window.other = {"items":[]};\n'
            'window.' + name + ' = ' + json.dumps(payload, ensure_ascii=False) +
            ';\nwindow.extra = true;</script></html>')


class WishlistTests(unittest.TestCase):
    def test_select_categories_and_allowlist_full_notes(self):
        data = wishlist.validate_list(wishlist.parse_html(html_for(example_payload())))
        photo = wishlist.build_report(data, ["Photo"], STAMP)
        self.assertEqual(photo["format"], wishlist.FORMAT)
        self.assertEqual(photo["exported_at"], STAMP)
        self.assertEqual(photo["matched_categories"], ["Photo"])
        self.assertEqual(photo["items"], [{
            "id": "photo1", "name": "Camera — żółty", "category": "Photo",
            "quantity": 2, "priority": 3, "price": "OK 300 PLN /szt.",
            "url": "https://example.test/shop?x=1&y=2", "note": "Full note\nwith another line",
        }])
        pc = wishlist.build_report(data, ["Computers", "Computrs"], STAMP)
        self.assertEqual({i["id"] for i in pc["items"]}, {"pc1", "pc2"})
        self.assertEqual(pc["filter_categories"], ["Computers", "Computrs"])
        self.assertNotIn("visitor", photo)
        self.assertNotIn("street", photo)

    def test_typo_alias_and_corrected_category(self):
        for old in (True, False):
            with self.subTest(old=old):
                p = example_payload()
                key = "corrected" if old else "c"
                p["sections"] = [s for s in p["sections"] if s["key"] != key]
                p["items"] = [i for i in p["items"] if i.get("section") != key]
                report = wishlist.build_report(wishlist.validate_list(p), ["Computers", "Computrs"])
                self.assertEqual(len(report["items"]), 1)

    def test_known_empty_vs_missing(self):
        data = wishlist.validate_list(example_payload())
        self.assertEqual(wishlist.build_report(data, ["Empty"])["items"], [])
        with self.assertRaisesRegex(ValueError, "No matching"):
            wishlist.build_report(data, ["Missing"])

    def test_incomplete_selected_section(self):
        p = example_payload()
        p["items"] = [i for i in p["items"] if i.get("section") != "p"]
        data = wishlist.validate_list(p)
        with self.assertRaisesRegex(ValueError, "disagree"):
            wishlist.build_report(data, ["Photo"])
        self.assertEqual(len(wishlist.build_report(data, ["Computers"])["items"]), 1)

    def test_duplicate_and_unknown_item_rejected(self):
        p = example_payload()
        p["items"].append(copy.deepcopy(p["items"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            wishlist.validate_list(p)
        p = example_payload()
        p["items"][0]["section"] = "unknown"
        with self.assertRaisesRegex(ValueError, "unknown section"):
            wishlist.validate_list(p)

    def test_invalid_page_and_duplicate_assignments(self):
        for html in ("<html>login required</html>", "<script>window.ttgmList = invalid;</script>",
                     html_for(example_payload()) + html_for(example_payload()),
                     "<script>window.ttgmList = {}; junk</script><script>window.ttgmList = {};</script>"):
            with self.subTest(html=html[:40]):
                with self.assertRaises(ValueError):
                    wishlist.parse_html(html)
        with self.assertRaisesRegex(ValueError, "missing"):
            wishlist.validate_list(wishlist.parse_html("<script>window.ttgmList = {};</script>"))

    def test_prefer_current_assignment_and_support_legacy(self):
        legacy = example_payload()
        legacy["items"] = []
        current = example_payload()
        self.assertEqual(wishlist.parse_html(html_for(current, name="list")), current)
        self.assertEqual(wishlist.parse_html(html_for(legacy, name="list") + html_for(current)), current)

    def test_source_links_are_not_executed(self):
        self.assertEqual(wishlist.source_slug(URL), "example-list")
        for bad in ("http://www.thingstogetme.com/list",
                    "https://www.thingstogetme.com.evil.test/list",
                    "https://user@www.thingstogetme.com/list",
                    "https://www.thingstogetme.com/list?x=1",
                    "https://www.thingstogetme.com/list/extra",
                    "https://www.thingstogetme.com:123/list"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                wishlist.source_slug(bad)
        p = example_payload()
        p["items"][0]["url"] = "javascript:alert(1)"
        with self.assertRaisesRegex(ValueError, "item link"):
            wishlist.build_report(wishlist.validate_list(p), ["Photo"])

    def test_fetch_bounded_and_read_only(self):
        opener = MagicMock()
        response = opener.open.return_value.__enter__.return_value
        response.geturl.return_value = URL
        headers = Message()
        headers["Content-Type"] = "text/html; charset=UTF-8"
        response.headers = headers
        response.read.return_value = html_for(example_payload()).encode()
        with patch.object(wishlist, "build_opener", return_value=opener):
            payload = wishlist.fetch_list(URL, 12)
        self.assertEqual(payload, example_payload())
        req = opener.open.call_args.args[0]
        self.assertEqual(req.get_method(), "GET")
        self.assertEqual(opener.open.call_args.kwargs["timeout"], 12)
        response.read.assert_called_once_with(wishlist.MAX_HTML_BYTES + 1)

    def test_fetch_failures_and_wrong_response(self):
        opener = MagicMock()
        with patch.object(wishlist, "build_opener", return_value=opener):
            for error in (URLError("test"), HTTPError(URL, 403, "Forbidden", {}, None)):
                opener.open.side_effect = error
                with self.assertRaisesRegex(ValueError, "request failed"):
                    wishlist.fetch_list(URL, 5)
            opener.open.side_effect = None
            response = opener.open.return_value.__enter__.return_value
            response.geturl.return_value = URL
            response.headers.get_content_type.return_value = "application/json"
            with self.assertRaisesRegex(ValueError, "not HTML"):
                wishlist.fetch_list(URL, 5)
            response.headers.get_content_type.return_value = "text/html"
            with patch.object(wishlist, "MAX_HTML_BYTES", 10):
                response.read.return_value = b"x" * 11
                with self.assertRaisesRegex(ValueError, "exceeded"):
                    wishlist.fetch_list(URL, 5)

    def test_redirect_to_another_list_or_site_rejected(self):
        handler = wishlist.ListRedirectHandler("example-list")
        for url in ("https://www.thingstogetme.com/other", "https://example.test/example-list"):
            with self.assertRaises(ValueError):
                handler.redirect_request(None, None, 302, "", {}, url)


    def test_diff_distinguishes_removed_received_and_moved(self):
        p = example_payload()
        old = wishlist.build_report(wishlist.validate_list(p), ["Photo"])
        old_item = old["items"][0]
        previous = {
            old_item["id"]: old_item,
            "gone": {"id": "gone", "category": "Photo", "name": "Gone"},
            "received": {"id": "received", "category": "Photo", "name": "Received"},
            "pc1": {"id": "pc1", "category": "Photo", "name": "Moved to computers"},
            "gift": {"id": "gift", "category": "Photo", "name": "Moved to untracked"},
            "free": {"id": "free", "category": "Photo", "name": "Moved to unclassified"},
        }
        # The existing wish was renamed/edited, but retains the stable ID.
        p["items"][0]["name"] = "Renamed camera"
        p["items"][0]["quantity"] = 1
        indexed = wishlist.validate_list(p)
        changes = wishlist.compare_previous(previous, wishlist.build_report(indexed, ["Photo"]), p, indexed)
        results = {item["id"]: (status, category) for status, item, category in changes}
        self.assertEqual(results, {
            "gone": ("MISSING", None),
            "received": ("RECEIVED", None),
            "pc1": ("STILL LISTED", "Computrs"),
            "gift": ("STILL LISTED", "Other"),
            "free": ("STILL LISTED", None),
        })
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            wishlist.print_changes("Photo", changes)
        self.assertIn("2 item(s) disappeared", out.getvalue())
        self.assertIn('RECEIVED: "Received"', out.getvalue())
        self.assertIn('STILL LISTED: "Moved to untracked"', out.getvalue())
        self.assertIn("-> (uncategorized)", out.getvalue())
        self.assertNotIn("Renamed camera", out.getvalue())

    def test_baseline_validation_and_first_run(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "old.json"
            self.assertIsNone(wishlist.read_previous(path))
            valid = wishlist.build_report(wishlist.validate_list(example_payload()), ["Photo"])
            path.write_text(json.dumps(valid), encoding="utf-8")
            prev = wishlist.read_previous(path)
            self.assertEqual(set(prev), {"photo1"})
            for bad in (
                {**valid, "source": "other"},
                {**valid, "items": [valid["items"][0], valid["items"][0]]},
                {**valid, "items": [{"id": "x", "name": "Missing category"}]},
            ):
                path.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "previous wishlist"):
                    wishlist.read_previous(path)


if __name__ == "__main__":
    unittest.main()
