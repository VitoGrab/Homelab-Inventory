"""Read-only Things To Get Me wishlist snapshots.

The public share page currently embeds its list as JSON in an inline script.
Only parse the data assignment; never execute page JavaScript or follow item
links. This adapter is intentionally independent of Kept/SSH.
"""
from datetime import datetime, timezone
from html.parser import HTMLParser
import json
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


FORMAT = "ttgm-wishlist-v1"
HOSTS = {"www.thingstogetme.com", "thingstogetme.com"}
MAX_HTML_BYTES = 16 * 1024 * 1024


def source_slug(url):
    """Validate a direct HTTPS share URL and return its list identifier."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except (TypeError, ValueError):
        raise ValueError("Invalid Things To Get Me share URL") from None
    if (parts.scheme != "https" or parts.hostname not in HOSTS
            or port not in (None, 443) or parts.username is not None
            or parts.password is not None or parts.query or parts.fragment
            or not re.fullmatch(r"/[A-Za-z0-9][A-Za-z0-9_-]*/?", parts.path)):
        raise ValueError("Wishlist URL must be a direct HTTPS Things To Get Me share link")
    return parts.path.strip("/")


class ListRedirectHandler(HTTPRedirectHandler):
    """Permit canonical host redirects, not a different list or other site."""

    def __init__(self, slug):
        self.slug = slug

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if source_slug(newurl) != self.slug:
            raise ValueError("Wishlist redirected to a different list")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class InlineScripts(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.scripts = []
        self._data = None

    def handle_starttag(self, tag, attrs):
        if tag == "script" and not any(k == "src" for k, _ in attrs):
            self._data = []

    def handle_data(self, data):
        if self._data is not None:
            self._data.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self._data is not None:
            self.scripts.append("".join(self._data))
            self._data = None


def parse_html(html):
    """Extract the embedded JSON list, preferring the current assignment."""
    parser = InlineScripts()
    parser.feed(html)
    parser.close()
    for name in ("ttgmList", "list"):
        pattern = re.compile(r"^\s*window\." + name + r"\s*=\s*", re.MULTILINE)
        matches = [(script, match) for script in parser.scripts
                   for match in pattern.finditer(script)]
        if not matches:
            continue
        if len(matches) != 1:
            raise ValueError("Ambiguous embedded wishlist data")
        script, match = matches[0]
        try:
            payload, end = json.JSONDecoder().raw_decode(script, match.end())
        except (ValueError, RecursionError):
            raise ValueError("Invalid embedded wishlist JSON") from None
        rest = script[end:].lstrip()
        if rest and not rest.startswith(";"):
            raise ValueError("Unexpected embedded wishlist assignment")
        if not isinstance(payload, dict):
            raise ValueError("Embedded wishlist data must be an object")
        return payload
    raise ValueError("Wishlist data missing (page unavailable or provider format changed)")


def fetch_list(url, timeout):
    """Collect a single bounded HTML response with normal TLS verification."""
    slug = source_slug(url)
    opener = build_opener(ListRedirectHandler(slug))
    req = Request(url, headers={
        "Accept": "text/html,application/xhtml+xml",
        "User-Agent": "Homelab-Inventory wishlist collector/1.0",
    })
    try:
        with opener.open(req, timeout=timeout) as response:
            if source_slug(response.geturl()) != slug:
                raise ValueError("Wishlist redirected to a different list")
            if response.headers.get_content_type() not in ("text/html", "application/xhtml+xml"):
                raise ValueError("Wishlist response is not HTML")
            raw = response.read(MAX_HTML_BYTES + 1)
    except HTTPError as exc:
        raise ValueError(f"Wishlist request failed (HTTP {exc.code})") from None
    except (URLError, OSError):
        raise ValueError("Wishlist request failed (network, TLS, or timeout)") from None
    if len(raw) > MAX_HTML_BYTES:
        raise ValueError("Wishlist response exceeded 16 MiB")
    try:
        return parse_html(raw.decode("utf-8-sig"))
    except UnicodeError:
        raise ValueError("Wishlist response is not UTF-8") from None


def nonempty_string(value):
    return isinstance(value, str) and bool(value.strip()) and "\0" not in value


def validate_list(payload):
    """Index the current page structure before publishing any category."""
    if not isinstance(payload, dict):
        raise ValueError("Invalid wishlist object")
    sections, items = payload.get("sections"), payload.get("items")
    if not isinstance(sections, list) or not isinstance(items, list):
        raise ValueError("Wishlist sections or items are missing")
    by_key = {}
    for section in sections:
        if (not isinstance(section, dict) or not nonempty_string(section.get("key"))
                or not nonempty_string(section.get("name")) or section["key"] in by_key):
            raise ValueError("Invalid or duplicate wishlist section")
        by_key[section["key"]] = section
    by_section = {key: [] for key in by_key}
    seen = set()
    for item in items:
        if (not isinstance(item, dict) or not nonempty_string(item.get("key"))
                or item["key"] in seen):
            raise ValueError("Invalid or duplicate wishlist item")
        seen.add(item["key"])
        section = item.get("section")
        if section is None or section == "" or section is False or type(section) is int and section == 0:
            continue
        if not isinstance(section, str) or section not in by_key:
            raise ValueError("Wishlist item refers to an unknown section")
        by_section[section].append(item)
    return by_key, by_section


def selected_item(item, category):
    """Export an allowlist, not the visitor, list or reservation metadata."""
    if not nonempty_string(item.get("name")):
        raise ValueError("Wishlist item has no name")
    result = {"id": item["key"], "name": item["name"], "category": category}
    for key in ("quantity", "priority"):
        value = item.get(key)
        if value is not None:
            if type(value) is not int or value < 0:
                raise ValueError(f"Invalid wishlist item {key}")
            result[key] = value
    if item.get("unlimited") in (1, True):
        result["unlimited"] = True
    for key in ("price", "url", "note"):
        value = item.get(key)
        if value is None or value == "":
            continue
        if not isinstance(value, str) or "\0" in value:
            raise ValueError(f"Invalid wishlist item {key}")
        if key == "url":
            try:
                link = urlsplit(value)
                if link.scheme not in ("https", "http") or not link.hostname or link.username is not None:
                    raise ValueError
            except ValueError:
                raise ValueError("Invalid wishlist item link") from None
        result[key] = value
    return result


def build_report(indexed, categories, exported_at=None):
    """Build one domain snapshot; a missing category is not an empty category."""
    by_key, by_section = indexed
    selected = [(key, section) for key, section in by_key.items()
                if section["name"] in categories]
    if not selected:
        raise ValueError("No matching wishlist category; previous report retained")
    report_items = []
    for key, section in selected:
        # The provider exposes both the flat items and per-section item list.
        # Require them to agree for selected sections; never clear a report
        # on an incomplete or changed page structure.
        nested = section.get("items")
        if not isinstance(nested, list) or any(
            not isinstance(item, dict) or not nonempty_string(item.get("key"))
            for item in nested
        ):
            raise ValueError("Wishlist section item list is missing or invalid")
        nested_ids = [item["key"] for item in nested]
        items = by_section[key]
        if len(nested_ids) != len(set(nested_ids)) or set(nested_ids) != {item["key"] for item in items}:
            raise ValueError("Wishlist section and flat item list disagree")
        for item in items:
            if item.get("received"):
                continue
            report_items.append(selected_item(item, section["name"]))
    # Stable Git diffs: sorting does not depend on guest-page presentation.
    report_items.sort(key=lambda item: (item["category"], item["name"].casefold(), item["id"]))
    return {
        "format": FORMAT,
        "exported_at": exported_at or utc_now(),
        "source": "things-to-get-me",
        "filter_categories": list(categories),
        "matched_categories": sorted({section["name"] for _, section in selected}),
        "items": report_items,
    }


def read_previous(path):
    """Load the last successful snapshot, or None on a genuinely first run."""
    try:
        with path.open(encoding="utf-8") as handle:
            report = json.load(handle)
    except FileNotFoundError:
        return None
    except (ValueError, RecursionError):
        raise ValueError("Invalid previous wishlist snapshot; previous report retained") from None
    if (not isinstance(report, dict) or report.get("format") != FORMAT
            or report.get("source") != "things-to-get-me" or not isinstance(report.get("items"), list)):
        raise ValueError("Invalid previous wishlist snapshot; previous report retained")
    items = {}
    for item in report["items"]:
        if (not isinstance(item, dict)
                or any(not nonempty_string(item.get(key)) for key in ("id", "name", "category"))
                or item["id"] in items):
            raise ValueError("Invalid previous wishlist item; previous report retained")
        items[item["id"]] = item
    return items


def compare_previous(previous, report, payload, indexed):
    """Classify old IDs absent from this export using the full current source.

    A name, price, quantity or category-label edit is not a removal. A wish
    moved outside this export is still on the list if the source shows it as
    active, including when moved to an untracked or uncategorized section.
    """
    if previous is None:
        return None
    current_ids = {item["id"] for item in report["items"]}
    source_by_id = {item["key"]: item for item in payload["items"]}
    sections, _ = indexed
    changes = []
    for item_id, item in previous.items():
        if item_id in current_ids:
            continue
        source_item = source_by_id.get(item_id)
        if source_item is None:
            changes.append(("MISSING", item, None))
        elif source_item.get("received"):
            changes.append(("RECEIVED", item, None))
        else:
            section = source_item.get("section")
            category = sections[section]["name"] if isinstance(section, str) and section in sections else None
            changes.append(("STILL LISTED", item, category))
    return sorted(changes, key=lambda change: (change[0], change[1]["name"].casefold(), change[1]["id"]))


def print_changes(label, changes):
    """Send a one-run reminder to the operator; never infer Kept ownership."""
    prefix = f"Wishlist [{label}]"
    if changes is None:
        print(f"{prefix}: No previous snapshot; removal check skipped.")
        return
    needs_check = [change for change in changes if change[0] != "STILL LISTED"]
    still_listed = [change for change in changes if change[0] == "STILL LISTED"]
    if needs_check:
        print(f"{prefix}: {len(needs_check)} item(s) disappeared from the active wishlist — CHECK IN KEPT:")
        for status, item, _ in needs_check:
            print(f"  {status}: {item_label(item)}")
    else:
        print(f"{prefix}: No items removed or received since previous snapshot.")
    if still_listed:
        print(f"{prefix}: {len(still_listed)} item(s) left this export but remain on the wishlist:")
        for status, item, category in still_listed:
            where = json.dumps(category, ensure_ascii=False) if category else "(uncategorized)"
            print(f"  {status}: {item_label(item)} -> {where}")


def item_label(item):
    # JSON string quoting keeps free-text titles and IDs on a single log line.
    display = {key: json.dumps(item[key], ensure_ascii=False) for key in ("name", "category", "id")}
    quantity = item.get("quantity")
    count = f"; quantity: {quantity}" if type(quantity) is int else ""
    return f"{display['name']} [category: {display['category']}; id: {display['id']}{count}]"


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
