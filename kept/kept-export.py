#!/usr/bin/env python3
"""Read-only Kept inventory and optional Things To Get Me wishlist exports."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import re
import shlex
import time
import sys
import tempfile

import yaml
import paramiko
from dotenv import dotenv_values

import wishlist_export


BASE = Path(__file__).resolve().parent
SQL = BASE / "kept-export.sql"
DEFAULT_CONFIG = BASE / "kept-targets.yaml"
MAX_REMOTE_OUTPUT = 64 * 1024 * 1024
DEFAULT_FORMAT = "kept-inventory-v1"


def mapping(value, name):
    if not isinstance(value, dict) or any(not isinstance(k, str) for k in value):
        raise ValueError(f"{name} must be a mapping with string keys")
    return value


def string(value, name):
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise ValueError(f"{name} must be a nonempty string without NUL")
    return value


def keys(value, allowed, name):
    unknown = set(value) - set(allowed)
    if unknown:
        raise ValueError(f"Unknown {name} keys: {', '.join(sorted(unknown))}")


class UniqueLoader(yaml.SafeLoader):
    """Reject duplicate YAML keys instead of silently choosing the last one."""


def unique_mapping(loader, node):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node)
        if not isinstance(key, str) or key in result:
            raise ValueError(f"Invalid or duplicate YAML key: {key!r}")
        result[key] = loader.construct_object(value_node)
    return result


UniqueLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping
)


def load_config(path, *, include_wishlist=False):
    path = Path(path).resolve()
    cfg = mapping(yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueLoader), "config")
    keys(cfg, ("server", "connection", "profiles", "exports", "wishlist"), "config")
    server = load_server(cfg.get("server", {}), path.parent)
    conn = mapping(cfg.get("connection"), "connection")
    keys(conn, ("container", "database", "username", "timeout"), "connection")
    for key in ("container", "database", "username"):
        string(conn.get(key), f"connection.{key}")
    if conn["container"].startswith("-"):
        raise ValueError("connection.container must not start with '-'")
    timeout = conn.get("timeout", 120)
    if type(timeout) is not int or timeout <= 0:
        raise ValueError("connection.timeout must be a positive integer")

    profiles = {"default": {"fields": {}, "include_notes": False}}
    for name, profile in mapping(cfg.get("profiles", {}), "profiles").items():
        string(name, "profile name")
        profile = mapping(profile, f"profile {name}")
        keys(profile, ("fields", "include_notes"), f"profile {name}")
        fields = mapping(profile.get("fields", {}), f"profile {name}.fields")
        for alias, source in fields.items():
            string(alias, "field alias")
            string(source, "custom field key")
        notes = profile.get("include_notes", False)
        if type(notes) is not bool:
            raise ValueError(f"profile {name}.include_notes must be boolean")
        profiles[name] = {"fields": fields, "include_notes": notes}

    targets = cfg.get("exports")
    if not isinstance(targets, list) or not targets:
        raise ValueError("exports must be a nonempty list")
    jobs = []
    destinations = {path, SQL.resolve(), Path(__file__).resolve(),
                    Path(wishlist_export.__file__).resolve(), server["env_file"]}
    for target in targets:
        target = mapping(target, "export")
        keys(target, ("tag", "output", "profile", "format"), "export")
        tag = string(target.get("tag"), "export.tag")
        output = Path(string(target.get("output"), "export.output"))
        output = (path.parent / output).resolve()
        if output in destinations:
            raise ValueError(f"Duplicate or reserved export output: {output}")
        destinations.add(output)
        profile = string(target.get("profile", "default"), "export.profile")
        if profile not in profiles:
            raise ValueError(f"Unknown profile: {profile}")
        fmt = string(target.get("format", DEFAULT_FORMAT), "export.format")
        jobs.append({"tag": tag, "output": output, "format": fmt, **profiles[profile]})
    wishlist = load_wishlist(cfg["wishlist"], path.parent, destinations) if "wishlist" in cfg else None
    if include_wishlist:
        return {**conn, "server": server}, jobs, wishlist
    return {**conn, "server": server}, jobs


def load_wishlist(value, config_dir, destinations):
    cfg = mapping(value, "wishlist")
    keys(cfg, ("url", "timeout", "exports"), "wishlist")
    url = string(cfg.get("url"), "wishlist.url")
    wishlist_export.source_slug(url)
    timeout = cfg.get("timeout", 30)
    if type(timeout) is not int or timeout <= 0:
        raise ValueError("wishlist.timeout must be a positive integer")
    targets = cfg.get("exports")
    if not isinstance(targets, list) or not targets:
        raise ValueError("wishlist.exports must be a nonempty list")
    jobs = []
    assigned = set()
    for target in targets:
        target = mapping(target, "wishlist export")
        keys(target, ("categories", "output"), "wishlist export")
        categories = target.get("categories")
        if not isinstance(categories, list) or not categories:
            raise ValueError("wishlist export.categories must be a nonempty list")
        for category in categories:
            string(category, "wishlist category")
            if category in assigned:
                raise ValueError("Duplicate wishlist category mapping")
            assigned.add(category)
        output = (config_dir / string(target.get("output"), "wishlist export.output")).resolve()
        if output in destinations:
            raise ValueError(f"Duplicate or reserved export output: {output}")
        destinations.add(output)
        jobs.append({"categories": categories, "output": output})
    return {"url": url, "timeout": timeout, "jobs": jobs}


def load_server(value, config_dir):
    server = mapping(value, "server")
    keys(server, ("address", "port", "credentials", "env_file", "connect_timeout"), "server")
    address = string(server.get("address", "localhost"), "server.address")
    port = server.get("port", 22)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("server.port must be an integer from 1 to 65535")
    timeout = server.get("connect_timeout", 5)
    if type(timeout) is not int or timeout <= 0:
        raise ValueError("server.connect_timeout must be a positive integer")
    prefix = string(server.get("credentials", "LINUX"), "server.credentials")
    if not re.fullmatch(r"[A-Z][A-Z0-9_]*", prefix):
        raise ValueError("Invalid server credentials prefix")
    env_file = (config_dir / string(server.get("env_file", ".env"), "server.env_file")).resolve()
    return {"address": address, "port": port, "connect_timeout": timeout,
            "credentials": prefix, "env_file": env_file}


def read_secrets(path):
    if path.exists():
        if path.stat().st_mode & 0o077:
            raise ValueError("Credentials file must have mode 0600 or stricter")
        return {**dotenv_values(path, interpolate=False), **os.environ}
    return dict(os.environ)


def run_remote(server, args, sql, timeout):
    secrets = read_secrets(server["env_file"])
    prefix = server["credentials"]
    username, password = secrets.get(prefix + "_USERNAME"), secrets.get(prefix + "_PASSWORD")
    if not username or not password:
        raise ValueError("Missing SSH credentials for prefix " + prefix)

    client = paramiko.SSHClient()
    channel = None
    try:
        client.load_system_host_keys()
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        limit = server["connect_timeout"]
        client.connect(server["address"], port=server["port"],
                       username=username, password=password,
                       look_for_keys=False, allow_agent=False,
                       timeout=limit, banner_timeout=limit, auth_timeout=limit)
        channel = client.get_transport().open_session(timeout=timeout)
        channel.settimeout(timeout)
        channel.exec_command(shlex.join(args))
        channel.sendall(sql.encode("utf-8"))
        channel.shutdown_write()
        end = time.monotonic() + timeout
        out, err = bytearray(), bytearray()
        while True:
            if time.monotonic() >= end:
                raise TimeoutError("Remote collection timed out")
            if channel.recv_ready():
                out.extend(channel.recv(32768))
            if channel.recv_stderr_ready():
                err.extend(channel.recv_stderr(32768))
            if len(out) + len(err) > MAX_REMOTE_OUTPUT:
                raise ValueError("Remote collection exceeded 64 MiB output limit")
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                rc = channel.recv_exit_status()
                stderr = err.decode("utf-8", errors="replace")
                if rc:
                    raise subprocess.CalledProcessError(rc, args, stderr=stderr)
                return subprocess.CompletedProcess(args, rc, out.decode("utf-8"), stderr)
            time.sleep(0.02)
    finally:
        if channel is not None:
            channel.close()
        client.close()


def collect(conn, job, sql):
    args = [
        "docker", "exec", "-i", conn["container"], "psql",
        "--username=" + conn["username"], "--dbname=" + conn["database"],
        "-X", "-qAt", "--no-password", "--set=ON_ERROR_STOP=1",
        "--set=tag=" + job["tag"],
        "--set=fields=" + json.dumps(job["fields"], ensure_ascii=False),
        "--set=include_notes=" + str(job["include_notes"]).lower(),
        "--set=format=" + job["format"], "--file=-",
    ]
    server = conn["server"]
    if server["address"].lower() in ("localhost", "127.0.0.1", "::1"):
        completed = subprocess.run(
            args, input=sql, text=True, encoding="utf-8", capture_output=True,
            timeout=conn.get("timeout", 120), check=True,
        )
    else:
        completed = run_remote(server, args, sql, conn.get("timeout", 120))
    if not completed.stdout.strip():
        raise ValueError("No report returned (tag may not exist)")
    report = json.loads(completed.stdout)
    if not isinstance(report, dict) or report.get("format") != job["format"] or report.get("filter_tag") != job["tag"]:
        raise ValueError("Unexpected report format or tag")
    if not isinstance(report.get("exported_at"), str) or not isinstance(report.get("items"), list):
        raise ValueError("Invalid report metadata or items")
    ids = set()
    for item in report["items"]:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"] or item["id"] in ids:
            raise ValueError("Missing or duplicate item ID")
        ids.add(item["id"])
    return report


def publish(path, report):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".kept-export-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(report, handle, ensure_ascii=False, indent=2, allow_nan=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def run_wishlist(config):
    try:
        payload = wishlist_export.fetch_list(config["url"], config["timeout"])
        indexed = wishlist_export.validate_list(payload)
    except (OSError, ValueError) as exc:
        # Never publish an empty report on a fetch/format failure.
        print(f"Wishlist: FAIL — {exc}", file=sys.stderr)
        return 1
    exported_at = wishlist_export.utc_now()
    failures = 0
    for job in config["jobs"]:
        label = ", ".join(job["categories"])
        try:
            report = wishlist_export.build_report(indexed, job["categories"], exported_at)
            previous = wishlist_export.read_previous(job["output"])
            changes = wishlist_export.compare_previous(previous, report, payload, indexed)
            publish(job["output"], report)
            print(f"Wishlist [{label}]: OK — {len(report['items'])} items -> {job['output']}")
            wishlist_export.print_changes(label, changes)
        except (OSError, ValueError) as exc:
            failures += 1
            print(f"Wishlist [{label}]: FAIL — {exc}", file=sys.stderr)
    return 1 if failures else 0


def run(config_path, tag=None, *, wishlist_only=False, kept_only=False):
    conn, jobs, wishlist = load_config(config_path, include_wishlist=True)
    if wishlist_only:
        if wishlist is None:
            raise ValueError("No wishlist configured")
        return run_wishlist(wishlist)
    if tag is not None:
        jobs = [job for job in jobs if job["tag"] == tag]
        if not jobs:
            raise ValueError(f"No export configured for tag: {tag}")
    sql = SQL.read_text(encoding="utf-8")
    failures = 0
    for job in jobs:
        try:
            report = collect(conn, job, sql)
            publish(job["output"], report)
            print(f"{job['tag']}: OK — {len(report['items'])} items -> {job['output']}")
        except (OSError, ValueError, subprocess.SubprocessError, paramiko.SSHException) as exc:
            failures += 1
            if isinstance(exc, subprocess.CalledProcessError):
                detail = f"psql/docker exited {exc.returncode}: {(exc.stderr or '').strip()[:500]}"
            elif isinstance(exc, (subprocess.TimeoutExpired, TimeoutError)):
                detail = "Collection timed out"
            else:
                detail = str(exc)
            print(f"{job['tag']}: FAIL — {detail}", file=sys.stderr)
    # A tag filter preserves the legacy Kept-only behavior. Otherwise collect
    # both sources independently, even if a Kept job failed.
    if wishlist is not None and tag is None and not kept_only:
        failures += run_wishlist(wishlist)
    return 1 if failures else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG,
                        help="Override the configuration beside this script")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--tag", help="Run only Kept exports matching this exact tag")
    modes.add_argument("--kept-only", action="store_true", help="Skip the optional wishlist")
    modes.add_argument("--wishlist-only", action="store_true", help="Refresh only wishlist reports")
    args = parser.parse_args()
    try:
        if args.wishlist_only or args.kept_only:
            return run(args.config, args.tag, wishlist_only=args.wishlist_only,
                       kept_only=args.kept_only)
        return run(args.config, args.tag)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
