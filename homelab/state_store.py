"""SQLite persistence with lossless import of legacy state documents.

Records are relationally keyed; JSON payloads retain adapter-specific metadata.
The compatibility layer reconstructs the existing in-memory registry model.
"""
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

SCHEMA_VERSION = 1
LEGACY = ("proxmox-discovery.json", "device-registry.json", "device-registry-archive.json")


def encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False)


def initial():
    return ({"guests": {}, "nodes": {}},
            {"schema_version": 1, "interfaces": {}, "devices": {}, "virtual_ips": {}, "sources": {}},
            {"schema_version": 1, "interfaces": {}, "devices": {}})


def validate(hv, registry, archive):
    for doc, keys in ((hv, ("guests", "nodes")), (registry, ("interfaces", "devices", "virtual_ips", "sources")),
                      (archive, ("interfaces", "devices"))):
        if not isinstance(doc, dict) or any(not isinstance(doc.get(k), dict) for k in keys):
            raise ValueError("Invalid state document")
        for key in keys:
            if any(not isinstance(v, dict) for v in doc[key].values()):
                raise ValueError("Invalid state record in " + key)
    if registry.get("schema_version") != 1 or archive.get("schema_version") != 1:
        raise ValueError("Unsupported legacy registry schema")
    for kind in ("devices", "interfaces"):
        if set(registry[kind]) & set(archive[kind]):
            raise ValueError("Active/archive overlap in " + kind + "; resolve before migration")
        ids = [row.get("id") for doc in (registry, archive) for row in doc[kind].values()]
        if any(not isinstance(i, str) or not i for i in ids) or len(ids) != len(set(ids)):
            raise ValueError("Missing or duplicate UUID in " + kind)
    devices = set(registry["devices"]) | set(archive["devices"])
    for doc in (registry, archive):
        for row in doc["interfaces"].values():
            if row.get("device_ref") is not None and row["device_ref"] not in devices:
                raise ValueError("Dangling interface device reference")


DDL = (
    "CREATE TABLE metadata (name TEXT PRIMARY KEY, payload TEXT NOT NULL)",
    "CREATE TABLE devices (key TEXT PRIMARY KEY, uuid TEXT UNIQUE NOT NULL, archived INTEGER NOT NULL CHECK(archived IN (0,1)), payload TEXT NOT NULL)",
    "CREATE TABLE interfaces (mac TEXT PRIMARY KEY, uuid TEXT UNIQUE NOT NULL, device_key TEXT REFERENCES devices(key), archived INTEGER NOT NULL CHECK(archived IN (0,1)), payload TEXT NOT NULL)",
    "CREATE TABLE ip_addresses (mac TEXT REFERENCES interfaces(mac) ON DELETE CASCADE, address TEXT, payload TEXT NOT NULL, PRIMARY KEY(mac,address))",
    "CREATE TABLE observations (mac TEXT REFERENCES interfaces(mac) ON DELETE CASCADE, observation_key TEXT, payload TEXT NOT NULL, PRIMARY KEY(mac,observation_key))",
    "CREATE TABLE interface_names (mac TEXT REFERENCES interfaces(mac) ON DELETE CASCADE, name TEXT, last_seen TEXT NOT NULL, PRIMARY KEY(mac,name))",
    "CREATE TABLE guests (key TEXT PRIMARY KEY, payload TEXT NOT NULL)",
    "CREATE TABLE nodes (key TEXT PRIMARY KEY, payload TEXT NOT NULL)",
    "CREATE TABLE virtual_ips (address TEXT PRIMARY KEY, payload TEXT NOT NULL)",
    "CREATE TABLE sources (key TEXT PRIMARY KEY, payload TEXT NOT NULL)",
    "CREATE INDEX interfaces_device ON interfaces(device_key)",
    "CREATE INDEX devices_archive ON devices(archived)",
    "CREATE INDEX interfaces_archive ON interfaces(archived)",
)


def read_map(conn, table, column="key"):
    return {key: json.loads(payload) for key, payload in conn.execute(
        f"SELECT {column},payload FROM {table}")}


def metadata(conn, name):
    return json.loads(conn.execute("SELECT payload FROM metadata WHERE name=?", (name,)).fetchone()[0])


def set_metadata(conn, name, value):
    conn.execute("INSERT OR REPLACE INTO metadata VALUES (?,?)", (name, encode(value)))


def read(conn):
    hv = metadata(conn, "hypervisor")
    reg = metadata(conn, "registry")
    arc = metadata(conn, "archive")
    hv.update(guests=read_map(conn, "guests"), nodes=read_map(conn, "nodes"))
    reg.update(interfaces={}, devices={}, virtual_ips=read_map(conn, "virtual_ips", "address"),
               sources=read_map(conn, "sources"))
    arc.update(interfaces={}, devices={})
    for key, archived, payload in conn.execute("SELECT key,archived,payload FROM devices"):
        (arc if archived else reg)["devices"][key] = json.loads(payload)
    for mac, archived, payload in conn.execute("SELECT mac,archived,payload FROM interfaces"):
        row = json.loads(payload)
        for field, table, column in (("addresses", "ip_addresses", "address"),
                                      ("observations", "observations", "observation_key")):
            row[field] = {k: json.loads(v) for k,v in conn.execute(
                f"SELECT {column},payload FROM {table} WHERE mac=?", (mac,))}
        row["names"] = dict(conn.execute("SELECT name,last_seen FROM interface_names WHERE mac=?", (mac,)))
        (arc if archived else reg)["interfaces"][mac] = row
    return hv, reg, arc


def write_hypervisor(conn, hv):
    for table in ("guests", "nodes"):
        conn.execute(f"DELETE FROM {table}")
        conn.executemany(f"INSERT INTO {table} VALUES (?,?)",
                         [(k, encode(v)) for k,v in hv[table].items()])
    set_metadata(conn, "hypervisor", {k:v for k,v in hv.items() if k not in ("guests","nodes")})


def write_registry(conn, reg, arc):
    # All replacements are inside one transaction, including active/archive moves.
    for table in ("interfaces", "devices", "virtual_ips", "sources"):
        conn.execute(f"DELETE FROM {table}")
    for archived, doc in enumerate((reg, arc)):
        conn.executemany("INSERT INTO devices VALUES (?,?,?,?)",
                         [(k,v["id"],archived,encode(v)) for k,v in doc["devices"].items()])
    for archived, doc in enumerate((reg, arc)):
        for mac,row in doc["interfaces"].items():
            payload = {k:v for k,v in row.items() if k not in ("addresses","observations","names")}
            conn.execute("INSERT INTO interfaces VALUES (?,?,?,?,?)",
                         (mac,row["id"],row.get("device_ref"),archived,encode(payload)))
            for field,table in (("addresses","ip_addresses"),("observations","observations")):
                conn.executemany(f"INSERT INTO {table} VALUES (?,?,?)",
                                 [(mac,k,encode(v)) for k,v in row.get(field,{}).items()])
            conn.executemany("INSERT INTO interface_names VALUES (?,?,?)",
                             [(mac,k,v) for k,v in row.get("names",{}).items()])
    for table in ("virtual_ips","sources"):
        conn.executemany(f"INSERT INTO {table} VALUES (?,?)",
                         [(k,encode(v)) for k,v in reg[table].items()])
    set_metadata(conn,"registry",{k:v for k,v in reg.items() if k not in ("interfaces","devices","virtual_ips","sources")})
    set_metadata(conn,"archive",{k:v for k,v in arc.items() if k not in ("interfaces","devices")})


def connect(state_dir):
    state_dir = Path(state_dir)
    state_dir.mkdir(mode=0o700,parents=True,exist_ok=True)
    path = state_dir / "inventory.sqlite3"
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    os.close(fd)
    conn = sqlite3.connect(path, timeout=30, isolation_level=None)
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            if conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchone():
                raise ValueError("Unversioned nonempty database")
            docs = tuple(json.loads((state_dir/name).read_text()) if (state_dir/name).exists() else default
                         for name,default in zip(LEGACY,initial()))
            validate(*docs)
            for sql in DDL:
                conn.execute(sql)
            write_hypervisor(conn,docs[0])
            write_registry(conn,docs[1],docs[2])
            if read(conn) != docs:
                raise ValueError("Migration round-trip mismatch; legacy files unchanged")
            conn.execute("PRAGMA user_version=1")
        elif version != SCHEMA_VERSION:
            raise ValueError("Unsupported SQLite schema version")
        conn.commit()
        return conn
    except BaseException:
        conn.rollback()
        conn.close()
        raise


@contextmanager
def transaction(state_dir, write=False):
    conn = connect(state_dir)
    try:
        conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def load(state_dir):
    with transaction(state_dir) as conn:
        return read(conn)


def save_hypervisor(state_dir, hv):
    with transaction(state_dir, True) as conn:
        _,reg,arc = read(conn)
        validate(hv,reg,arc)
        write_hypervisor(conn,hv)


def save_registry(state_dir, reg, arc):
    with transaction(state_dir, True) as conn:
        hv,_,_ = read(conn)
        validate(hv,reg,arc)
        write_registry(conn,reg,arc)


def verify(state_dir):
    with transaction(state_dir) as conn:
        docs = read(conn)
        validate(*docs)
        if conn.execute("PRAGMA integrity_check").fetchall() != [("ok",)] or conn.execute("PRAGMA foreign_key_check").fetchall():
            raise ValueError("SQLite integrity check failed")
        return {"schema_version": SCHEMA_VERSION, "integrity": "ok",
                "guests": len(docs[0]["guests"]), "nodes": len(docs[0]["nodes"]),
                "interfaces": len(docs[1]["interfaces"]), "devices": len(docs[1]["devices"]),
                "archived_interfaces": len(docs[2]["interfaces"]), "archived_devices": len(docs[2]["devices"]),
                "virtual_ips": len(docs[1]["virtual_ips"])}
