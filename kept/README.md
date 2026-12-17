# Kept inventory collector

Generic, read-only exports from an existing Kept PostgreSQL database running in
Docker. The SQL uses the same tables and privacy-oriented base fields as the
former photography exporter, which has been retired after the operator
verified the new collector.

## Usage

Requires Python 3.8+, PyYAML, Paramiko and python-dotenv. Docker access and
psql are required on the database host (not on the collector for remote
exports). Use the shared `.venv` environment; see `../README.md` for
setup and VS Code configuration. From this directory:

```bash
../.venv/bin/python kept-export.py
../.venv/bin/python kept-export.py --config /path/to/private/kept-targets.yaml
../.venv/bin/python kept-export.py --config /path/to/private/kept-targets.yaml --tag RAM
../.venv/bin/python -m unittest discover -s . -p 'test_*.py'
```

By default the collector reads `kept-targets.yaml` beside the script, regardless
of the current working directory. Use `--config` to override it.

A computer-hardware configuration is provided in
[`kept-targets.example.yaml`](kept-targets.example.yaml). For a new deployment,
copy it to a private configuration file and adjust the database settings, tag
names, custom-field keys and destinations. Use `--config` to test an alternate
configuration without overwriting an existing one. For remote collection, use
the shared [credentials template](../homelab/.env.example) and verify the host
key before connecting.

The configuration supports four top-level keys:

- `server`: optional `address` (default localhost), `port` (default 22),
  `credentials` (environment variable prefix, default LINUX),
  `env_file` (default .env, relative to the configuration file), and
  `connect_timeout` (default 5 seconds). Localhost, 127.0.0.1 and ::1 execute
  Docker directly without SSH or SSH credentials. Other hosts use Paramiko
  with password authentication and verified OpenSSH known_hosts, following
  the infrastructure collector. Environment variables override the optional
  mode-0600 credentials file. The SSH account must already have Docker access;
  sudo escalation is not implemented. Verify the host fingerprint independently
  and add it to known_hosts before collecting.
- `connection`: required `container`, `database`, `username`; optional
  positive integer `timeout` (seconds, default 120). Use an existing
  least-privilege database account where possible. Authentication must already
  work inside the container; this tool does not store passwords or modify roles.
- `profiles`: optional named mappings with `fields` (output alias to Kept
  custom-field key) and `include_notes` (boolean, default false). The built-in
  default profile exports no custom fields and omits notes. Only explicitly
  selected custom fields are included.
- `exports`: nonempty list, each with `tag`, `output`, optional
  `profile` (default: default) and optional `format` (default:
  kept-inventory-v1). Paths are absolute or relative to the configuration file.
  All outputs are on the machine running the collector, including remote
  collections. A tag can have multiple exports, but each destination must be unique.

Tag names are exact and case-sensitive, following the original SQL. An item
with multiple tags may appear in multiple exports with its original ID.
Relations are limited to items within each export. A known tag with no matching
items produces an empty list; an unknown tag fails rather than clearing an
existing report. Each successful output is written atomically with mode 0600;
failed targets leave the previous report untouched and do not stop other
targets. Exit codes: 0 success, 1 one or more failed exports, 2 invalid config.

For compatibility with an existing report consumer, set an explicit format
identifier and configure the required field aliases in a private profile.

For remote exports, SQL is streamed over SSH to Docker/psql and JSON is
returned over the same connection. No remote report or temporary file is
created. Remote output is limited to 64 MiB per export.

SQL executes in a read-only transaction. Tag names and field mappings are passed
as quoted psql variables rather than interpolated into SQL source. The program
does not install services or modify the database. Docker access itself is highly
privileged; limit it to a trusted operator. Review free-text notes and selected
custom fields before committing reports. Keep actual configuration and output
files private. The supplied example contains fictional deployment settings only.

The unit tests mock Docker/psql. Validate collection on your own deployment and repeat integration checks after
Kept schema changes.
