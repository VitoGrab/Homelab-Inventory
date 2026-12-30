# Kept inventory and wishlist collector

Generic, read-only exports from an existing Kept PostgreSQL database running in
Docker. The SQL exports allowlisted item metadata and configurable custom
fields without modifying the database. The same command optionally refreshes
private Things To Get Me wishlist snapshots, as a separate source of intended
purchases (not owned inventory).

## Usage

Requires Python 3.8+, PyYAML, Paramiko and python-dotenv. Docker access and
psql are required on the database host (not on the collector for remote
exports). Use the shared `.venv` environment; see `../README.md` for
setup and VS Code configuration. From this directory:

```bash
../.venv/bin/python kept-export.py
../.venv/bin/python kept-export.py --config /path/to/private/kept-targets.yaml
../.venv/bin/python kept-export.py --config /path/to/private/kept-targets.yaml --tag RAM
../.venv/bin/python kept-export.py --config /path/to/private/kept-targets.yaml --wishlist-only
../.venv/bin/python kept-export.py --config /path/to/private/kept-targets.yaml --kept-only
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

The configuration supports these top-level keys:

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
- `wishlist`: optional read-only Things To Get Me collection and category-to-file
  mappings; see below.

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

## Things To Get Me wishlist

When the optional section is present, the normal unfiltered invocation
refreshes both Kept and wishlist reports in one step. Use `--wishlist-only`
for just the wishlist, or `--kept-only` for all Kept exports. The legacy
`--tag TAG` selector remains Kept-only. Without the section, the existing
Kept-only behavior is unchanged.

```yaml
wishlist:
  # Replace with the private, direct share URL of your own list.
  url: https://www.thingstogetme.com/example-list
  timeout: 30
  exports:
    - categories: [Photo Gear]
      output: ../reports/wishlist/photography.json
    - categories: [Computers, Computer Equipment]
      output: ../reports/wishlist/computers.json
```

All categories are exact, case-sensitive provider names. Multiple names in one
job are explicit aliases or groups; a category may appear in only one job.
Other categories and uncategorized items are ignored. Output paths are
relative to the same YAML file. Destination collisions with other wishlist
jobs, Kept reports or the configuration are rejected.

The collector makes one read-only HTTPS request to the direct guest-view
share page, without signing in or modifying/reserving anything. The website
currently embeds the list as JSON (`window.ttgmList`, with an observed
legacy `window.list` assignment); the adapter parses it as JSON without
executing JavaScript or contacting item URLs. This is not a documented
public API. A page/structure change, access restriction, or missing category
fails safely rather than replacing an old report with a false empty list.
An existing, explicitly empty category is a valid empty snapshot. The
provider also offers an owner-side CSV export (see its
[FAQ](https://www.thingstogetme.com/faq)); it is not required for this adapter.

The JSON format `ttgm-wishlist-v1` contains a UTC export timestamp, provider
name, configured category filter, actual matched categories and selected
items. Items retain stable provider IDs, names, actual category, quantity,
priority (provider integer), price as entered (not converted or inferred),
product link and full note, when present. Received items are omitted;
reservations are not used to filter active wishes. Visitor, owner, shipping,
reservation/recipient data, images and unrelated list metadata are never
published. The collector does not follow or check prices on product links.
Review user-authored notes and URLs before committing private reports. The
unguessable share URL and all real outputs belong in the private deployment;
never put them in the reusable public tools repository.

The response is bounded to 16 MiB and normal TLS verification remains enabled.
All reports are written atomically with mode 0600. A network/parse failure
preserves both existing wishlist snapshots; a single category failure
preserves that destination while other valid destinations are refreshed.
Before replacing each wishlist report, compare its previous successful
snapshot with the new one using stable item IDs. The console lists missing
items (not returned by the source) and items explicitly marked received,
including their previous name, category, ID and quantity when available:
these are reminders to verify the corresponding owned items in Kept.
A missing item is not proof of purchase or intentional deletion. An item
that remains active in another category (including ignored or uncategorized
categories) is reported separately as still listed, not as removed. Updates
to the name, price or quantity of the same ID are not removals. A first run
without a baseline skips comparison; an invalid previous snapshot fails
that destination and preserves the baseline. A source/category failure
does not generate a removal alert. The reminder appears once when a
successful refresh advances the snapshot. No matching or mutation of Kept
records is attempted.

A failure in either source does not prevent the other source from running.
The overall exit codes remain 0 (all successful), 1 (collection failure),
and 2 (invalid configuration). No external dependency is added for this
collector.

The unit tests mock Docker/psql and HTTP, with synthetic wishlist fixtures. Validate collection on your own deployment and repeat integration checks after
Kept schema changes.
