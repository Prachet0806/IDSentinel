# IDSentinel

An identity-reconciliation engine whose findings **can be verified after the fact**. It compares an HR feed with a target-system snapshot, finds orphan or missing accounts and attribute drift, and seals each run with an HMAC-signed manifest.

```mermaid
flowchart LR
  H[HR feed] --> V[Fail-closed input validation]
  T[Target snapshot] --> V
  V --> R[Single-writer reconciliation]
  R --> E[Immutable finding evidence]
  E --> M[Signed run manifest]
  M --> C[idsentinel verify]
  E --> W[Separate status workflow]
```

**What's different**

- **Evidence is immutable; workflow can change.** Triggers reject UPDATE and DELETE on `finding_evidence`; status changes occupy a separate table with transition history.
- **Runs are sealed.** HMAC-SHA256 covers run ID, source, identity counts, finding count, and ordered finding hashes. `idsentinel verify` checks zero-finding runs too. *Tradeoff: operators must manage the key.*
- **Each run shows what changed.** Findings are new, ongoing or resolved since the previous successful run, and known ones can be accepted until a date.
- **Bad input stops the run.** Schema, duplicate-ID, malformed-row threshold (5%), and size checks gate runs; network feeds are HTTPS-only and a single-writer lock prevents concurrent reconciliation.

**Evidence:** 11 Catch2 test files with mocks, CI and nightly workflows, and clang-tidy and cppcheck checks.

**Not yet built:** a remediation connector.

## Features

* **Hybrid Connectivity** — Network-first HR feed ingestion (HTTPS-only via libcurl); local CSV fallback requires `--allow-local-fallback`
* **Fail-Closed Validation** — Schema, emptiness, duplicate-ID, malformed-row (5%), and size-sanity checks gate every run
* **TLS Verification** — Certificate validation always on; redirects restricted to HTTPS; configurable CA bundle
* **Fetch Hardening** — Response size limit, retry with exponential backoff for transient failures, credential redaction in logs
* **HMAC-SHA256 Integrity** — Durable runs require a 32-byte HMAC key and store a signed manifest that covers the run ID, source, identity counts, indeterminate counts, and ordered finding hashes
* **Audit-Grade Persistence** — Immutable `finding_evidence` + mutable `finding_status` with full transition history; stale runs marked ABANDONED
* **High Performance** — Bulk insert for 100k+ identities, indexes on query paths
* **Policy-Driven** — Configurable severity levels (CRITICAL/HIGH/MEDIUM/LOW) for orphan, missing, and drift findings
* **Failure-Aware** — Invalid sources trigger hard stop; transaction rollback on any error; single-writer process lock
* **Structured Logging** — Escaped JSON or text output; file logging is opt-in, with rotation support (spdlog)
* **Run Comparison** — Each run reports what is new, ongoing or resolved since the previous successful run; known findings can be accepted until a date
* **Modern CLI** — Subcommands: `reconcile`, `runs`, `inspect`, `accept`, `close`, `verify`, `config`, `keygen` (CLI11)
* **TOML Configuration** — Hierarchical config with environment variable overrides
* **Cross-Platform** — Linux, macOS, Windows (vcpkg for dependencies)

---

## Project Layout

```
IDSentinel/
├── src/
│   ├── main.cpp                      # Entry point → CLI dispatch
│   ├── cli/CLI.{h,cpp}               # CLI11 subcommands
│   ├── config/Config.{h,cpp}         # TOML config + env overrides
│   ├── core/
│   │   ├── Identity.h                # Identity model
│   │   ├── Policy.{h,cpp}            # Enums: ViolationType, Severity, RunStatus, FindingStatus
│   │   ├── Result.h                  # Result<T, Error> (C++23 std::expected compatible)
│   │   ├── Logging.{h,cpp}           # spdlog wrapper (escaped JSON/text, rotation)
│   │   ├── ProcessLock.{h,cpp}       # Cross-process single-writer lock
│   │   ├── SourceValidator.{h,cpp}   # Fail-closed source validation
│   │   └── Reconciler.{h,cpp}        # Core reconciliation logic
│   ├── connectors/NetworkConnector.{h,cpp} # libcurl wrapper (HTTPS-only, retry, size limit)
│   ├── parsers/CSVParser.{h,cpp}     # CSV parsing (header mapping)
│   └── persistence/
│       ├── IViolationStore.h         # Write-path interface
│       ├── IComplianceStore.h        # Read-path (query) interface
│       └── ComplianceStore.{h,cpp}   # SQLite implementation (WAL, bulk, triggers)
├── tests/                            # Catch2 unit tests
├── data/
│   ├── hr_feed.csv                   # Mock HR feed
│   └── system_dump.csv               # Mock target system snapshot
├── config.toml                       # Default configuration
├── vcpkg.json                        # vcpkg manifest
├── CMakeLists.txt
└── Doxyfile                          # API documentation
```

---

## Build & Run

### Prerequisites

* CMake ≥ 3.25
* C++23 Compiler (GCC 13+, Clang 16+, MSVC 19.35+)
* vcpkg (for dependencies)

### Build (Out-of-Source)

```bash
# Bootstrap vcpkg (once)
git clone https://github.com/microsoft/vcpkg.git
./vcpkg/bootstrap-vcpkg.sh  # or .bat on Windows

# Install dependencies from manifest
./vcpkg/vcpkg install --feature-flags=manifests

# Configure and build (manifest mode resolves dependencies automatically)
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=./vcpkg/scripts/buildsystems/vcpkg.cmake
cmake --build build --config Release --parallel
```

Binary output: `build/bin/IDSentinel` (or `build/bin/Release/IDSentinel.exe` on Windows)

> **Note:** The vcpkg toolchain file is required. Debug builds need the
> corresponding debug triplets installed (`vcpkg install` fetches both by
> default); a Release-only `vcpkg_installed` tree can only link Release builds.

---

## Usage

### Quick Start

```bash
# Configure an actual HR HTTPS endpoint and a secret key before a durable run.
export IDSENTINEL_NETWORK__HR_FEED_URL="https://your-hr.example.com/feed.csv"
export IDSENTINEL_SECURITY__HMAC_KEY="$(./build/bin/IDSentinel keygen)"
./build/bin/IDSentinel reconcile

# Scheduled use: exit code 2 if any unaccepted finding is HIGH or CRITICAL
./build/bin/IDSentinel reconcile --fail-on high

# Dry-run: preview violations without writing to DB
./build/bin/IDSentinel reconcile --dry-run

# List recent runs, newest first
./build/bin/IDSentinel runs --limit 20

# Inspect a specific run (paginated; run-not-found exits 1)
./build/bin/IDSentinel inspect --run-id RUN_abc123 --format json --limit 50 --offset 0

# Only what changed: new, ongoing, resolved or unjudged
./build/bin/IDSentinel inspect --run-id RUN_abc123 --change new

# Export all findings of a run for a spreadsheet
./build/bin/IDSentinel inspect --run-id RUN_abc123 --format csv > findings.csv

# Accept a known finding, in this and later runs, through a date (UTC)
./build/bin/IDSentinel accept --finding-id 42 --by reviewer@example.com --reason "Service account" --until 2027-06-30

# End that exception early
./build/bin/IDSentinel accept --finding-id 42 --by reviewer@example.com --reason "Account removed" --withdraw

# Verify the signed run manifest and all finding hashes
./build/bin/IDSentinel verify --run-id RUN_abc123

# Close one finding with an auditable actor and reason
./build/bin/IDSentinel close --finding-id 42 --by reviewer@example.com --reason "Confirmed false positive"

# Show current configuration
./build/bin/IDSentinel config

# Validate configuration
./build/bin/IDSentinel config --validate

# Generate HMAC key for integrity hashes
./build/bin/IDSentinel keygen
```

`reconcile` exits with 0 when the run succeeded, 1 on an error, and 2 when the run
succeeded but `--fail-on` matched. Without `--fail-on`, findings do not change the exit code.

A run is compared with the successful run before it, by user ID and violation type.
`UNJUDGED` means the earlier finding could not be checked because its source row was
malformed. An exception applies while the account, violation type and detail stay the
same; if the detail changes, the finding counts again. `close` affects one finding in one
run; use `accept` for something that will keep coming back.

### Configuration

Create `config.toml` (search order: `--config` flag → `IDSENTINEL_CONFIG` env → `./config.toml` → `$XDG_CONFIG_HOME/idsentinel/config.toml` → platform-specific system paths):

```toml
[network]
hr_feed_url = "https://api.hr.example.com/feed"
timeout_seconds = 10
ca_bundle_path = ""  # empty = system store
max_response_mb = 10  # reject oversized responses (fail-closed)
max_retries = 3  # retries with exponential backoff for transient failures

[database]
path = ""  # empty = platform default (~/.local/share/idsentinel/compliance.db); relative = to this config file
wal_mode = true
busy_timeout_ms = 5000

[policy]
orphan_severity = "CRITICAL"
missing_severity = "MEDIUM"
drift_severity = "HIGH"

[source]
max_file_age_hours = 0  # 0 = freshness check disabled; >0 rejects stale local files
id_case_sensitive = false  # IDs are trimmed; ASCII letters are case-insensitive by default
min_hr_size_percent = 80  # abort if the HR or target source falls below 80% of the latest successful run; 0 disables both
hr_fallback_path = "data/hr_feed.csv"  # used only with --allow-local-fallback
target_path = "data/system_dump.csv"  # relative to this config file

[logging]
level = "info"
format = "json"
file = ""  # empty = console only (file logging is opt-in); relative = to this config file
rotation = { max_size_mb = 10, max_files = 30, daily = false }  # size-limited rotation

[security]
hmac_key = ""  # must be set for durable reconciliation; prefer an environment variable
```

The HTTPS feed must start with a header row naming `id`, `name` and `department`, in
any order. Local files may omit the header, in which case those are the first three
columns. A quote may only surround a whole field; a misplaced quote stops the run. Rows
whose column count differs from the first row are quarantined as malformed.

IDs, names and departments are trimmed on both feeds. ASCII letters in IDs are compared without case by default;
set `source.id_case_sensitive = true` (or `IDSENTINEL_SOURCE__ID_CASE_SENSITIVE=true`)
when your ID scheme distinguishes case. Canonical IDs are used in findings.
Malformed rows are logged with their source, line number, reason, and usable ID.
An account matching a quarantined row is reported as indeterminate rather than
orphaned or missing. Rows without a usable ID stop reconciliation.
The size gate compares accepted HR and target identity counts with the latest successful
run that recorded each count. The first measured run establishes the baseline; failed
runs and pre-upgrade runs without a count are ignored. Dry runs check an existing
database read-only.

With `daily = false`, log files rotate at `max_size_mb` and retain `max_files`.
With `daily = true`, files rotate at midnight and retain `max_files`;
`max_size_mb` does not apply in that mode.

### Environment Variable Overrides

Any config value can be overridden via `IDSENTINEL_<SECTION>__<KEY>` (double underscore = nested):

```bash
export IDSENTINEL_NETWORK__HR_FEED_URL="https://custom.hr/feed"
export IDSENTINEL_DATABASE__PATH="/var/lib/idsentinel/db.sqlite"
export IDSENTINEL_LOGGING__LEVEL="debug"
export IDSENTINEL_SECURITY__HMAC_KEY="$(idsentinel keygen)"
```

---

## Database Schema (Governance Ledger)

### `recon_runs` — Reconciliation executions
| Column | Description |
|--------|-------------|
| run_id | Unique run identifier (e.g., `RUN_1704652000_abc123`) |
| source_system | HR feed source: `HR_API`, or `LOCAL_FALLBACK` when the local file was used |
| target_system | Target system |
| started_at | Start timestamp |
| completed_at | End timestamp |
| status | RUNNING / SUCCESS / FAILED / ABANDONED (stale RUNNING runs are abandoned on startup) |
| total_violations | Auto-maintained by trigger |
| hr_identity_count | Accepted HR identities, used as the next run's size baseline (schema v3) |
| target_identity_count | Accepted target identities, used the same way (schema v4) |
| indeterminate_orphans / indeterminate_missing | Accounts not judged because their source row was malformed (schema v4) |

### `finding_evidence` — Immutable evidence (UPDATE/DELETE rejected by triggers)
| Column | Description |
|--------|-------------|
| finding_id | Primary key |
| run_id | FK → recon_runs |
| user_id | Identity ID |
| violation_type | ORPHAN_ACCOUNT / MISSING_ACCOUNT / ATTRIBUTE_DRIFT |
| severity | CRITICAL / HIGH / MEDIUM / LOW |
| detected_at | Timestamp |
| detail | What was found: the account name, or both sides of a drift (schema v4). Contains personal data and cannot be deleted |
| integrity_hash | HMAC-SHA256 over run ID, user ID, type, severity, detection time, and detail for CLI-created durable runs |

### `run_manifests` — Signed completion evidence (schema v2)
| Column | Description |
|--------|-------------|
| run_id | FK → recon_runs |
| algorithm_version | Manifest format version (3; runs sealed before schema v4 keep 2 and still verify) |
| expected_count | Number of findings sealed at completion |
| signature | HMAC over run ID, source and target systems, identity and indeterminate counts, and ordered finding hashes |

`verify` requires a successful run, a manifest, and the original HMAC key. Runs
from older schemas without a manifest are reported as unverifiable. A writable
open refuses the pre-split `compliance_findings` schema to preserve legacy data.
The first `reconcile`, `close` or `accept` with this version upgrades the database to schema v5,
which older binaries refuse to open. Back up the database first.

### `finding_status` — Mutable workflow state (one row per finding)
| Column | Description |
|--------|-------------|
| finding_id | PK/FK → finding_evidence |
| status | OPEN / REVIEW / REMEDIATED / CLOSED |
| updated_at | Timestamp |
| updated_by | Actor |
| closure_reason | Required reason when closed |

### `finding_status_history` — Status transition audit trail (trigger-maintained)
| Column | Description |
|--------|-------------|
| history_id | Primary key |
| finding_id | FK → finding_evidence |
| old_status / new_status | Transition |
| changed_at / changed_by | When and by whom |
| reason | Closure reason |

### `accepted_exceptions` — Accepted findings (append-only, schema v5)
| Column | Description |
|--------|-------------|
| finding_id | The finding that was accepted |
| user_id / violation_type / detail | What later findings must match |
| accepted_by / reason / accepted_at | Who, why and when |
| expires_on | Last day it applies (UTC); NULL withdraws an earlier exception |

The newest matching row wins. Exceptions are not covered by the run signature.

### `unjudged_accounts` — IDs a run could not judge (schema v5)
| Column | Description |
|--------|-------------|
| run_id | FK → recon_runs |
| user_id | ID whose source row was malformed |

### `violation_history` — Aggregated history (view over `finding_evidence` since schema v4)
| Column | Description |
|--------|-------------|
| user_id | Identity |
| violation_type | Risk type |
| first_detected | First occurrence |
| last_detected | Most recent |
| occurrence_count | Number of findings |

Indexes: `idx_evidence_run`, `idx_evidence_account`, `idx_evidence_type`, `idx_status_history_finding`, `idx_exceptions_account`

---

## Sample Output

```
$ idsentinel reconcile
Reconciliation Summary:
  Run ID: RUN_3fa21ec52a5c4_ba7647996bce0a5d
  HR Source: HR_API
  Orphan Accounts: 1
  Missing Accounts: 0
  Attribute Drift: 0
  Indeterminate Orphan Accounts: 0
  Indeterminate Missing Accounts: 0
  Status: SUCCESS

Compared with: (no earlier successful run)
  NEW: 1
  ONGOING: 0
  RESOLVED: 0
  UNJUDGED: 0
  Accepted exceptions: 0

$ idsentinel inspect --run-id RUN_3fa21ec52a5c4_ba7647996bce0a5d --format json
{
  "finding_count": 1,
  "findings": [
    {
      "change": "NEW",
      "detail": "Evil Hacker",
      "detected_at": "2026-12-29T06:34:42Z",
      "finding_id": 1,
      "integrity_hash": "c9b74d15...",
      "run_id": "RUN_3fa21ec52a5c4_ba7647996bce0a5d",
      "severity": "CRITICAL",
      "status": "OPEN",
      "status_updated_at": "2026-12-29 06:34:42",
      "status_updated_by": "system",
      "user_id": "999",
      "violation_type": "ORPHAN_ACCOUNT"
    }
  ],
  "hr_identity_count": 1,
  "indeterminate_missing": 0,
  "indeterminate_orphans": 0,
  "limit": 100,
  "offset": 0,
  "run_id": "RUN_3fa21ec52a5c4_ba7647996bce0a5d",
  "source_system": "HR_API",
  "status": "SUCCESS",
  "target_identity_count": 2,
  "total_violations": 1
}
```

---

## Security

* **HTTPS Only**: Non-HTTPS feed URLs are refused; redirects restricted to HTTPS
* **TLS Verification**: Always on (`CURLOPT_SSL_VERIFYPEER=1`, `CURLOPT_SSL_VERIFYHOST=2`); dev-only escape hatch via `IDSENTINEL_DEV_DISABLE_TLS=1` (never persist it)
* **CA Bundle**: Configure via `network.ca_bundle_path` or `IDSENTINEL_NETWORK__CA_BUNDLE_PATH`
* **Fetch Limits**: `network.max_response_mb` caps response size; `network.max_retries` bounds transient-failure retries
* **Log Hygiene**: URLs are redacted (no userinfo/query/fragment) before logging
* **Integrity Hashes**: Durable CLI runs require a 32-byte base64 HMAC key. `verify` checks every finding and the signed run manifest, including zero-finding runs. Direct library callers without a key can still produce unsigned runs, which `verify` refuses.
* **Key Generation**: `idsentinel keygen` outputs base64 key; or `openssl rand -base64 32`
* **Single Writer**: An exclusive lock file (`<db>.lock`) refuses concurrent runs

---

## Development

### Running Tests

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON -DCMAKE_TOOLCHAIN_FILE=./vcpkg/scripts/buildsystems/vcpkg.cmake
cmake --build build --config Debug
ctest --test-dir build -C Debug --output-on-failure
```
(`-C` is required on multi-config generators such as Visual Studio.)

### Code Quality

```bash
# Format
clang-format -i src/**/*.h src/**/*.cpp

# Static analysis
clang-tidy -p build src/**/*.cpp
cppcheck --enable=warning,performance,portability src/
```

### Pre-commit Hooks

```bash
pip install pre-commit
pre-commit install
```

### Documentation

```bash
doxygen Doxyfile
# Output in docs/html/
```

---

## Dependencies (vcpkg)

| Package | Purpose |
|---------|---------|
| curl | HTTPS fetch |
| sqlite3 | Database |
| openssl | TLS, HMAC, SHA-256 |
| spdlog | Structured logging |
| cli11 | CLI parsing |
| toml++ | TOML configuration |
| catch2 | Unit testing |
| nlohmann-json | JSON output (inspect) |
| fmt | Formatting |

---

## Roadmap

* [x] Attribute drift detection (name/department mismatch)
* [x] Delta reconciliation between runs
* [ ] Remediation connector (disable orphan accounts via API)
* [ ] Multi-tenancy support
* [ ] Prometheus metrics endpoint
* [ ] SIEM export (CEF, Syslog)

---

## License

MIT — see LICENSE file.
