# IDSentinel Correctness Invariants

This document defines the formal correctness invariants that IDSentinel must uphold. Every implementation decision must be verified against these invariants.

---

## Invariant Definitions

| ID | Invariant | Enforcement Point | Status |
|----|-----------|-------------------|--------|
| **I1** | Invalid authoritative source → no reconciliation | `SourceValidator` + `CSVParser` header check | Implemented, tested |
| **I2** | Empty HR source → no reconciliation | `SourceValidator` (`allowEmpty=false`) | Implemented, tested |
| **I3** | Empty target → no reconciliation unless `--allow-empty-target` | `CLI` + `SourceValidator` | Implemented, tested |
| **I4** | Duplicate identity → no reconciliation | `SourceValidator` (`maxDuplicateRows=0`) | Implemented, tested |
| **I5** | Dry-run → zero persistent side effects | `CLI` (skips lock, `store.init()`, all writes) | Implemented, tested |
| **I6** | Invalid configuration → process refuses to start | `Config::loadConfig()` → `Result<Config>` | Implemented, tested |
| **I7** | Policy configuration determines finding severity | `Reconciler` constructor | Implemented, tested |
| **I8** | Application writes cannot update/delete evidence | `finding_evidence` guard triggers + `recursive_triggers=ON`; signed run manifest detects out-of-band changes without the key | Implemented locally; external DB admin can still drop triggers |
| **I9** | Status changes are separately auditable | `finding_status` + `finding_status_history` + `trg_status_audit` | Implemented, tested |
| **I10** | Successful CLI runs have verifiable completion | `completeRun()` and `sealRun()` commit together; `verify` requires signed manifest and key | Implemented locally; CI pending |
| **I11** | Failed/abandoned runs cannot masquerade as successful | `RunStatus::Abandoned` for stale `RUNNING` on startup | Implemented, tested |
| **I12** | CI builds and executes actual test suite | `BUILD_TESTING=ON` + `ctest -C` matrix (Release/Debug × 3 OS) | Implemented |
| **I13** | Clean checkout produces reproducible dependency graph | Pinned baseline in `vcpkg.json`, `vcpkg-configuration.json`, workflows | Implemented |
| **I14** | Documented CLI behavior matches implementation | `README` + `test_cli.cpp` integration tests | Implemented, tested |

---

## Invariant Enforcement Rules

### Source Validation (I1-I4)
- **Schema**: Every source must have required columns (`id`, `name`, `department`); header rows map by name (order-independent). The network feed must have a header; headerless local files parse positionally
- **Non-empty**: Both HR and target sources must contain at least one valid identity
- **No duplicates**: Duplicate `id` values fail reconciliation (`maxDuplicateRows=0`)
- **Malformed threshold**: Configurable ratio of malformed rows allowed (default: 5%)
- **Quotes and columns**: A misplaced quote aborts; rows with an unexpected column count are quarantined
- **Size sanity**: Target/HR size ratio outside [0.1, 10.0] aborts reconciliation, as does either source falling below `min_hr_size_percent` of its last successful size

### Configuration (I6)
- All config values validated at startup; `loadConfig()` returns `Result<Config>`
- Missing/invalid numeric values (timeout, sizes, retries) → hard error
- Malformed HMAC key → hard error (fail closed)
- Unknown enum strings (severity, log level/format) are errors

### Policy (I7)
- `PolicyConfig` from config/environment must be passed to `Reconciler`
- Severities covered: orphan, missing, and attribute-drift findings
- Severity mapping: `CRITICAL` > `HIGH` > `MEDIUM` > `LOW`

### Dry-Run (I5)
- `--dry-run` must skip ALL database initialization
- No lock acquisition, schema creation, directory creation, or file creation
- Only in-memory computation and logging

### Persistence (I8-I11)
- **Immutable evidence**: `finding_evidence` table with `BEFORE UPDATE/DELETE` guard triggers
- **Mutable status**: Separate `finding_status` table with full audit trail
- **Run lifecycle**: `RUNNING` → `SUCCESS` | `FAILED` | `ABANDONED`
- **Stale detection**: On startup, ANY `RUNNING` run (crashed predecessor) → `ABANDONED`
- **Completion proof**: `completeRun()` on a nonexistent run returns `RUN_NOT_FOUND`
- **Signed evidence**: CLI-created successful runs have a versioned HMAC manifest covering run ID, source, identity and indeterminate counts, and ordered hashes. Legacy or unsigned runs are unverifiable.
- **Run comparison**: Only successful runs are compared; an account whose source row was malformed is `UNJUDGED`, never `RESOLVED`
- **Exceptions**: `accepted_exceptions` is append-only, needs an actor, reason and expiry date, and never changes evidence
- **Single writer**: Exclusive `<db>.lock` refuses concurrent runs

### Transport (supporting I1)
- Only HTTPS feed URLs are fetched; redirects restricted to HTTPS
- Responses beyond `max_response_mb` are rejected; transient failures retried with backoff
- Logged URLs are redacted (no userinfo, query, or fragment)

### CI/CD (I12-I13)
- `BUILD_TESTING=ON` in all CI builds
- vcpkg baseline pinned to specific commit SHA
- CMake toolchain file explicitly provided
- All tests executed in CI matrix

### Documentation (I14)
- Every CLI command in README must exist and work
- Configuration examples must match actual parser
- No documented feature that isn't implemented

---

## Known Gaps

- SQLite files are not an independent trust anchor. A DB administrator with the HMAC key can rewrite and re-sign evidence; keep the key outside the database and back up or export manifests independently when stronger provenance is needed.
- Databases containing the pre-split `compliance_findings` schema are refused until an explicit migration path is provided.

---

## Verification Checklist

Each PR must verify:

- [ ] All invariants still hold
- [ ] New code has corresponding tests
- [ ] CI passes on all platforms
- [ ] README updated for any user-facing changes
- [ ] No silent fallbacks for security/compliance inputs
