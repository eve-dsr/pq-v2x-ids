# Ioav security/crypto unit tests

Standalone Catch2 test suite for the V2X security and crypto code under
`src/veins/modules/application/ioav/`.

These tests build and run **without OMNeT++ or SUMO**. They link against the
header-only crypto/IDS code in the parent directory and use the vendored
Catch2 v2 header at `subprojects/veins_catch/src/catch2/catch.hpp`.

## What's covered

| File                              | Module under test                              | Test cases |
| --------------------------------- | ---------------------------------------------- | ---------- |
| `test_crypto_engine.cc`           | `CryptoEngine` — SHA-256 KATs, HMAC, X25519, AES-256-GCM (tamper / wrong-key / wrong-nonce), ECDSA P-256 incl. cross-message replay, simulated Kyber (fake-KEM negative test), base64, payload serialization, OpenSslRaii wrappers, end-to-end signed+encrypted V2X round-trip | ~39 |
| `test_hkdf.cc`                    | `CryptoEngine::hkdfExtract` RFC 5869 KAT, `hkdfExpandLabel` narrow-purpose tests (with known-bug note) | 10 |
| `test_simulated_ca.cc`            | `SimulatedCA` — issue, verify, revoke, tamper detection, CA isolation, bulk issuance | 11 |
| `test_ids_security.cc`            | `FrequencyTracker` (with 15 Hz boundary), `TimestampChecker` (with staleness/skew boundary), `DuplicateIdDetector`, `MLAnomalyDetector` incl. boundary-crossing anomaly, `NativeAIDefense` physics vetoes, `SecurityManager` replay, `IdsConfig` behavioural drift guards | 25 |
| `test_sqlite_logger.cc`           | `SQLiteLogger` — telemetry + IDS event persistence | 6 |
| `test_smart_attacker_score.cc`    | `AttackScoring::scoreTargets` — the ACTUAL function `IoavApp::selectAttackTarget` now calls | 9 |

> **Total:** 102 test cases / 499 assertions, runs in under a second.

## Requirements

- C++17 compiler (g++ ≥ 9 or clang ≥ 10)
- OpenSSL development headers (`libssl-dev`)
- SQLite3 development headers (`libsqlite3-dev`)
- GNU Make
- Optionally: `valgrind` for memory checks

On Debian/Ubuntu:

```bash
sudo apt-get install -y build-essential libssl-dev libsqlite3-dev valgrind
```

## Running

From this directory:

```bash
make            # build only
make run        # build and run with the compact reporter
make verbose    # run with -s (full output, useful for debugging)
make list       # list every test case by name
make asan       # rebuild with -fsanitize=address,undefined and run
make valgrind   # run under valgrind --leak-check=full
make clean      # remove build/ and bin/
make help       # show all targets
```

Sample run:

```text
$ make run
...
[ML-IDS] Model FROZEN. Mean=[14.4,0.24975,0.055,0.115] Threshold=200
Passed all 91 test cases with 299 assertions.
```

## Adding a new test

1. Create a new `test_<module>.cc` file in this directory.
2. Include the production header you want to test (e.g.
   `#include "crypto/CryptoEngine.h"`).
3. Add Catch2 test cases:

   ```cpp
   #include "catch2/catch.hpp"
   #include "crypto/CryptoEngine.h"

   TEST_CASE("My new test", "[crypto][mytag]") {
       REQUIRE(CryptoEngine::sha256Hex("") ==
               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
   }
   ```

4. Add the new file to the `SRCS` list in the `Makefile`.
5. Run `make run`.

> **Do not** add test cases to `test_main.cc` — that file only defines
> `CATCH_CONFIG_MAIN` so the linker pulls in the test runner once.

## Why a standalone build?

The OMNeT++ test infrastructure under `subprojects/veins_catch/Makefile`
requires a working OMNeT++ install and pulls in the entire Veins simulation
runtime. That's overkill for unit-testing the crypto and IDS code, which is
all pure C++ and doesn't depend on `cMessage`, `cModule`, `simTime()`, or any
other OMNeT++ symbol.

This standalone Makefile builds in seconds, runs in under a second, and is
the fast feedback loop you want when iterating on the security code.

## Continuous integration

`.github/workflows/ioav-tests.yml` runs this entire suite on every push and
PR that touches `src/veins/modules/application/ioav/**`. Two jobs:

- **tests** — plain build + run with the compact reporter
- **sanitize** — rebuild with AddressSanitizer + UBSan and run again

CI takes ~30 seconds end to end.
