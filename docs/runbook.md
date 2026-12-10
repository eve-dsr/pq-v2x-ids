# IOAV V2X Security Simulation — Operational Runbook

## 1. Prerequisites

### System Dependencies (Ubuntu 22.04)

```bash
sudo apt-get install -y \
    build-essential libssl-dev libsqlite3-dev \
    cmake ninja-build git
```

### liboqs v0.10.1 (Post-Quantum KEM)

```bash
git clone --depth 1 --branch 0.10.1 \
    https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs
cd /tmp/liboqs && mkdir build && cd build
cmake -GNinja -DOQS_USE_OPENSSL=ON \
    -DCMAKE_INSTALL_PREFIX=$HOME/local \
    -DOQS_BUILD_ONLY_LIB=ON \
    -DOQS_MINIMAL_BUILD="KEM_kyber_768" ..
ninja && ninja install
```

### Full Simulation (optional)

- OMNeT++ 6.0.3: https://omnetpp.org/download/
- SUMO 1.21+: https://sumo.dlr.de/docs/Downloads.php
- After installing, ensure `opp_makemake` and `sumo` are on `$PATH`.

---

## 2. Building

### Unit Tests (no OMNeT++ required)

```bash
cd src/veins/modules/application/ioav/tests
make -j$(nproc) LIBOQS_PREFIX=$HOME/local
```

### Pentest Suite

```bash
make pentest LIBOQS_PREFIX=$HOME/local
```

### Benchmarks

```bash
make bench LIBOQS_PREFIX=$HOME/local        # crypto benchmarks
make bench-ids LIBOQS_PREFIX=$HOME/local    # IDS benchmarks
```

### Full Simulation

```bash
cd /path/to/veins
./configure && make -j$(nproc)
```

### Docker

```bash
docker build --target test-runner -t ioav-tests .
```

---

## 3. Running

### Unit Tests

```bash
make run                  # compact reporter
make verbose              # full output with -s
make asan                 # AddressSanitizer + UBSan
make valgrind             # valgrind leak check
```

### Pentest

```bash
make pentest              # 17 attack vector tests
```

### Benchmarks

```bash
make bench                # crypto latency (AES, X25519, Kyber, ECDSA, HKDF)
make bench-ids            # IDS pipeline latency (ML, replay, frequency)
```

### Full Simulation

```bash
# Terminal 1: Start SUMO
cd examples/veins
python3 ../../bin/veins_launchd -vv

# Terminal 2: Run simulation
cd examples/veins
../../bin/veins_run -f omnetpp.ini -u Cmdenv
```

### Docker

```bash
docker run --rm ioav-tests                                      # unit tests
docker run --rm --entrypoint /opt/ioav/bin/ioav_pentest ioav-tests  # pentest
docker run --rm --entrypoint /opt/ioav/bin/ioav_bench ioav-tests    # bench
```

### Kubernetes (Helm)

```bash
helm install ioav-sim helm/ioav-sim/
helm test ioav-sim                    # runs unit tests in cluster
```

---

## 4. Configuration Reference

### NED Parameters — IoavApp (Vehicle)

| Parameter | Type | Default | Description |
|---|---|---|---|
| `attackProbability` | double | 0.0 | Probability vehicle becomes attacker (0-1) |
| `minTrustPhase` | double | 15.0 | Min seconds before attacker reveals |
| `maxTrustPhase` | double | 50.0 | Max seconds before attacker reveals |
| `replayWindowSeconds` | double | 5.0 | V2V replay detection window |
| `replayMaxEntries` | int | 1024 | Max per-peer replay buffer entries |
| `metricsPath` | string | results/ioav_vehicle_metrics.prom | Prometheus output file |

### NED Parameters — IoavRSUApp (Roadside Unit)

| Parameter | Type | Default | Description |
|---|---|---|---|
| `dbPath` | string | results/secure_rsu.db | SQLite telemetry database |
| `enableReplayCheck` | bool | true | Enable replay detection |
| `isCore` | bool | false | Core/Edge architecture flag |
| `certDefaultValiditySeconds` | double | 3600.0 | Certificate lifetime |
| `defaultSspBitmask` | int | 7 | IEEE 1609.2 SSP permissions |
| `replayWindowSeconds` | double | 5.0 | Replay window width |
| `replayMaxEntries` | int | 1024 | Replay buffer cap |
| `metricsPath` | string | results/ioav_rsu_metrics.prom | Prometheus output file |

### IDS Constants (IdsConfig.h)

| Constant | Value | Description |
|---|---|---|
| `ML_TRAINING_PACKETS` | 200 | Mahalanobis training window |
| `ML_MAHAL_THRESHOLD` | 200.0 | Squared distance threshold |
| `ML_FEATURE_COUNT` | 4 | Feature vector dimensions |
| `ML_RETRAIN_INTERVAL` | 1000 | Online retrain interval |
| `ML_RETRAIN_WINDOW` | 200 | Sliding window for retrain |
| `ML_RETRAIN_BLEND` | 0.3 | Blend factor for concept drift |
| `PHYS_MAX_SPEED_MPS` | 50.0 | Physics veto speed limit |
| `PHYS_MAX_ACCEL_MPS2` | 10.0 | Physics veto accel limit |
| `FREQ_MAX_MSGS_PER_SEC` | 15.0 | Max message rate (Hz) |
| `TS_MAX_CLOCK_SKEW_S` | 2.0 | Max clock skew tolerance |
| `TS_MAX_STALENESS_S` | 10.0 | Max message staleness |

### SQLite Constants (SQLiteConfig.h)

| Constant | Value | Description |
|---|---|---|
| `TRANSACTION_BATCH_SIZE` | 100 | Rows per COMMIT |
| `BUSY_TIMEOUT_MS` | 5000 | Lock wait (ms) |

---

## 5. Monitoring and Observability

### Prometheus Metrics

After simulation, find `.prom` files in `results/`:
- `ioav_rsu_metrics.prom` — RSU counters
- `ioav_vehicle_metrics.prom` — Vehicle counters

Counter names (from `MetricsNames.h`):
- `ioav_witness_accepted_total`
- `ioav_witness_no_cert_total`
- `ioav_witness_cert_expired_total`
- `ioav_witness_l2_mismatch_total`
- `ioav_witness_ssp_denied_total`
- `ioav_witness_sig_invalid_total`
- `ioav_witness_replay_overflow_total`
- `ioav_witness_replay_duplicate_total`
- `ioav_ids_replay_attacks_total`

### SQLite Database

- Path: configured via `dbPath` NED parameter
- Tables: `telemetry` (per-packet), `ids_events` (detections only)
- Journal mode: WAL (write-ahead logging)
- Sidecar files: `.db-wal` and `.db-shm` must accompany the `.db` file when copying

Query examples:
```sql
-- Count blocked vehicles
SELECT vehicleId, COUNT(*) FROM ids_events GROUP BY vehicleId;

-- Attack detection timeline
SELECT time, vehicleId, eventType, details FROM ids_events ORDER BY time;
```

### OMNeT++ Result Files

- `.sca` — scalar results (summary statistics)
- `.vec` — vector results (time series)
- Location: `examples/veins/results/`

---

## 6. Troubleshooting

### No output files after simulation run

- Check that `results/` directory exists under `examples/veins/`
- Verify NED parameter paths are correct (`dbPath`, `metricsPath`)
- Check simulation reached `finish()` (not terminated early)

### liboqs link errors

```
undefined reference to `OQS_KEM_*`
```
- Verify `LIBOQS_PREFIX` points to the liboqs install directory
- Ensure liboqs was built with `-DOQS_MINIMAL_BUILD="KEM_kyber_768"`
- Check that `-loqs` appears before `-lcrypto` in link order

### SQLite "database is locked"

- WAL mode should prevent this. Check that no other process holds the DB.
- The `PRAGMA busy_timeout=5000` setting waits 5 seconds before failing.

### All witness reports rejected

1. Check SSP bitmask: `defaultSspBitmask` must include bit 2 (`SSP_WITNESS_REPORT`)
2. Check certificate validity: ensure `certDefaultValiditySeconds` covers the sim duration
3. Check L2 binding: vehicle L2 address must match cert's `l2Address`
4. Check signature: witness report signs `(vid, road, passTime, timestamp, nonce)`

### ASan reports

- Run `make asan` to reproduce
- Set `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1`
- Common patterns: use-after-free in timer cleanup, stack overflow in recursive calls

### Benchmark results are noisy

- Disable CPU frequency scaling: `echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor`
- Use `taskset -c 0` to pin to a single core
- Close background applications

---

## 7. Security Considerations

- **Key material**: ECDSA private keys and HKDF intermediates are `OPENSSL_cleanse`d in destructors
- **Certificate chain**: All certs are CA-signed; the CA signature covers `(subjectId, publicKeyDer, validFrom, validUntil, l2Address, sspBitmask)`
- **Replay protection**: Sliding-window per-peer with time-based eviction + hard cap
- **Attack coverage**: Run `make pentest` to verify all 17 attack vectors are caught
- **WAL security**: The `-wal` sidecar file may contain uncommitted data; treat it with the same access controls as the main `.db` file

---

## 8. Maintenance

### Updating liboqs version

1. Change `LIBOQS_VERSION` in `ioav-tests.yml`, `benchmarks.yml`, and `Dockerfile`
2. Rebuild liboqs: `cmake ... -DOQS_MINIMAL_BUILD="KEM_kyber_768"`
3. Bump the CI cache key (change `kyber768` suffix if needed)
4. Run full test suite + pentest

### Adding new IDS detectors

1. Add named constants to `IdsConfig.h`
2. Implement detector class in `IoavSecurity.h` / `.cc`
3. Add unit tests in `tests/`
4. Add metric counter name to `MetricsNames.h`
5. Bump `MIN_TEST_CASES` in `ioav-tests.yml`

### Adding new pentest attack vectors

1. Add test case to `pentest_attack_vectors.cc`
2. Follow pattern: positive baseline then negative assertion
3. Run `make pentest` to verify
