# Build, test and validation guide

> **Note.** Sections 1 to 6 (prerequisites, build, unit tests, SP 800-90B, SP 800-22, ACVTS)
> apply as written. The simulation configurations of sections 7 and later (`Reviewer2`,
> 1,800 s × 30 seeds, `Alpha*`) belong to the first submission of the manuscript. The final
> evaluation (370 runs of 300 s) and the scripts that produce its tables and figures are
> listed in `README.md`. The manuscript itself is not part of this repository.

This document gets a clean machine from zero to a working build.

---

## 0. Repository layout

```
veins/                                          ← this repo
├── COPYING                                     ← upstream Veins GPL-2.0-or-later
├── README.md                                   ← entry point
├── REPRODUCE.md                                ← this file
├── examples/veins/
│   ├── omnetpp.ini                             ← all simulation configs (Reviewer2,
│   │                                              Alpha20..Alpha33, Baseline-*,
│   │                                              TauSweep-*, Ablation-*)
│   ├── config.xml                              ← default RF analogue stack (free-space α=2.0)
│   ├── config_alpha{20,25,28,30,33}.xml        ← realistic-stack RF for the alpha sweep
│   ├── hitec.sumocfg                           ← SUMO master config (begin=0, end=300, step=0.1)
│   ├── hitec.launchd.xml                       ← Veins launchd recipe
│   ├── hitec_fixed.net.xml                     ← SUMO network (Hitec City, UTM 44/WGS84)
│   ├── hitec.rou.xml                           ← Vehicle routes V1..V6
│   ├── hitec.poly.xml                          ← Visualisation polygons
│   └── run                                     ← veins_run wrapper script
├── src/veins/modules/application/ioav/         ← all custom code
│   ├── IoavApp.{ned,cc}                        ← vehicle module
│   ├── IoavRSUApp.{ned,cc}                     ← RSU module (7-layer IDS)
│   ├── IoavSecurity.{h,cc}                     ← Mahalanobis + behavioural drift
│   ├── IdsConfig.h                             ← all IDS thresholds
│   ├── attacker/
│   │   ├── AttackerBehavior.h                  ← strategy interface
│   │   └── SmartCongestionAttacker.h           ← single attacker model
│   ├── crypto/                                 ← TLS/AES/ECDSA/HKDF + ML-KEM-768
│   │   ├── CryptoEngine.{h,cc}
│   │   ├── CryptoLatency.h                     ← per-operation latency budgets
│   │   ├── ICryptoEngine.h
│   │   └── SimulatedCA.{h,cc}
│   ├── tls/, security/, identity/, app/, time/, metrics/, storage/
│   ├── messages/SecureQuicWSM.msg              ← over-the-wire packet format
│   ├── paper/
│   │   ├── ioav_v2x_security.tex               ← the paper
│   │   └── figures/                            ← rendered PDFs (regenerated)
│   ├── scripts/
│   │   ├── generate_figures.py                 ← renders all 6 paper PDFs
│   │   ├── run_baseline_sweep.sh               ← WP2.3 baseline IDS comparison
│   │   └── run_alpha_sweep.sh                  ← WP3 path-loss sensitivity
│   └── tests/
│       ├── Makefile                            ← Catch2 runner + ACVP harness build
│       ├── *.cc                                ← 28 test files, 386 cases, 60k assertions
│       ├── acvp_harness.cc                     ← ioav_acvp binary
│       ├── collect_entropy.cc                  ← ioav_entropy binary
│       ├── acvts_client/                       ← live ACVTS Demo submission tooling
│       ├── ACVTS_SUBMISSION.md                 ← Demo submission package writeup
│       ├── ACVTS_WORKFLOW.md                   ← Demo session protocol
│       ├── entropy_assessment/                 ← SP 800-90B harness + outputs
│       └── nist_sts/                           ← SP 800-22 reports (sample bin gitignored)
└── subprojects/, doc/, bin/                    ← upstream Veins
```

---

## 1. Prerequisites

Tested on **Ubuntu 22.04 LTS / 24.04 LTS**.  Other Linux distros need
equivalent packages.

### Required system packages

```bash
sudo apt update && sudo apt install -y \
    build-essential cmake git pkg-config \
    libxml2-dev zlib1g-dev qt5-qmake qtbase5-dev \
    libssl-dev libsqlite3-dev libbz2-dev \
    python3 python3-pip python3-numpy python3-matplotlib \
    sumo sumo-tools sumo-doc \
    texlive-latex-extra texlive-fonts-recommended texlive-publishers
```

### OMNeT++ 6.0.3

```bash
cd ~
wget https://github.com/omnetpp/omnetpp/releases/download/omnetpp-6.0.3/omnetpp-6.0.3-linux-x86_64.tgz
tar xzf omnetpp-6.0.3-linux-x86_64.tgz
cd omnetpp-6.0.3
./configure
make -j$(nproc)
echo 'source ~/omnetpp-6.0.3/setenv' >> ~/.bashrc
source ~/omnetpp-6.0.3/setenv
```

### OpenSSL 3.x

Ubuntu 22.04 ships OpenSSL 3.0.x by default.  Verify:

```bash
openssl version          # Expect: OpenSSL 3.0.2 (or newer)
```

### liboqs (for ML-KEM-768)

```bash
cd ~
git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git
cd liboqs && mkdir build && cd build
cmake -DCMAKE_INSTALL_PREFIX=$HOME/local \
      -DOQS_USE_OPENSSL=ON \
      -DBUILD_SHARED_LIBS=ON ..
make -j$(nproc) && make install
```

After install, `$HOME/local/include/oqs/oqs.h` and
`$HOME/local/lib/liboqs.so` should exist.

### SUMO 1.15+

```bash
sumo --version           # Expect: 1.15.0 or newer
sumo-gui --version
```

If the apt package is too old, build from source per
<https://sumo.dlr.de/docs/Installing/index.html>.

### Python deps for figure generation

```bash
pip3 install --user numpy matplotlib
```

---

## 2. Clone and build

```bash
git clone <REPO_URL> ~/veins
cd ~/veins

# Configure Veins for your system
./configure

# Build the Veins shared library
cd src
make -j$(nproc)
# Produces: ../out/clang-release/src/libveins.so
```

The build invokes `IoavApp.cc` and `IoavRSUApp.cc` automatically through the
Veins makefile.  You should see lines ending with:

```
veins/modules/application/ioav/IoavApp.cc
veins/modules/application/ioav/IoavRSUApp.cc
Creating shared library: ../out/clang-release/src/libveins.so
```

---

## 3. Run the unit-test suite (386 cases, 60 089 assertions)

```bash
cd ~/veins/src/veins/modules/application/ioav/tests
make -j$(nproc) LIBOQS_PREFIX=$HOME/local
make run
```

Expected last line:
```
Passed all 386 test cases with 60089 assertions.
```

This validates: TLS-Hybrid handshake, Mahalanobis math, Cholesky path,
attacker state machine, replay window, witness signatures, certificate
attestation, replay-window deque, frequency analyser, AES-GCM round trip,
ECDSA sign/verify, HKDF schedule, and ML-KEM-768 KAT.

### Optional ACVP harness build

```bash
make build-acvp LIBOQS_PREFIX=$HOME/local      # builds bin/ioav_acvp
./bin/ioav_acvp --help
```

### Optional entropy collector build

```bash
make build-entropy LIBOQS_PREFIX=$HOME/local   # builds bin/ioav_entropy
./bin/ioav_entropy --bytes 1048576 --output /tmp/sample.bin
```

---

## 4. SP 800-90B entropy assessment

```bash
cd ~/veins/src/veins/modules/application/ioav/tests/entropy_assessment

# 1) Collect a 1 MiB sample (fast)
../bin/ioav_entropy --bytes 1048576 --output crng_samples.bin

# 2) Run the official NIST reference tool
#    (assumes ea_iid + ea_non_iid are on PATH; otherwise build from
#    https://github.com/usnistgov/SP800-90B_EntropyAssessment)
ea_non_iid -i -a crng_samples.bin > ea_non_iid_output.txt
ea_iid     -i    crng_samples.bin > ea_iid_output.txt
```

Cross-reference the per-estimator numbers against `tab:entropy` in the
paper (T-Tuple ≈ 7.389 bits/byte conservative).

---

## 5. SP 800-22 statistical battery

```bash
cd ~/veins/src/veins/modules/application/ioav/tests/nist_sts

# 1) Collect a 1 Gbit sample (~1.5 minutes)
../bin/ioav_entropy --bytes 134217728 --output crng_1gbit.bin   # 128 MB binary

# 2) Run the reference STS implementation
#    (clone Terry Moore's clean fork)
git clone --depth 1 https://github.com/terrillmoore/NIST-Statistical-Test-Suite sts
cd sts && make
./assess 1000000 < ../crng_1gbit.bin   # 100 streams × 10^6 bits
mv finalAnalysisReport.txt ../sp800_22_finalAnalysisReport.txt
```

Cross-reference against `tab:sp80022` in the paper (14 tests, 187
instances passing at α = 0.01).

---

## 6. ACVTS Demo cryptographic validation

> **Pre-requisite**: ACVTS Demo account from NIST.  Place your
> certificate (`X.crt`) and private key (`X.key`) in
> `nist_credentials/` (gitignored — NEVER commit).

```bash
cd ~/veins/src/veins/modules/application/ioav/tests/acvts_client
./run_all.sh
```

This walks login → register capabilities → poll for vector sets →
process locally with `bin/ioav_acvp` → upload responses → check
disposition.  Expected outcome (matches paper `tab:acvp` /
`tab:acvp_reprod`): `passed: true, publishable: true, 1011 vectors`.

Detailed protocol notes in
`tests/ACVTS_WORKFLOW.md`.

---

## 7. Run a SUMO + OMNeT++ simulation

### 7.1  Start the launchd daemon (terminal 1)

```bash
~/veins/bin/veins_launchd -vv -c sumo-gui          # GUI mode
# OR for batch / headless runs:
~/veins/bin/veins_launchd -vv -c sumo
```

The daemon binds `127.0.0.1:9999`.  If the port is already in use:

```bash
pkill -f sumo-launchd       # kill any leftover Python wrapper
pkill -f veins_launchd      # kill any leftover Veins wrapper
fuser -k 9999/tcp           # last resort: force-release the port
```

### 7.2  Run a config (terminal 2)

```bash
cd ~/veins/examples/veins

# Default 300 s smoke test
./run -u Qtenv -c General                          # GUI
./run -u Cmdenv -c General                         # headless

# Reviewer2: full 1800 s × 30 seeds (use Cmdenv for batch)
./run -u Cmdenv -c Reviewer2 -r 0 --sim-time-limit=1800s
```

Available configs (full list in `omnetpp.ini`):

| Config | Purpose |
|--------|---------|
| `General` | 300 s, 6 vehicles, V6 attacker — quick smoke |
| `Reviewer2` | 1800 s × 30 seeds, full evaluation |
| `Ablation-*` | one IDS layer disabled (8 configs) |
| `Baseline-PhysicsOnly` / `-SingleThreshold` / `-MahalOnly` | comparative IDS baselines (WP2.3) |
| `TauSweep-{10,30,50,100,200,500}` | Mahalanobis threshold sweep (WP2.4) |
| `Alpha{20,25,28,30,33}` | path-loss exponent sweep (WP3, realistic RF stack) |

### 7.3  Inspect results

```bash
ls examples/veins/results/                         # *.db (SQLite IDS verdicts)
                                                   # *.prom (Prometheus counters)
                                                   # *.sca / *.vec (OMNeT++ scalars/vectors)
```

---

## 8. Reproducing the paper figures

### 8.1  Run the data-collection sweeps

```bash
cd ~/veins/src/veins/modules/application/ioav/scripts

# WP2.3 baselines (4 configs × 30 seeds × 1800 s ≈ 1–2 hours wall time)
SEEDS=30 ./run_baseline_sweep.sh

# WP3 path-loss sensitivity (5 configs × 30 seeds × 1800 s ≈ 2–3 hours)
SEEDS=30 ./run_alpha_sweep.sh
```

For a quick check:
```bash
SEEDS=3 SIM_LIMIT=180s ./run_baseline_sweep.sh    # ~10 min total
```

### 8.2  Render all 6 figures

```bash
python3 generate_figures.py
```

Outputs:
```
~/veins/src/veins/modules/application/ioav/paper/figures/
├── mahalanobis_scatter.pdf
├── roc_curve.pdf
├── confusion_matrix.pdf
├── claim_sweep.pdf
├── roc_baselines.pdf
└── propagation_pdr.pdf
```

If no sweep data is present in `results/`, the script emits
paper-consistent **synthetic** placeholders (small "synthetic
placeholder" watermark in the lower-left corner).  Once real sweep
data exists, the synthetic branches are bypassed automatically.

---

## 9. Compile the paper

```bash
cd ~/veins/src/veins/modules/application/ioav/paper
pdflatex ioav_v2x_security.tex
pdflatex ioav_v2x_security.tex          # second pass for cross-refs
# (no bibtex pass needed — bibliography is hand-managed inline)
```

Output: `ioav_v2x_security.pdf`.

### Overleaf alternative

Upload the `paper/` directory to a new Overleaf project, including the
`figures/` subfolder.  Set the main document to `ioav_v2x_security.tex`
and click **Recompile**.

---

## 10. Reproducibility verification matrix

| Section | Source-of-truth file | Expected output |
|---------|----------------------|-----------------|
| §I Abstract — 1011 ACVTS vectors | `tests/acvts_client/run_all.sh` + `summary.json` | `"passed": true, "totalVectors": 1011` |
| §IV-G Layer 6 thresholds | `IdsConfig.h` | `PHYS_MAX_SPEED_MPS = 50.0` |
| §V-A Cryptographic latency | `crypto/CryptoLatency.h` | `ECDSA_SIGN_S = 305e-6`, etc. |
| §V-B SUMO mobility | `examples/veins/hitec.rou.xml` + `hitec.sumocfg` | `<vType maxSpeed="16.67" sigma="0.5">` |
| §VI-A `tab:sumo` | `hitec.rou.xml` | 6 vehicles V1–V6 |
| §VI-A `tab:rsu` | `omnetpp.ini` | `*.numRsu = 21`; rsu[0..20].mobility positions |
| §VI-D ACVTS Demo result | `results/acvts_demo/vectors/summary.json` | tsId 722060, passed=true |
| §VI-D `tab:entropy` | `tests/entropy_assessment/ea_non_iid_output.txt` | T-Tuple = 7.388520 |
| §VI-D `tab:sp80022` | `tests/nist_sts/sp800_22_finalAnalysisReport.txt` | 14 tests applied, 187 instances |
| §VII `tab:ids_measured` | `results/General/*.db` (after running `[Config General]`) | TN=256911, TP=17 |
| §VII `fig:roc_baselines` | `results/Baseline-*_run*_rsu*.db` after sweep | AUC curves per baseline |
| §VII `fig:propagation_pdr` | `results/Alpha*_run*_rsu.prom` after sweep | PDR vs α 95% CI band |
| Unit test pass | `tests/make run` | `Passed all 386 test cases with 60089 assertions` |

---

## 11. Common gotchas

- **TraCI port conflict**: see §7.1 cleanup commands.
- **`liboqs` not found at link time**: pass `LIBOQS_PREFIX=$HOME/local` to `make`.
- **OpenSSL 1.1 instead of 3.x**: rebuild with `OPENSSL_PREFIX=` pointing at a 3.x install (Ubuntu < 22.04).
- **SUMO version drift**: the 1.15.0 network was generated by `netconvert`; re-converting from raw OSM may shift junction IDs and break route edges.  Use the committed `hitec_fixed.net.xml`.
- **First-cycle TLS retries**: vehicles spawn 2–8 s but TLS handshake may take 20–30 s under realistic RF; this is normal.

---

## 12. Citation

Until the paper is published, cite this repository:

```bibtex
@misc{autonomous_vehicles_auth_2026,
  title  = {Security in Autonomous Vehicles through
            Authentication Protocols},
  author = {Akula, Sandeep},
  year   = {2026},
  note   = {Veins/OMNeT++ research simulator with post-quantum
            hybrid TLS 1.3 (X25519 + ML-KEM-768), seven-layer
            RSU intrusion detection, and ACVTS Demo non-sample
            passing for AES-256-GCM, ECDSA P-256/SHA-256, KDA-HKDF
            (1{,}011 vectors)}
}
```

---

## 13. License

Upstream Veins is GPL-2.0-or-later (see `COPYING`).  All custom code
in `src/veins/modules/application/ioav/` inherits the same licence
unless individual files declare otherwise.  Paper text and figures
are CC-BY-SA-4.0 unless declared otherwise per the upstream
`README.txt` policy.
