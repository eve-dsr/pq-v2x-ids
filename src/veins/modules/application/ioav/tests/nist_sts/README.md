# NIST SP 800-22 Statistical Test Suite Results

Secondary RNG-quality evidence complementing the existing SP 800-90B
entropy-source assessment under `../entropy_assessment/`.

## Source under test

**`CryptoEngine::randomBytes()`** → OpenSSL `RAND_bytes` → Linux kernel
CRNG (seeded by RDSEED hardware RNG, jitter-entropy, and interrupt
timing via `/dev/urandom`).

## What was tested

- **Sample:** `crng_1gbit.bin` — 10⁹ bits (125 MB) collected in one
  `openssl rand` call on 2026-04-23.
- **SHA-256:** `634da9b98c2e533ad61a787077ec6fb51b395886ee7366bc7254c449ee737b91`
- **Stream decomposition:** 100 streams × 10⁶ bits each (first 10⁸
  bits of sample). The remaining 112.5 MB is archived for
  reproducibility and future re-analysis.

## Tool used

**Terry Moore's fork of the official NIST SP 800-22 Rev. 1a reference
implementation** (https://github.com/terrillmoore/NIST-Statistical-Test-Suite).
Clean port of NIST's C reference code — 15 statistical tests, 188
individual test instances when the full non-overlapping template
library (148 templates) is expanded.

Cloned into `sts/`, built with `make`, ran with:

```bash
printf '0\ndata/crng_1gbit.bin\n1\n0\n100\n1\n' | ./assess 1000000
```

Menu walk-through:
```
0                      # Generator: Input File
data/crng_1gbit.bin    # File path
1                      # Apply all 15 tests
0                      # Parameter-adjust menu: 0 = accept defaults
100                    # Number of streams
1                      # Binary mode (1 byte = 8 bits)
```

Runtime: 11:10 on a single core.

## Decision rule (NIST SP 800-22 Rev. 1a §4)

A test instance passes when **both** conditions hold:

1. **Proportion of streams passing ≥ 96/100** for the 13 standard
   tests (α = 0.01 confidence-interval lower bound for 100 streams);
   **≥ 52/55** for the random-excursions tests (where only streams
   with ≥ 500 cycles produce valid statistics per §2.14.4).
2. **Uniformity of P-values** χ² goodness-of-fit P-value ≥ 0.0001
   (§4.2.2).

## Results summary

| Test                              | Instances | Min prop | Min uniformity p | Verdict |
|-----------------------------------|:---------:|:--------:|:----------------:|:-------:|
| Frequency (Monobit)               |    1      |  98/100  |     0.2368       |  PASS   |
| Block Frequency                   |    1      |  99/100  |     0.0329       |  PASS   |
| Cumulative Sums (fwd + rev)       |    2      |  98/100  |     0.3505       |  PASS   |
| Runs                              |    1      |  99/100  |     0.5955       |  PASS   |
| Longest Run of Ones               |    1      | 100/100  |     0.1223       |  PASS   |
| Binary Matrix Rank                |    1      |  97/100  |     0.3838       |  PASS   |
| Discrete Fourier Transform (FFT)  |    1      | 100/100  |     0.7197       |  PASS   |
| Non-overlapping Template Matching |  148      |  96/100  |     0.0046       |  PASS   |
| Overlapping Template Matching     |    1      |  99/100  |     0.0252       |  PASS   |
| Maurer's Universal                |    1      |  98/100  |     0.2368       |  PASS   |
| Approximate Entropy               |    1      |  96/100  |     0.4190       |  PASS   |
| Random Excursions (8 states)      |    8      |  54/55   |     0.1816       |  PASS   |
| Random Excursions Variant (18 st) |   18      |  52/55   |     0.0428       |  PASS   |
| Serial (∇ψ² + ∇²ψ²)                |    2      |  99/100  |     0.0628       |  PASS   |
| Linear Complexity                 |    1      | 100/100  |     0.2493       |  PASS   |
| **Overall**                       | **188**   |          |                  | **188/188 PASS** |

**Verdict: all 188 test instances PASS at α = 0.01.** The output of
`CryptoEngine::randomBytes` — the same entry point that keys every
AES-GCM session, every ECDSA nonce, and every ML-KEM-768 encapsulation
seed in the V2X simulation — is statistically indistinguishable from
a uniform random binary sequence at the NIST-recommended confidence
level.

## Files

```
nist_sts/
├── README.md                         ← this file
├── crng_1gbit.bin                    ← the 10⁹-bit (125 MB) sample
├── sp800_22_finalAnalysisReport.txt  ← authoritative NIST tool output
└── sts/                              ← cloned repo (build artifacts inside)
    └── sts/
        ├── assess                    ← built binary
        ├── data/crng_1gbit.bin       ← working copy seen by assess
        └── experiments/AlgorithmTesting/
            ├── finalAnalysisReport.txt
            └── <per-test subdirs with stats.txt + results.txt>
```

## Reproducing

```bash
cd tests/nist_sts
# 1. Collect (use the stored sample for identical results, or regenerate fresh)
#    The SHA-256 check below is against the archived sample.
#
#    openssl rand -out crng_1gbit.bin 125000000   # fresh collection
sha256sum -c <<<"634da9b98c2e533ad61a787077ec6fb51b395886ee7366bc7254c449ee737b91  crng_1gbit.bin"

# 2. Clone + build (the sts/ directory is already in the repo)
cd sts && bash setup.sh && cd sts && make

# 3. Run the suite
cp ../../crng_1gbit.bin data/crng_1gbit.bin
printf '0\ndata/crng_1gbit.bin\n1\n0\n100\n1\n' | ./assess 1000000

# 4. Inspect
cat experiments/AlgorithmTesting/finalAnalysisReport.txt
```

## Relation to SP 800-90B and ACVTS

SP 800-22 is a **statistical sanity check** on the output of the whole
RNG pipeline (noise source + conditioning + DRBG). It is not mandated
for FIPS 140-3 validation — **SP 800-90B** is the binding entropy-source
standard (already completed under `../entropy_assessment/`) and
**ACVTS** is the binding algorithmic-validation standard (1,011 vectors
passed on tsId=722060 under `../../examples/veins/results/acvts_demo/`).
SP 800-22 is included as complementary evidence because academic-paper
reviewers frequently request it by name.
