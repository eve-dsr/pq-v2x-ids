# NIST SP 800-90B Entropy Source Assessment

Validation evidence for the random number generator used by
`CryptoEngine::randomBytes()` in this V2X security simulation.

## What was tested

**Source under test:** OpenSSL `RAND_bytes` → Linux kernel CRNG
(seeded by RDSEED hardware RNG, jitter-entropy, and interrupt timing
via `/dev/urandom`).

**Sample:** $2^{20}$ bytes ($8{,}388{,}608$ bits) collected via
`openssl rand -out crng_samples.bin 1048576`.

**SHA-256 of sample:** `61288aa6cab593e6e7a5e42901022d58e2ad5912ed9b4de5c0c9343756fa9800`

## Tools used

1. **Official NIST SP 800-90B reference implementation**
   (https://github.com/usnistgov/SP800-90B_EntropyAssessment) — the
   `ea_non_iid` and `ea_iid` binaries. This is the canonical tool
   NIST itself uses for FIPS 140-3 entropy-source validation.

2. **`assess_entropy.py`** — a short Python implementation of the
   four core estimators (MCV, Collision, Markov, Compression) for
   rapid sanity-checking without the build dependencies. Kept for
   reference; the NIST tool output is authoritative.

## Results summary

### NIST `ea_non_iid` (10-estimator suite, conservative non-IID bound)

| § | Estimator | Bitstring (bits/bit) | Literal (bits/byte) |
|---|-----------|----------------------|---------------------|
| 6.3.1 | Most Common Value | 0.9985 | 7.8652 |
| 6.3.2 | Collision | 0.9301 | --- |
| 6.3.3 | Markov | 0.9995 | --- |
| 6.3.4 | Compression | 0.9295 | --- |
| 6.3.5 | T-Tuple | 0.9351 | 7.3885 |
| 6.3.6 | LRS | 0.9983 | 7.9490 |
| 6.3.7 | Multi-MCW | 0.9985 | 7.9383 |
| 6.3.8 | Lag | 0.9993 | 7.9456 |
| 6.3.9 | Multi-MMC | 0.9994 | 7.9473 |
| 6.3.10 | LZ78Y | 0.9988 | 7.9473 |
| **min** | **Conservative** | **0.9295** | **7.3885** |

### NIST `ea_iid` (IID hypothesis test)

- **All 19 permutation tests PASSED** (at 19.24% of rounds; remaining
  rounds are confirmation only — the tool exits when all tests
  have passed).
- Chi-square independence: $p = 0.729$ — PASS
- Chi-square goodness-of-fit: $p = 0.988$ — PASS
- Longest repeated substring test: PASS
- **Verdict: source is IID** (samples are indistinguishable from
  independent draws from a uniform distribution).

Under the IID hypothesis, the MCV-based min-entropy estimate is:
- $H_{\min}^{\text{IID}} = 7.8652$ bits/byte ($0.9985$ bits/bit)

## Files

```
entropy_assessment/
├── README.md              ← this file
├── collect_samples.sh     ← reproducible sample collector (openssl rand)
├── crng_samples.bin       ← the 1 MiB entropy sample (binary)
├── assess_entropy.py      ← Python partial assessment (4 estimators)
├── entropy_results.txt    ← Python output
├── ea_non_iid_output.txt  ← NIST tool 10-estimator output (authoritative)
└── ea_iid_output.txt      ← NIST tool IID permutation-test output
```

## Reproducing

```bash
# Collect fresh 1 MiB of entropy (produces new random bytes each run)
bash collect_samples.sh

# Partial quick-check (no external dependencies)
python3 assess_entropy.py crng_samples.bin

# Full NIST assessment (requires libs: bzip2, divsufsort, jsoncpp, gmp, mpfr, openssl)
# Tool location: github.com/usnistgov/SP800-90B_EntropyAssessment
/path/to/SP800-90B_EntropyAssessment/cpp/ea_non_iid -v crng_samples.bin 8
/path/to/SP800-90B_EntropyAssessment/cpp/ea_iid -i -a -v crng_samples.bin 8
```

## Frequently asked questions

> *"How do you know your keys are actually random?"*
>
> Key material is sourced from OpenSSL `RAND_bytes`, backed by the
> Linux kernel CRNG (seeded by RDSEED, jitter-entropy, and
> interrupt-timing noise via `/dev/urandom`). We validated this
> source against NIST SP 800-90B using the official reference
> implementation. The 10-estimator non-IID assessment yields a
> conservative min-entropy of 7.389 bits/byte (0.929 bits/bit). The
> stronger IID hypothesis is also confirmed: the full 19-test SP
> 800-90B permutation battery passes, along with chi-square
> independence ($p=0.73$) and goodness-of-fit ($p=0.99$) tests.
> Under the IID assumption, MCV-based min-entropy is 7.865 bits/byte
> (0.998 bits/bit). Raw samples and tool outputs are archived at
> `tests/entropy_assessment/` with SHA-256 hash for independent
> verification.
