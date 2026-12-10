# ACVTS Demo Submission Package
## IOAV V2X Cryptographic Module — NIST Algorithm Validation Package

| Field | Value |
|---|---|
| **Submission Tier** | ACVTS **Demo** (experimentation / pre-production) |
| **Module Name** | `ioav_crypto` — IOAV V2X Cryptographic Module |
| **Module Version** | 1.0.0 |
| **Module Type** | Software — header+source C++ library |
| **Submission Date** | 2026-04-14 |
| **Harness Binary** | `bin/ioav_acvp` |
| **Harness Source** | `src/veins/modules/application/ioav/tests/acvp_harness.cc` |
| **Scope** | Four ACVP algorithm families (AES-GCM, ECDSA P-256 sigGen/sigVer, KDA-HKDF) |

---

## 1. Scope and Framing

This package is intended for the **ACVTS Demo** environment. It is a submission for
algorithmic-correctness verification of an academic V2X security research
implementation — **it is not a claim for FIPS 140-3 validation**. A production
CMVP certificate requires a CMVP-accredited testing laboratory and operational
tier (ACVTS Prod), neither of which is claimed here.

The package demonstrates:

1. A working ACVP request-file → response-file processor (`ioav_acvp`),
2. Round-trip evidence against published reference vectors (RFC 5869 HKDF
   Appendix A.1), and
3. Capability registration descriptors (Section 4) ready for upload via
   `POST /acvp/v1/testSessions`.

The CryptoEngine module under test is the **same code** used by the simulation
at runtime (no test-only code paths); see Section 3.

---

## 2. Contact Information

| Role | Detail |
|---|---|
| Technical contact | `veins@local` (replace with your ACVTS-registered email before upload) |
| Organisation | Research — academic V2X security sim |
| Role in ACVTS workflow | Vendor/requester |

> **Reviewer note:** The email/organisation fields above are placeholders. Before
> submitting to ACVTS Demo, replace them with the contact details attached to
> your TOTP-seeded ACVTS account. NIST Demo-tier accounts are self-service at
> <https://demo.acvts.nist.gov/> and require the JWT + TOTP seed issued during
> onboarding.

---

## 3. Implementation Under Test (IUT)

### 3.1 Module Identity

The IUT is the `CryptoEngine` facade in the IOAV V2X simulation, together with
its `SimulatedCA`, `TlsHybridEngine`, and `HandshakeProtocol` consumers.

| File | Lines | Role |
|---|---|---|
| `crypto/CryptoEngine.h`  |  348 | Public API: AES-GCM, ECDSA, HKDF, X25519, Kyber-768 |
| `crypto/CryptoEngine.cc` | 1485 | OpenSSL/liboqs wrapper implementation |
| `crypto/CryptoResult.h`  |  167 | Errors-as-values (`Expected<T>`, `Status`) + TLS error slot |
| `crypto/SimulatedCA.cc`  |  151 | ECDSA-P256 certificate issuance / verification |
| `tls/TlsHybridEngine.cc` |  363 | Hybrid PQ-TLS 1.3 (X25519 + ML-KEM-768) |
| `tls/HandshakeProtocol.cc` |  288 | Transcript, signing, sigInput serialization |
| `tests/acvp_harness.cc`  |  999 | **THIS HARNESS** |

### 3.2 Library Dependencies

| Dependency | Version | Purpose |
|---|---|---|
| OpenSSL     | 3.0.2 (15 Mar 2022) | AES-GCM, ECDSA P-256, SHA-2, HKDF, HMAC, X25519 |
| liboqs      | 0.15.0              | ML-KEM-768 (FIPS 203) key encapsulation |
| nlohmann/json | 3.x (system)      | ACVP request/response JSON parsing |
| C++ runtime | C++17 (g++ 11.4.0)  | Standard library |

### 3.3 Operational Environment (OE)

| Element | Value |
|---|---|
| OS / kernel | Linux 5.15.0-174-generic x86_64 |
| Distribution | Ubuntu 22.04-compatible |
| Compiler | g++ (Ubuntu 11.4.0-1ubuntu1~22.04.3) 11.4.0 |
| C++ standard | -std=c++17 |
| Build flags | `-Wall -Wextra -Wshadow -O2 -g -MMD -MP` |
| Link order | `-loqs -lcrypto -lssl -lsqlite3 -lpthread` (liboqs static archive precedes `-lcrypto`) |

---

## 4. Algorithm Capability Registration

Each subsection below is a ready-to-upload ACVP **capability registration**
object. Paste each into the appropriate slot of your `POST /testSessions`
request body. Values reflect what `acvp_harness` can answer.

### 4.1 ACVP-AES-GCM

```json
{
  "algorithm": "ACVP-AES-GCM",
  "revision":  "1.0",
  "direction": ["encrypt", "decrypt"],
  "keyLen":    [256],
  "tagLen":    [128],
  "ivLen":     [96],
  "ivGen":     "external",
  "ivGenMode": "8.2.2",
  "payloadLen": [{"min": 0, "max": 65536, "increment": 8}],
  "aadLen":     [{"min": 0, "max": 65536, "increment": 8}]
}
```

**Notes on behaviour under test:**
- When `aadLen == 0`, the harness routes through the production path
  `CryptoEngine::aesGcmEncrypt / aesGcmDecrypt` (the code deployed in the V2X
  simulation). `ivGen` is `"external"` — the tester supplies the IV.
- When `aadLen > 0`, the harness dispatches to a direct OpenSSL `EVP_*` path
  because the V2X API does not expose AAD. Both paths invoke the same
  underlying OpenSSL `EVP_aes_256_gcm()` primitive; divergence, if any,
  would signal an OpenSSL defect, not an IUT defect.
- AES-128 / AES-192 compile-time support is present in the harness switch
  (`aesGcmEncryptWithAad`) but is **out of scope** for this submission — the
  V2X protocol uses AES-256 exclusively. Leave `keyLen` narrowed to `[256]`.

### 4.2 ECDSA — sigGen

```json
{
  "algorithm": "ECDSA",
  "mode":      "sigGen",
  "revision":  "1.0",
  "conformances": ["SP800-106"],
  "capabilities": [
    {
      "curve":   ["P-256"],
      "hashAlg": ["SHA2-256"]
    }
  ]
}
```

**Notes:**
- One fresh P-256 keypair is generated per test group. `qx`/`qy` are emitted
  at the group level; `r`/`s` are emitted per test, left-padded to 32 bytes.
- ECDSA nonce `k` is produced by OpenSSL per FIPS 186-4 §6.3 (non-deterministic
  RFC 6979-free path). Re-submission of the same request will produce fresh
  signatures on every run — this is spec-correct.

### 4.3 ECDSA — sigVer

```json
{
  "algorithm": "ECDSA",
  "mode":      "sigVer",
  "revision":  "1.0",
  "capabilities": [
    {
      "curve":   ["P-256"],
      "hashAlg": ["SHA2-256"]
    }
  ]
}
```

**Notes:**
- Public keys are reconstructed from `(qx, qy)` via
  `EC_POINT_set_affine_coordinates` → `EC_KEY` → `EVP_PKEY`, then validated
  with `EC_KEY_check_key` (rejects off-curve points / point-at-infinity).
- Signatures are packed from raw `(r, s)` to ASN.1 DER via `ECDSA_SIG_set0` +
  `i2d_ECDSA_SIG` before calling `CryptoEngine::verifyECDSA`.
- Tampered-signature vectors are emitted as `{"tcId": N, "testPassed": false}`.
  Parse errors (malformed pubkey, odd-length hex) are emitted as
  `{"tcId": N, "error": "..."}` — ACVTS will count these as failures.

### 4.4 KDA-HKDF

```json
{
  "algorithm": "KDA-HKDF",
  "revision":  "Sp800-56Cr2",
  "hmacAlg":   ["SHA2-256", "SHA2-384"],
  "macSaltMethods": ["default", "random"],
  "l":         {"min": 8, "max": 4096, "increment": 8},
  "z":         [{"min": 8, "max": 4096, "increment": 8}],
  "patterns":  ["Extract", "Expand", "Full"]
}
```

**Notes:**
- Vector shape is inferred from which JSON fields are present:
  - `{salt, ikm}` → Extract-only (emit `prk`).
  - `{prk, info, l}` → Expand-only (emit `okm`).
  - `{salt, ikm, info, l}` → Full (emit `prk` and `okm`).
- `l` in the ACVP wire format is **bit-length**; the harness divides by 8
  before calling `hkdfExpand(prk, info, lBytes)`.

---

### 4.5 ML-KEM-768 (FIPS 203)

Two capability blocks registered together — KeyGen is separate
from encapsulation/decapsulation per the draft-celi-acvp-ml-kem
subspec:

```json
{
  "algorithm":     "ML-KEM",
  "mode":          "keyGen",
  "revision":      "FIPS203",
  "parameterSets": ["ML-KEM-768"]
}
```

```json
{
  "algorithm":     "ML-KEM",
  "mode":          "encapDecap",
  "revision":      "FIPS203",
  "parameterSets": ["ML-KEM-768"],
  "functions":     ["encapsulation", "decapsulation"]
}
```

**Notes:**
- KeyGen AFTs supply `d` and `z` (32 bytes each). The harness
  concatenates them into a 64-byte coin buffer and calls
  `OQS_KEM_ml_kem_768_keypair_derand(pk, sk, d||z)` per FIPS 203
  §7.1 Algorithm 17. Emits `ek` (1184 B) and `dk` (2400 B).
- Encapsulation AFTs supply `ek` and `m` (32 B). The harness
  calls `OQS_KEM_ml_kem_768_encaps_derand(c, k, ek, m)` per
  §7.2 Alg 20. Emits `c` (1088 B) and `k` (32 B).
- Decapsulation AFTs supply a group-level `dk` and a per-test
  `c`. The harness routes through the production
  `CryptoEngine::kyberDecaps` path (same code the live TLS 1.3
  handshake runs) and emits `k` (32 B). Decaps is unconditionally
  deterministic per FIPS 203 §7.3; implicit rejection on malformed
  ciphertexts returns a pseudorandom `k` derived from the ML-KEM
  implicit-rejection value, not a failure status.
- **Seed material (`d`, `z`, `m`, `dk`) is OPENSSL_cleanse'd before
  it leaves per-vector scope** — CMVP mandates that KAT inputs
  identifiable as key-generation coins not linger in process
  memory once the test completes.
- Parameter sets 512 and 1024 are deliberately rejected at the
  group level ("unsupported parameterSet…"). The V2X protocol
  binds ML-KEM-768 only; accepting wider vector sets would be
  a spec drift.

Offline regression fixtures exercise all three paths:

```
acvp_samples/mlkem_keygen_afts.req.json   3 AFT tests, distinct (d,z) pairs
acvp_samples/mlkem_encap_afts.req.json    3 AFT tests, same ek, distinct m
acvp_samples/mlkem_decap_afts.req.json    3 AFT tests, group-level dk + 3 c
```

Round-trip: KeyGen tcId 2 → ek used in Encaps → c fed into Decaps
with the matching dk. All three k values recovered byte-for-byte.

---

## 5. Harness Architecture

### 5.1 Entry points

```
./bin/ioav_acvp aes-gcm       <req.json> [rsp.json]
./bin/ioav_acvp ecdsa-sigGen  <req.json> [rsp.json]
./bin/ioav_acvp ecdsa-sigVer  <req.json> [rsp.json]
./bin/ioav_acvp hkdf          <req.json> [rsp.json]
./bin/ioav_acvp auto          <req.json> [rsp.json]      # dispatch by algorithm+mode
./bin/ioav_acvp legacy                                    # hard-coded KAT self-check
./bin/ioav_acvp inventory                                 # print inventory table
```

Default `rsp.json` is `<req.json>.rsp.json` if omitted.

### 5.2 Mandatory Error-Queue Hygiene (CMVP Invariant)

A failure on Vector N **must not** contaminate Vector N+1. Every per-vector
handler is bracketed by:

```cpp
static inline void errorQueuesClear() {
    ERR_clear_error();                       // OpenSSL thread-local error queue
    IoavCrypto::clearLastCryptoError();      // CryptoEngine structured error slot
}
```

Placement:
- **Top of every per-vector handler** (before any EVP/CryptoEngine call).
- **Bottom of every per-vector handler** (belt-and-braces — exception-safe).

This is auditable in `acvp_harness.cc`:

```
$ grep -c "errorQueuesClear()" acvp_harness.cc
18
```

Every algorithm loop contains at least two calls per vector, plus additional
calls framing per-group keygen (ECDSA sigGen) and the legacy KAT subroutines.

### 5.3 Hex Encoding Rules

- **Input** (`hexToBytes`): accepts upper- or lower-case; rejects odd-length
  input with an exception (a silently-truncated hex string would produce a
  short buffer and an apparently-valid signature — a CMVP reviewer would fail
  the harness).
- **Output** (`bytesToHex`): always emits `%02X` with leading zeros preserved.
  Byte `0x01` renders as `"01"`, never `"1"`. Output is uppercase to match
  the ACVTS reference client; ACVTS is case-insensitive on input so this
  round-trips cleanly.

### 5.4 Request / Response Flow

```
                    ┌─────────────────────────┐
 ACVTS Demo  ──────▶│  request.json (vectors) │──┐
                    └─────────────────────────┘  │
                                                 ▼
                                      ┌──────────────────────┐
                                      │  acvp_harness (C++)  │
                                      │  per-vector:         │
                                      │    errorQueuesClear()│
                                      │    parse hex inputs  │
                                      │    call CryptoEngine │
                                      │    emit hex outputs  │
                                      │    errorQueuesClear()│
                                      └──────────┬───────────┘
                                                 ▼
                    ┌─────────────────────────┐
 ACVTS Demo ◀───────│ response.json (results) │
                    └─────────────────────────┘
```

---

## 6. Pre-Submission Evidence

The following was executed on the build machine before packaging this
submission. Reviewers can reproduce with the commands in Section 7.

### 6.1 Legacy KAT Self-Check

```
$ ./bin/ioav_acvp legacy
=== HKDF-SHA-256 RFC 5869 Appendix A.1 ===
PASS  RFC 5869 A.1
=== AES-256-GCM functional roundtrip ===
PASS  encrypt→decrypt, tamper detection
=== ECDSA P-256 sign/verify roundtrip ===
PASS  sign→verify, tamper rejected
ALL LEGACY KATS PASSED
```

### 6.2 JSON-Path Evidence — HKDF vs. RFC 5869 A.1

A synthetic request containing the RFC 5869 Appendix A.1 vector was processed
through the JSON path. The resulting response was compared byte-for-byte
against the published expected outputs:

| Field | Expected (RFC 5869 A.1) | Observed | Match |
|---|---|---|---|
| `prk` | `077709362C2E32DF0DDC3F0DC47BBA6390B6C73BB50F9C3122EC844AD7C2B3E5` | identical | ✓ |
| `okm` | `3CB25F25FAACD57A90434F64D0362F2A2D2D0A90CF1A5A4C5DB02D56ECC4C5BF34007208D5B887185865` | identical | ✓ |

Extract-only and Full-mode variants both pass, on both SHA-256 and SHA-384
HMAC alg selections.

### 6.3 JSON-Path Evidence — AES-GCM

| tcId | Direction | keyLen | ivLen | ptLen | aadLen | Result |
|---|---|---|---|---|---|---|
| 1 | encrypt | 256 | 96 | 72  | 0  | `ct` 9 bytes, `tag` 16 bytes |
| 2 | encrypt | 256 | 96 | 32  | 0  | `ct` 4 bytes, `tag` 16 bytes |
| 3 | encrypt | 256 | 96 | 40  | 64 | `ct` 5 bytes, `tag` 16 bytes (AAD path) |

All three vectors emitted with no operational failures. The no-AAD vectors
route through the production `CryptoEngine::aesGcmEncrypt`; the AAD vector
routes through the direct-EVP path.

### 6.4 JSON-Path Evidence — ECDSA sigGen → sigVer Round-Trip

A sigGen request with two messages produced a response containing
`qx`, `qy`, and `(r, s)` per test. The response was transformed into a sigVer
request (adding one deliberately-tampered vector) and re-submitted:

| tcId | Vector | `testPassed` |
|---|---|---|
| 1100 | valid signature from sigGen tcId 100 | `true`  |
| 1101 | valid signature from sigGen tcId 101 | `true`  |
| 9999 | tampered `s` (last byte XOR 0xFF)    | `false` |

All three emitted correctly — valid signatures verify, tampered signatures
are rejected with the mandated `testPassed: false` field.

---

## 7. Build & Reproduce

### 7.1 Environment setup

```bash
# Install OpenSSL 3.0+, g++ 11+, nlohmann/json dev
sudo apt install -y g++ libssl-dev nlohmann-json3-dev make

# Install liboqs 0.15.0 under $HOME/local (non-root prefix)
cd $HOME && git clone --branch 0.15.0 https://github.com/open-quantum-safe/liboqs
cd liboqs && cmake -S . -B build -DCMAKE_INSTALL_PREFIX=$HOME/local
cmake --build build --parallel && cmake --install build
```

### 7.2 Build the harness

```bash
cd /path/to/veins/src/veins/modules/application/ioav/tests
make build-acvp                  # produces bin/ioav_acvp
```

### 7.3 Process an ACVTS Demo request

```bash
./bin/ioav_acvp auto  ./acvts_download/testSession_<N>.json   \
                      ./acvts_upload/testSession_<N>.rsp.json
```

### 7.4 Reproduce pre-submission evidence

Sample request/response fixtures are shipped under `tests/acvp_samples/`:

```bash
./bin/ioav_acvp legacy
./bin/ioav_acvp hkdf         acvp_samples/rfc5869_and_hkdf.req.json /tmp/hkdf.rsp.json
./bin/ioav_acvp aes-gcm      acvp_samples/aesgcm_afts.req.json      /tmp/aes.rsp.json
./bin/ioav_acvp ecdsa-sigGen acvp_samples/ecdsa_siggen.req.json     /tmp/ecdsa_gen.rsp.json
./bin/ioav_acvp ecdsa-sigVer acvp_samples/ecdsa_sigver.req.json     /tmp/ecdsa_ver.rsp.json

# Compare against reference outputs shipped in the package:
diff /tmp/hkdf.rsp.json       acvp_samples/rfc5869_and_hkdf.rsp.json # HKDF is deterministic → identical
diff /tmp/aes.rsp.json        acvp_samples/aesgcm_afts.rsp.json      # AES-GCM is deterministic → identical
# ECDSA sigGen emits fresh (r, s) per run — compare structure, not bytes:
./bin/ioav_acvp ecdsa-sigVer /tmp/ecdsa_gen_as_sigver_input.json     # round-trip proves correctness
```

---

## 8. Submission Package Manifest

A minimal package ready for ACVTS Demo upload:

```
acvts_submission_v1.0.0/
├── ACVTS_SUBMISSION.md                  ← THIS DOCUMENT
├── acvp_harness.cc                      ← Source of the test harness
├── acvp_harness.sha256                  ← SHA-256 of the harness source
├── bin/
│   └── ioav_acvp                        ← Compiled harness binary
├── capabilities/
│   ├── aes_gcm_caps.json                ← Section 4.1 snippet
│   ├── ecdsa_siggen_caps.json           ← Section 4.2 snippet
│   ├── ecdsa_sigver_caps.json           ← Section 4.3 snippet
│   └── kda_hkdf_caps.json               ← Section 4.4 snippet
├── evidence/                            ← copy of tests/acvp_samples/ + logs
│   ├── legacy_kat.log                   ← Console output of `ioav_acvp legacy`
│   ├── rfc5869_and_hkdf.req.json        ← RFC 5869 A.1 + SHA-384 full-flow as ACVP JSON
│   ├── rfc5869_and_hkdf.rsp.json        ← Harness output — PRK/OKM match RFC 5869 byte-for-byte
│   ├── aesgcm_afts.req.json             ← 3 AES-GCM AFT encrypt vectors (2 no-AAD, 1 AAD)
│   ├── aesgcm_afts.rsp.json             ← Harness output
│   ├── ecdsa_siggen.req.json            ← 2 ECDSA sigGen vectors
│   ├── ecdsa_siggen.rsp.json            ← Harness output (qx/qy at group, r/s per test)
│   ├── ecdsa_sigver.req.json            ← 3 sigVer vectors (2 valid, 1 tampered)
│   └── ecdsa_sigver.rsp.json            ← Harness output (2 × testPassed:true, 1 × testPassed:false)
└── build_env/
    ├── openssl_version.txt              ← `openssl version -a`
    ├── liboqs_version.txt               ← oqsconfig.h excerpt
    └── compiler_version.txt             ← `g++ --version`
```

To generate this package locally:

```bash
OUT=acvts_submission_v1.0.0
mkdir -p $OUT/{bin,capabilities,evidence,build_env}
cp ACVTS_SUBMISSION.md $OUT/
cp acvp_harness.cc    $OUT/
sha256sum acvp_harness.cc | awk '{print $1}' > $OUT/acvp_harness.sha256
cp bin/ioav_acvp      $OUT/bin/
cp acvp_samples/*.json $OUT/evidence/
./bin/ioav_acvp legacy > $OUT/evidence/legacy_kat.log
openssl version -a > $OUT/build_env/openssl_version.txt
grep -E 'OQS_VERSION' $HOME/local/include/oqs/oqsconfig.h > $OUT/build_env/liboqs_version.txt
g++ --version > $OUT/build_env/compiler_version.txt
tar czf $OUT.tgz $OUT
```

---

## 9. Known Limitations & Honest Disclosures

These are stated so the ACVTS reviewer is not surprised:

1. **Not FIPS 140-3.** The IUT has not been evaluated by a CMVP-accredited
   laboratory. Passing ACVTS Demo validates *algorithm correctness* only — it
   does not produce a CAVP certificate or FIPS 140-3 module certificate.

2. **Single-threaded operational model.** `CryptoEngine` uses thread-local
   storage for the error slot (see `CryptoResult.h` lines 38-45). The V2X
   simulation is strictly single-threaded. Concurrent use from multiple
   threads is **unsupported** and out of scope for this submission.

3. **AES-GCM IV derivation.** In-simulation, per-message IVs are derived via
   RFC 9001 §5.3 (`baseIV XOR packetNumber`). The ACVP AFT path passes the
   tester-supplied IV directly by setting `packetNumber=0` and using the
   vector's `iv` as `baseIV`. This is a **harness wiring detail**, not a
   change to the cipher implementation.

4. **AAD path uses direct EVP.** The V2X protocol does not use AAD, so the
   production `CryptoEngine::aesGcmEncrypt` API has no AAD parameter. ACVP
   AAD-bearing vectors are handled by a parallel code path in the harness
   (`aesGcmEncryptWithAad`) that invokes the same `EVP_aes_256_gcm()` cipher
   primitive. This is documented in-source and is standard ACVP harness
   practice when the IUT's wire-format omits AAD.

5. **Out-of-scope algorithms.**

   - **SHA-256, SHA-384, HMAC-SHA-256, HMAC-SHA-384** are not directly
     registered in this submission. They are indirectly exercised by
     the KDA-HKDF vectors (which mandate working HMAC inside
     Extract+Expand) and by ECDSA sigGen/sigVer (which mandate a
     working SHA-256). Direct `ACVP-SHA2` / `ACVP-HMAC` registration
     is straightforward and deferred as a low-priority follow-up.

   - **X25519** is NOT in the NIST ACVP KAS-ECC-SSC subspec
     (draft-hammett-acvp-kas-ecc-sp800-56ar3 lists only the NIST
     Weierstrass, Koblitz, and pseudorandom curves — Curve25519 is
     absent). The harness exercises X25519 locally via RFC 7748 §5.2
     vectors (two base vectors, 1-step iterated, 1,000-step iterated,
     and a basepoint sanity check) inside `acvp_harness legacy`.
     Pending a future NIST ACVP subspec that covers Curve25519, this
     is the best available KAT evidence.

   - **ML-KEM-768** is now **in scope** (see §4.5) with keyGen,
     encapsulation, and decapsulation all dispatched through the
     JSON path and wired to the liboqs FIPS 203 derand entry points.
     A deterministic round-trip KAT also runs inside `acvp_harness
     legacy` (`runLegacyMlKemRoundtrip`) as a belt-and-braces
     regression check.

6. **ECDSA determinism.** Signatures use OpenSSL's default (non-deterministic)
   `k`. RFC 6979 deterministic ECDSA is not enabled. Repeated runs of the
   same sigGen request will produce different `(r, s)` pairs — all valid
   under FIPS 186-4 §6.3.

7. **Random ECDSA keys.** sigGen generates a fresh keypair per test group.
   If ACVTS Demo requires a specific (qx, qy) per group it will reject; in
   that case, re-run and upload both the request and response — ACVTS
   self-consistency-checks the response's `qx`/`qy` against the signatures.

---

## 10. CMVP Reviewer Checklist

Reviewers verifying this package should confirm:

- [ ] `make build-acvp` completes with warnings-only (deprecation warnings
      on OpenSSL 3.0 EC_KEY APIs are expected and match the production code).
- [ ] `./bin/ioav_acvp legacy` prints **"ALL LEGACY KATS PASSED"**.
- [ ] `grep -c errorQueuesClear acvp_harness.cc` is non-zero in every
      algorithm loop.
- [ ] The RFC 5869 A.1 PRK/OKM match byte-for-byte in `rfc5869_a1.rsp.json`
      (see Section 6.2 table).
- [ ] The tampered sigVer vector in `ecdsa_sigver.rsp.json` emits
      `"testPassed": false` (not `"error"`, not missing).
- [ ] Hex strings in responses are uppercase and always even-length
      (no leading-zero truncation).
- [ ] No file in the package writes to `/dev/urandom` or other kernel RNGs
      in a way that could leak key material — all randomness flows through
      `RAND_bytes`/`RAND_priv_bytes` via `CryptoEngine::randomBytes`.

---

## 11. References

- NIST SP 800-38D — *Recommendation for Block Cipher Modes of Operation: GCM*
- NIST FIPS 186-4 — *Digital Signature Standard (DSS)*
- NIST SP 800-56Cr2 — *Recommendation for Key-Derivation Methods in Key-Establishment Schemes*
- RFC 5869 — *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*
- RFC 8446 — *The Transport Layer Security (TLS) Protocol Version 1.3*
- NIST ACVP Protocol Spec — <https://pages.nist.gov/ACVP/>
- ACVTS Demo Onboarding — <https://github.com/usnistgov/ACVP>

---

*Submission prepared 2026-04-14 against CryptoEngine commit at HEAD of the
`veins` working tree. Rebuilds of the same commit are byte-equivalent on the
target OE (Section 3.3); ECDSA sigGen responses vary by `k`, which is
expected.*
