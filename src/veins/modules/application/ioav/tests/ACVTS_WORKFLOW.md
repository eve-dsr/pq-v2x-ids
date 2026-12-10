# Connecting & Testing Against NIST ACVTS Demo

Companion to `ACVTS_SUBMISSION.md`. Protocol details below are verified
against the official ACVP wiki and spec:

- Wiki home — <https://github.com/usnistgov/ACVP/wiki>
- Credentials spec — <https://github.com/usnistgov/ACVP/wiki/Credentials-Specification-for-Accessing-ACVP>
- Protocol spec — <https://pages.nist.gov/ACVP/draft-fussell-acvp-spec.html>

Your harness already processes the vectors. You just need a thin
client to handle mTLS + TOTP + JWT + the five API calls. Ready-to-run
scripts live in `acvts_client/`.

---

## 0. Facts (from the spec — do not guess)

| Item | Value |
|---|---|
| Demo base URL | `https://demo.acvts.nist.gov/acvp/v1/` |
| Prod base URL | `https://acvts.nist.gov/acvp/v1/` |
| TLS           | Mutual TLS, your client cert is the identity |
| CSR           | **RSA 2048-bit, SHA-256** |
| TOTP          | **HMAC-SHA-256, 30-sec step, 8-digit output, leading zeros preserved** |
| Time source   | Sync clock to `time.nist.gov` |
| Auth header   | `Authorization: Bearer <JWT>` |
| Content-Type  | `application/json` |
| Envelope      | Every request/response body is `[{"acvVersion":"1.0"}, {payload}]` |
| JWT refresh   | `POST /login` with expired token + fresh TOTP |
| Credentials lifetime | 2 years |

`oathtool`'s defaults are **HMAC-SHA-1 / 6-digit**. You must force
`--totp=sha256 --digits=8` or the password will be rejected.

---

## 1. One-time setup

### 1.1 Install tools

```bash
sudo apt install -y curl jq oathtool openssl ntp
```

### 1.2 Generate a CSR and send to NIST

```bash
mkdir -p ~/.acvts && chmod 700 ~/.acvts

# 2048-bit RSA, SHA-256 — exactly what the spec mandates
openssl req -new -newkey rsa:2048 -nodes -sha256              \
    -keyout ~/.acvts/client.key                               \
    -out    ~/.acvts/client.csr                               \
    -subj "/C=US/O=YourOrg/OU=YourUnit/CN=your.name@example.com"

chmod 600 ~/.acvts/client.key
```

Email the CSR (only `client.csr`, **never** `client.key`) to:

- Demo: `acvts-demo@nist.gov` — subject `CSR REQUEST FOR ACCESS TO DEMO`
- Prod: `acvts-prod@nist.gov` — (only after Demo succeeds)

NIST replies with (a) your signed cert and (b) your TOTP seed.

### 1.3 Save credentials (never commit)

```bash
cp acvts_client/.env.example ~/.acvts/env
$EDITOR ~/.acvts/env
chmod 600 ~/.acvts/env
```

Fill in:
- `ACVTS_CERT=~/.acvts/client.crt` (the cert NIST returned)
- `ACVTS_KEY=~/.acvts/client.key`
- `ACVTS_TOTP_SEED=<base32 seed from NIST>`
- `ACVTS_BASE_URL=https://demo.acvts.nist.gov/acvp/v1`

Check your clock is accurate (TOTP is unforgiving):

```bash
sudo systemctl restart ntp
ntpdate -q time.nist.gov      # should show offset ≤ a few hundred ms
```

---

## 2. The five REST calls

| Step | HTTP | Path |
|---|---|---|
| Login    | `POST` | `/acvp/v1/login` |
| Register | `POST` | `/acvp/v1/testSessions` |
| Download | `GET`  | `/acvp/v1/testSessions/{tsId}/vectorSets/{vsId}` |
| Upload   | `POST` | `/acvp/v1/testSessions/{tsId}/vectorSets/{vsId}/results` |
| Check    | `GET`  | `/acvp/v1/testSessions/{tsId}/vectorSets/{vsId}/results` |

### 2.1 The envelope (important!)

**Every** request body and **every** response body is a two-element
JSON array:

```json
[
  {"acvVersion": "1.0"},
  { ...actual payload... }
]
```

A request without the envelope gets HTTP 400.

### 2.2 Verbatim payload shapes (from the spec)

**Login request:**
```json
[{"acvVersion":"1.0"}, {"password":"<8-digit-TOTP>"}]
```

**Login response:**
```json
[{"acvVersion":"1.0"},
 {"accessToken":"<JWT>", "largeEndpointRequired":false, "sizeConstraint":-1}]
```

**Test-session register request:**
```json
[{"acvVersion":"1.0"},
 {"isSample": false,
  "operation": "register",
  "certificateRequest": true,
  "publications": true,
  "algorithms": [ <capability objects from ACVTS_SUBMISSION.md §4> ]}]
```

**Register response:** includes a `url` field and an array of
`vectorSetUrls`. Poll each `vectorSetUrl` with GET until the server
stops returning a `retry` object and starts returning the vectors.

**Retry response (during vector generation):**
```json
[{"acvVersion":"1.0"}, {"retry": 30}]
```
→ sleep 30 seconds and try the same GET again.

---

## 3. End-to-end walkthrough

```bash
cd src/veins/modules/application/ioav/tests
source ~/.acvts/env

./acvts_client/01_login.sh      # → ~/.acvts/jwt
./acvts_client/02_register.sh   # → ~/.acvts/session.json (tsId + vectorSetUrls)
./acvts_client/03_poll.sh       # → ~/.acvts/vectors/<vsId>.req.json
./acvts_client/04_process.sh    # runs harness → ~/.acvts/vectors/<vsId>.rsp.json
./acvts_client/05_upload.sh     # POST each rsp.json back
./acvts_client/06_check.sh      # GET results, print PASS/FAIL
```

One-shot chain: `./acvts_client/run_all.sh`.

---

## 4. Expected outcome on first run

ACVTS grades each `tcId` individually. For the capabilities from
`ACVTS_SUBMISSION.md` §4 you should see all `disposition: "passed"`
per vector set because:

- AES-256-GCM output is deterministic given `(key, iv, aad, pt)`
- ECDSA sigVer is scored by the tester against a reference oracle
- ECDSA sigGen is scored by self-consistency: ACVTS re-verifies your
  `(r, s)` against your `(qx, qy)` and the message
- KDA-HKDF is deterministic — every byte must match SP 800-56Cr2

Partial failures almost always trace to one of these:

| Symptom | Likely cause |
|---|---|
| Every ECDSA sigGen `tcId` fails | `qx`/`qy` emitted at test level instead of group level, or not left-padded to 32 bytes |
| Some AES-GCM vectors fail | `iv` pulled from response's `enc.iv` instead of the request's `iv` (harness is correct — double-check your capability declares `ivGen: "external"`) |
| HKDF vectors fail only for specific `l` | `l` is bit-length in the ACVP wire format; the harness divides by 8 before calling `hkdfExpand` — verify ACVTS's `l` matches |
| Vector sets flagged `error` (not `failed`) | Your response JSON is malformed; check that every request used the `[{"acvVersion":"1.0"}, {...}]` envelope |

---

## 5. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `curl (35) TLS handshake failed` | Cert/key mismatch | `openssl x509 -in ~/.acvts/client.crt -noout -pubkey` and `openssl rsa -in ~/.acvts/client.key -pubout` → must match |
| `HTTP 401` on `/login` | TOTP wrong digits/algorithm | Verify `--totp=sha256 --digits=8` in `common.sh`; check `ntpdate -q time.nist.gov` |
| `HTTP 401` mid-session | JWT expired | Scripts auto-re-login when a 401 is seen |
| `HTTP 400` on any POST | Envelope missing or `acvVersion` wrong | Scripts always wrap with `jq -cn '[{acvVersion:"1.0"},$p]' --argjson p "$body"` |
| `retry` never stops | Vector generation still in progress | Polling uses the retry value; typical is 30-90 s total |
| `largeEndpointRequired: true` in login response | Session has oversize vector sets | Scripts honour `sizeConstraint` by chunked GET; see `common.sh` |

---

## 6. Honest caveats

- **Demo ≠ FIPS 140-3.** A green Demo run only proves algorithmic
  correctness. A CAVP certificate needs ACVTS **Prod**, which requires
  a CMVP-accredited lab to front the submission.
- **Credentials expire in 2 years** (per the spec). Rotate before the
  deadline or you'll lose access.
- **Demo is periodically purged.** Re-register sessions after a purge.
- `ACVTS_SUBMISSION.md` §4 registers the algorithm families the
  harness ingests JSON for. The baseline four (AES-GCM, ECDSA
  sigGen/sigVer, KDA-HKDF) were validated on tsId=722060 with
  1,011/1,011 vectors passing.

  **ML-KEM-768 (FIPS 203)** is now fully wired into the JSON
  path — both modes (`keyGen` and `encapDecap` with `encapsulation`
  / `decapsulation` functions) are dispatched via `auto` and
  bound directly to liboqs `OQS_KEM_ml_kem_768_*_derand`. The
  register heredoc in `acvts_client/02_register.sh` now ships
  two additional capability blocks so the next session request
  will pull ML-KEM vector sets. Offline regression fixtures:

  ```
  acvp_samples/mlkem_keygen_afts.req.json     (3 AFT vectors)
  acvp_samples/mlkem_encap_afts.req.json      (3 AFT vectors)
  acvp_samples/mlkem_decap_afts.req.json      (3 AFT vectors)
  ```

  End-to-end KeyGen → Encaps → Decaps round-trips locally, and
  a deterministic round-trip KAT runs inside `acvp_harness legacy`.

- **X25519** is NOT in NIST ACVP — the KAS-ECC-SSC subspec covers
  only the NIST Weierstrass/Koblitz/pseudorandom curves, not
  Curve25519. The harness therefore runs RFC 7748 §5.2 vectors
  (two base vectors, 1-step iterated, 1,000-step iterated,
  basepoint sanity) locally via `acvp_harness legacy` as CMVP-
  style KAT evidence. No ACVP submission is possible until NIST
  publishes a Curve25519 subspec.

- SHA-2 and HMAC remain indirectly exercised (KDA-HKDF requires
  a working HMAC implementation; ECDSA signing requires SHA-256).
  Direct registration would require separate `ACVP-SHA2` /
  `ACVP-HMAC` capability blocks; deferred as low-priority since
  breakage there would already surface in the 800 HKDF vectors.
