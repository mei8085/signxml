# External signer responsibility boundary

This document describes what SignXML sends to an application-supplied signing
callback (`ExternalSigningKey`), what it does with the callback's return value,
how that return value is validated and diagnosed on failure, and where the
boundary of responsibility lies between the local library and the external
device (cloud KMS, HSM, hardware token, OS keystore, etc.).

The intent is auditability: an auditor reading a signed document, a provider
log, or an error should be able to tell which guarantees were established
locally and which must be obtained from the external device.

Source anchors are given as `file:line` relative to this repository.

---

## 1. Scope

External signing is implemented in two places:

- `signxml/external.py` — the `SigningRequest` value object and the
  `ExternalSigningKey` wrapper that calls the provider and verifies its result.
- `signxml/signer.py` — builds `SignedInfo`, computes reference digests,
  canonicalizes `SignedInfo`, invokes `ExternalSigningKey.sign()`, normalizes
  the returned signature into XMLDSig format, and embeds it as `SignatureValue`.

`XAdESSigner` inherits the same path (`signxml/xades/xades.py:151`): its
annotators add extra `Reference` elements and `DigestValue`s to `SignedInfo`
before the external callback is invoked.

The verifier (`signxml/verifier.py`) is a separate consumer. It re-checks the
embedded signature and digests and is the place where X.509 trust is
established. It is referenced here only to show that the local library also has
an independent recovery path for the provider's output.

HMAC is not supported by external signing; the algorithm/key compatibility check
rejects it before the provider is called.

---

## 2. Who does what

| Step | Performed locally by SignXML | Performed by the external device |
| --- | --- | --- |
| Choose signature method / digest method | Yes (configured on `XMLSigner`) | Must honor the requested method |
| Locate and canonicalize returned payload | Yes | No |
| Compute `Reference/DigestValue` | Yes | Never sees the payload |
| Build `SignedInfo` XML | Yes | No |
| Canonicalize `SignedInfo` to the bytes to sign | Yes | Must sign these exact bytes |
| Compute the message digest of those bytes (optional aid) | Yes (`SigningRequest.digest`) | Must not re-hash if used in digest mode |
| Apply private-key operation | No | Yes (private key stays with device) |
| Verify the result against the public key | Yes, before embedding | — |
| Convert DER→fixed-width for ECDSA/DSA and base64-encode | Yes | Must return DER for ECDSA/DSA |
| Populate `KeyInfo` (`KeyValue` / `DEREncodedKeyValue` / `X509Data`) | Yes, from the supplied public key | No |
| Check supplied cert matches the public key | Yes, at sign time | No |
| Establish certificate chain trust / validity / revocation | Verifier, or application | No |
| Authenticate to the device, enforce key policy, audit usage | No | Yes |

The library makes **no network calls of its own**. Everything beyond calling
the single callback — authentication, key identifiers, timeouts, retries,
response decoding, device-side policy and logging — belongs to the callback
(`signxml/external.py:80-84`).

---

## 3. What is actually sent to the device

### 3.1 The object

The callback receives one immutable `SigningRequest`
(`signxml/external.py:18-56`), constructed at `signxml/signer.py:310-313`:

```python
SigningRequest(signed_info_c14n, self.sign_alg, self.signature_context)
```

| Field | Type | Meaning |
| --- | --- | --- |
| `data` | `bytes` | Canonicalized `SignedInfo` — the exact octets the device must sign. `repr=False`, `frozen`. |
| `signature_algorithm` | `SignatureMethod` | XMLDSig URI for the requested scheme, including hash and (for RSA) padding family. |
| `signature_context` | `bytes` | ML-DSA context, ≤ 255 bytes; empty for all other schemes. Validated in `__post_init__` via `_validate_signature_context` (`signxml/_mldsa.py:36-43`). |

Two derived, lazily computed properties:

- `hash_algorithm` (`external.py:40-46`) — the `cryptography` hash selected by
  `signature_algorithm`. Raises `InvalidInput` for pure ML-DSA (no prehash).
- `digest` (`external.py:48-56`) — `Hash(hash_algorithm, data)`, i.e. the hash
  of the canonical `SignedInfo`, **without RSA `DigestInfo` wrapping**. It is
  the signature method's hash, independent of the document's reference
  `digest_algorithm` (the two may differ; the tests exercise SHA-512 reference
  digests with various signature hashes).

The dataclass is frozen (`FrozenInstanceError` on assignment) and `data` is
`bytes`; the callback cannot mutate the input. The payload XML tree is not
exposed at all.

### 3.2 The bytes

`data` is `SignedInfo` after the configured canonicalization method
(`signxml/signer.py:297-299`), which happens **after** all signature annotators
have run (`signer.py:294-295`). That means the device signs the final
`SignedInfo` including:

- `CanonicalizationMethod` and `SignatureMethod` (and ML-DSA
  `SignatureContext` when non-empty, `signer.py:501-508`);
- for every reference: `URI`, `Transforms`, `DigestMethod`, `DigestValue`;
- for XAdES: the extra references to `KeyInfo` and `SignedProperties`, and
  their digest values (`xades/xades.py:191-206`), whose contents include
  `SigningTime`, certificate digests, policy identifiers, etc.

The device therefore sees **metadata and digest values, not the business
payload**. Reference digests are computed locally from the canonicalized payload
(`signer.py:523-531`); the payload text never appears in `data`
(verified experimentally: `b"signed"` in the payload is absent from
`request.data`). This is both a confidentiality property and an audit point:
the device attests only to the `SignedInfo` it sees, and the library is
responsible for the correctness of every digest that `SignedInfo` carries.

A minimal captured example (RSA-SHA256, default canonicalization):

```xml
<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2006/12/xml-c14n11"></ds:CanonicalizationMethod>
  <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod>
  <ds:Reference URI="#t">
    <ds:Transforms>
      <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform>
      <ds:Transform Algorithm="http://www.w3.org/2006/12/xml-c14n11"></ds:Transform>
    </ds:Transforms>
    <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>
    <ds:DigestValue>3RmeiUAIDV+lhN3bKYAgUdZnNhZ6+xEAgBLEOe5OEuo=</ds:DigestValue>
  </ds:Reference>
</ds:SignedInfo>
```

The emitted document's `SignedInfo`, when canonicalized again with the same
method, is byte-for-byte equal to `request.data` (confirmed experimentally).
This is what makes the provider's signature checkable against the document later.

### 3.3 Choosing `data` vs `digest`

- **Message mode**: sign `request.data` directly (`request.hash_algorithm`
  selects the hash). This is the only mode for pure ML-DSA.
- **Digest mode** (cloud KMS `MessageType="DIGEST"`): sign `request.digest`
  without hashing again. Note that `request.digest` is the bare hash,
  *without* RSA `DigestInfo` wrapping (`external.py:48-56`). For RSA PKCS#1 v1.5
  the provider must therefore perform the PKCS#1 v1.5 `DigestInfo` encoding over
  the supplied digest (as e.g. AWS KMS does in `DIGEST` mode) rather than
  hashing raw data; for RSA-PSS, ECDSA and DSA the provider signs the supplied
  digest under the same scheme.

Because the callback is allowed either mode, the local verifier cannot tell
*how* the device consumed its input — it only checks that the final signature
validates under the requested scheme over `request.data`. A provider given the
digest that re-hashes it, or one given the message that signs a different
digest, both produce an `InvalidSignature` (see §5).

### 3.4 Algorithm/key coupling enforced before the call

`ExternalSigningKey._check_signature_algorithm` (`external.py:113-124`) runs
before the callback and rejects mismatches with `InvalidInput`:

- RSA key → `RSA_*` (PKCS#1 v1.5) or `*_RSA_MGF1` (PSS);
- EC key → `ECDSA_*`;
- DSA key → `DSA_*`;
- ML-DSA key → exactly the matching parameter set (`ML_DSA_44`/`65`/`87`);
- HMAC method → no public-key match, rejected.

At `XMLSigner.sign` time (`signer.py:236-251`) further checks run before any
provider call: `passphrase` may not be used, and if `cert=` is supplied its
first certificate's `SubjectPublicKeyInfo` DER must equal the external public
key's. The provider is not called when any of these fail (asserted in tests).

---

## 4. What the device must return and how it is validated

### 4.1 Expected return format

Per the `ExternalSigningKey` docstring (`external.py:69-74`):

- RSA: raw signature octets;
- ML-DSA: raw signature octets;
- ECDSA / DSA: ASN.1 DER `Dss-Sig-Value` (i.e. `cryptography`'s native output).

The callback must **not** return base64 or XML. Non-DER ECDSA/DSA returns are
rejected at the verification step.

### 4.2 Validation sequence (`external.py:126-154`)

1. **Algorithm/key compatibility** (already checked once, re-checked here).
2. **Call the provider once.** No retry, no fallback to a local key.
3. **Type check:** the result must be exactly `bytes`; `str`, `bytearray`,
   `None`, etc. raise `InvalidInput("External signer must return signature bytes")`.
4. **Cryptographic verification against the configured public key**, using the
   *requested* scheme:
   - RSA PKCS#1 v1.5 → `verify(sig, data, PKCS1v15(), hash)`;
   - RSA-PSS → `verify(sig, data, PSS(MGF1(hash), salt_length=hash.digest_size), hash)`;
   - ECDSA → `verify(sig, data, ECDSA(hash))`;
   - DSA → `verify(sig, data, hash)`;
   - ML-DSA → `verify(sig, data, signature_context)`.
   `cryptography.exceptions.InvalidSignature` and `ValueError` are wrapped as
   `signxml.InvalidSignature("External signer returned a signature that does
   not match the request and public key")` (`external.py:150-153`).
5. **Normalization** happens only after verification succeeded
   (`signer.py:332-342`):
   - RSA / ML-DSA: the provider bytes are used unchanged;
   - ECDSA / DSA: DER is decoded and re-encoded as the XMLDSig fixed-width
     `r || s` concatenation. Width is derived locally from the public key:
     `bits_to_bytes_unit(key_size)` for EC, and from the DSA `q` parameter
     (not `p`) for DSA (`signer.py:335-340`). Measured examples: a 72-byte
     P-256 DER, 138-byte P-521 DER → 132-byte XML value; 71-byte DSA DER →
     64-byte value.
6. **Base64 encode** and assign to `SignatureValue` (`signer.py:342`).

Consequence for audit: the embedded `SignatureValue` is the device bytes
verbatim for RSA and ML-DSA, but a **re-encoded** form for ECDSA/DSA. The device's
original DER byte string is *not* preserved in the XML; only its canonical
`(r, s)` encoding is. A provider-side log of the exact DER cannot be compared
byte-for-byte with the document; compare the decoded integer pair instead.

Because verification precedes embedding, an invalid provider result aborts
`sign()` and **never reaches the output document** (`external.py:133` raises
before `signer.py:342`).

### 4.3 Independent second check on consumption

When the document is later verified, `XMLVerifier` re-parses `SignedInfo`,
re-canonicalizes it (`verifier.py:573-601`), decodes `SignatureValue`
(`verifier.py:595`), and verifies with the key from the certificate/key
reference, selecting the same padding/salt policy and (for ML-DSA) the signed
`SignatureContext` (`verifier.py:174-182`, `224-229`, `234-254`). This is an
independent recovery path: even a hand-edited document is re-checked, and
reference digests are recomputed and compared (`verifier.py:750`).

For external signatures with no `cert=`, the default verification still requires
X.509 unless the caller passes `require_x509=False`; without a trusted
certificate the application must establish trust out-of-band, typically by
asserting `VerifyResult.signature_key` against the expected public key.

---

## 5. Failure diagnostics

Exception semantics are deliberately split so a caller can distinguish
*configuration/pre-flight* errors, *bad provider output*, and *provider-side*
errors.

| Situation | Exception | Message / behavior | Emitted at |
| --- | --- | --- | --- |
| Public key is not RSA/EC/DSA/ML-DSA (e.g. a private key, `None`) | `InvalidInput` | `ExternalSigningKey requires an RSA, EC, DSA, or ML-DSA public key` | `external.py:93-96` |
| `signer` is not callable | `InvalidInput` | `ExternalSigningKey requires a callable signer` | `external.py:97-98` |
| Method incompatible with key (incl. HMAC) | `InvalidInput` | `Signature method <NAME> is incompatible with the external public key` | `external.py:123-124` |
| `passphrase` passed with external key | `InvalidInput` | `passphrase cannot be used with ExternalSigningKey` | `signer.py:242-243` |
| `cert=` first certificate ≠ public key | `InvalidInput` | `The signing certificate does not match the external public key` | `signer.py:244-251` |
| Non-empty ML-DSA context on non-ML-DSA method, or context > 255 / not bytes | `InvalidInput` | `Signature context is only supported for ML-DSA signatures` / `Signature context must be bytes with a maximum length of 255` | `_mldsa.py:36-43` |
| `request.digest` or `request.hash_algorithm` accessed for pure ML-DSA | `InvalidInput` | `... requires message-mode signing` | `external.py:43-46, 53-56` |
| `key_size` accessed for ML-DSA | `InvalidInput` | `ML-DSA uses named parameter sets and has no key_size` | `external.py:107-111` |
| Callback returns non-`bytes` (`None`, `str`, `bytearray`) | `InvalidInput` | `External signer must return signature bytes` | `external.py:134-135` |
| Signature does not verify under requested scheme/key (wrong key, wrong padding, wrong PSS salt, re-hashed digest, base64-of-signature, non-DER ECDSA/DSA, wrong ML-DSA context) | `InvalidSignature` | `External signer returned a signature that does not match the request and public key` | `external.py:150-153` |
| Callback raises anything (timeout, auth failure, device error) | *unchanged* | propagates verbatim; no retry, no wrap, no fallback | `external.py:133` (call site), documented `external.py:82-84` |

Notes for triage:

- The `InvalidSignature` above is ambiguous by design: it deliberately does not
  reveal which sub-check failed (wrong key vs wrong padding vs wrong digest),
  and it chains the underlying `cryptography` exception for debugging.
- The local signature-time `InvalidSignature` is raised **during `sign()`**, not
  at verification, so a failure here means "the device did not produce a
  usable signature for this request", before any document exists.
- Provider exceptions keep their identity (`raise ... is error` in tests), so
  application-level retry/auth logic can pattern-match them.
- In these failure cases the caller's input tree is not mutated: `get_root`
  operates on a copy (`processor.py:71-74`), so a failed sign leaves the caller's
  `Element` unchanged.
- PSS salt length is enforced strictly: the PSS branch requires
  `salt_length == hash.digest_size`, so a device configured for `MAX_LENGTH`
  fails even though the signature is otherwise well-formed.

---

## 6. What the local implementation can prove

Given a successful `sign()` and the returned document, the library has
established the following **locally, by construction and by verification**:

1. **Exact signed octets.** The bytes sent to the device (`request.data`) equal
   the canonicalization of the `SignedInfo` that appears in the output. The
   device signed that `SignedInfo`, not some other serialization (subject to
   canonicalization collision resistance).
2. **Scheme correctness.** The returned signature verifies against the
   configured public key under the requested hash, padding (PKCS#1 v1.5 or
   PSS with exact salt length), or ML-DSA context. This proves the effective
   mathematical operation matched the XMLDSig method recorded in `SignatureMethod`.
   (It does not distinguish message-mode from digest-mode input; both yield the
   same valid signature, but a *wrong* digest or re-hash is detected.)
3. **Digest integrity of the payload.** All `Reference/DigestValue`s were
   computed locally over canonicalized payload and are covered by the
   signature; the device never saw the payload and cannot change them without
   breaking verification.
4. **Fail-closed embedding.** No unverified provider bytes are ever placed in
   `SignatureValue`; an invalid result aborts before XML assembly.
5. **XMLDSig encoding.** The result is base64 of either the raw bytes (RSA,
   ML-DSA) or the fixed-width `(r, s)` re-encoding (ECDSA/DSA), so a conforming
   consumer can decode it without knowing the provider's format.
6. **Key-bundle consistency (conditional).** If `cert=` was supplied, the
   signing certificate's SPKI equals the external public key; the public key
   embedded in `KeyInfo` is derived from the same `ExternalSigningKey`. On
   verification, if both `X509Data` and `KeyValue`/`DEREncodedKeyValue` are
   present, the verifier cross-checks them unless `ignore_ambiguous_key_info`
   is set (`verifier.py:382-407`).
7. **Method restriction.** Incompatible method/key combinations are rejected
   before the callback; the verifier additionally rejects methods or digest
   algorithms outside `SignatureConfiguration`.
8. **ML-DSA context binding.** A non-empty context is written into the signed
   `SignatureMethod` and passed to the device; the verifier accepts only the
   signed context (and optionally an expected value), so a device that ignored
   or altered the context is detected.

---

## 7. What the external device must guarantee

The following are **outside** what the local library can observe or prove.
They must be provided by the device, its configuration, or the application
around it, and should be captured by device-side audit trails / attestation.

1. **Private-key custody and access control.** That the key is held where
   claimed, is non-exportable, and that only authenticated, authorized callers
   can use it. The library performs no authentication and has no notion of the
   device's identity or caller identity.
2. **Identity binding.** That the supplied `public_key` (and, if used, the
   certificate) actually belongs to the enterprise signer the application
   intends. The library checks only internal consistency
   (cert SPKI == public key), not provenance of that key or certificate.
3. **Policy enforcement on the device.** That the device permits the requested
   algorithm/key usage (e.g. KMS key policy, HSM mechanism allow-list,
   `digitalSignature` vs `nonRepudiation` usage). The library proves the
   mathematical result, not that the device's policy permitted it.
4. **Freshness / anti-replay.** The library adds no nonce to `SignedInfo` by
   default. For deterministic schemes (e.g. RSA PKCS#1 v1.5) an identical
   `SignedInfo` yields an identical `SignatureValue`; a device (or intermediary)
   returning a previously produced signature over the same `SignedInfo` will
   still pass local verification. If freshness matters, either (a) require the
   device to enforce a nonce/timestamp that is carried inside signed content,
   or (b) use XAdES, whose locally generated `SigningTime` and random component
   `Id`s make `SignedInfo` unique per signature — but note the time itself is
   generated locally and is not attested by the device.
5. **Device-side time and regional/regulatory attestation.** `SigningTime` in
   XAdES is set locally (`xades/xades.py:208-211`); the device does not attest
   to it. Qualified/remote-signing timestamps or non-repudiation evidence must
   come from the device or an external TSA.
6. **Certificate trust, validity, and revocation.** These are established by
   `XMLVerifier` (chain validation, validity window, optional name check) or by
   the application out-of-band; the signing callback does not inspect the
   certificate beyond the SPKI equality check.
7. **Reliability semantics.** Timeouts, retries, idempotency, rate limits,
   token/credential refresh, and error mapping. The library calls the callback
   exactly once per signature and does not retry.
8. **Non-custody of the payload / metadata handling.** The device does receive
   `SignedInfo`, which includes reference URIs, digest values, algorithm
   identifiers, XAdES property digests, and the ML-DSA context. This may be
   sensitive metadata. The device's retention/logging policy is not controlled
   by the library.
9. **Single-use / no cross-protocol misuse of the key.** The library cannot
   observe signatures the device produces for other callers or protocols; key
   policy must restrict the key to the intended XMLDSig use.

---

## 8. Audit checklist

When reviewing a deployment that uses `ExternalSigningKey`, confirm:

- The `public_key` and, if used, `cert=` chain correspond to the enterprise
  signer, obtained/validated out-of-band.
- The callback adapter selects the device algorithm from
  `request.signature_algorithm` and rejects methods it does not support, rather
  than silently substituting.
- Digest mode uses `request.digest` without re-hashing; message mode signs
  `request.data` unchanged (no device-side re-canonicalization).
- Device policy pins the key to the expected algorithms/padding, and device
  audit logs record key ID, algorithm, digest/`SignedInfo` hash, and caller.
- If replays are in scope, either signed content carries a nonce/timestamp
  enforced by the device, or XAdES is used and the local `SigningTime` is
  accepted as the freshness source.
- On failure, the application distinguishes `InvalidInput` (pre-flight or
  malformed return type) from `InvalidSignature` (bad device output) from
  provider exceptions (device/auth/availability), and does not retry blindly.
- Verification uses `expect_config` to restrict `signature_methods` and
  `digest_algorithms`, asserts `signature_key`, and pins the expected
  `location`, per "See what is signed".

---

## 9. Code map

- `signxml/external.py:18-56` — `SigningRequest` (data, algorithm, context,
  `hash_algorithm`, `digest`).
- `signxml/external.py:59-154` — `ExternalSigningKey` (constructor guards,
  algorithm/key check, provider call, type check, cryptographic verification,
  exception wrapping).
- `signxml/signer.py:236-251` — pre-flight checks (passphrase, cert/SPKI match).
- `signxml/signer.py:294-299` — annotators then `SignedInfo` canonicalization.
- `signxml/signer.py:310-342` — external call, DER→fixed-width conversion,
  base64 embedding.
- `signxml/_mldsa.py:36-43` — signature-context validation rules.
- `signxml/verifier.py:234-254` — `SignatureContext` parsing and expected-value
  enforcement.
- `signxml/verifier.py:174-182, 224-229` — ML-DSA and RSA verification on
  consumption.
- `signxml/verifier.py:750` — reference digest recomputation and comparison.
- `signxml/xades/xades.py:163-206` — XAdES annotators and extra references
  added before signing.
