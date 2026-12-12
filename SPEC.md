# Lattice Handshake Protocol — Specification

> ⚠️ **EDUCATIONAL TOY — INSECURE PARAMETERS. Never use for real data.**
> This document specifies a teaching implementation of a post-quantum
> hybrid handshake. The lattice parameters are deliberately tiny and
> breakable, the implementation is pure Python with no side-channel
> resistance, and no security claim of any kind is made. It is not TLS,
> not ML-KEM, and must never protect real traffic. Real systems use
> ML-KEM-768 (FIPS 203) hybridised with X25519, e.g. the
> X25519MLKEM768 group. See §9.

Status of this document: describes the implementation in this
repository (`lattice/wire.py`, `lattice/handshake.py`, and the crypto
modules `lattice/kem.py`, `lattice/x25519.py`, `lattice/kdf.py`,
`lattice/record.py`). Where this document and the code disagree, the
code and its tests win and this document is the bug.

## Abstract

Lattice Handshake is a TLS-1.3-shaped key-exchange protocol built from
three ingredients: a simplified Module-LWE key encapsulation mechanism
(KEM) in the style of Kyber/ML-KEM at toy parameters, classical X25519
(RFC 7748), and an HKDF-SHA256 key schedule (RFC 5869) bound to a
SHA-256 transcript hash of the handshake. The default key-exchange
group is hybrid — the shared secret is the concatenation of the X25519
secret and the KEM secret — so the construction mirrors how real
deployments combine a classical and a post-quantum algorithm during
migration. The protocol includes Finished MACs in both directions and
three layers of downgrade protection (transcript binding, client
strength policy, version sentinel), and an encrypt-then-MAC record
layer (ChaCha20, RFC 8439, plus HMAC-SHA256).

## 1. Terminology

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119,
describing what this implementation does and what a reimplementation
must do to interoperate with it. They carry no security meaning here:
the parameters are insecure by design (§9).

- **KEM**: key encapsulation mechanism. `keygen` produces a public
  (encapsulation) key `pk` and secret (decapsulation) key `sk`;
  `encaps(pk)` produces a ciphertext `ct` and shared secret `ss`;
  `decaps(sk, ct)` recovers `ss`.
- **Group**: a named key-exchange algorithm suite, identified by a
  16-bit id (§4.2). In TLS these are called "supported groups"; the
  hybrid group here plays the role of a TLS key-share group.
- **Key share**: the per-handshake public value a peer sends for a
  group (X25519 public key and/or KEM public key or ciphertext).
- **Transcript**: the concatenation of every handshake frame byte, in
  order. **Transcript hash**: SHA-256 of the transcript so far.
- **Flight**: one batch of frames sent in one direction before the
  peer replies.

## 2. Parameters

### 2.1 Lattice KEM (toy Module-LWE)

| Parameter | Value | Meaning |
|---|---|---|
| `n` | 64 | ring degree; `R_q = Z_q[x]/(x^n + 1)` |
| `q` | 3329 | coefficient modulus (same prime as ML-KEM) |
| `k` | 2 | module rank (vectors of `k` polynomials) |
| `eta` | 2 | centred binomial distribution parameter for secrets/errors |
| packing | 12 bits/coefficient | `q < 4096`, little-endian bitstream |

Derived sizes (asserted in code and tests, never trusted from this
table): one packed polynomial is `64 * 12 / 8 = 96` bytes, so

| Object | Layout | Size |
|---|---|---|
| public key `pk` | `seed(32) || pack(t)`, `t` is `k` polys | 32 + 2·96 = 224 B |
| secret key `sk` | `pack(s) || pk || H(pk)` | 2·96 + 224 + 32 = 448 B |
| ciphertext `ct` | `pack(u) || pack(v)`, `u` is `k` polys, `v` is 1 | 3·96 = 288 B |
| shared secret `ss` | SHA3-256 output | 32 B |

For scale: ML-KEM-768 (FIPS 203) has a 1184-byte encapsulation key and
a 1088-byte ciphertext, with `n = 256`, `k = 3`. The toy's `n = 64,
k = 2` is what makes it breakable; the *shape* of the algorithms is
the same.

### 2.2 Classical and symmetric components

| Component | Choice |
|---|---|
| Classical key exchange | X25519 (RFC 7748), 32-byte public keys |
| Hybrid combiner | concatenation `x25519_secret || kem_secret` into HKDF |
| KDF | HKDF-SHA256 (RFC 5869) |
| Transcript hash | SHA-256 |
| Finished MAC | HMAC-SHA256 |
| Record cipher | ChaCha20 (RFC 8439), 32-byte key, 12-byte IV |
| Record MAC | HMAC-SHA256, encrypt-then-MAC |

## 3. KEM algorithms (summary)

Full detail lives in `lattice/kem.py`; this is the contract the
handshake relies on. `A` is a `k × k` matrix of polynomials expanded
deterministically from a 32-byte seed with SHAKE-128 and rejection
sampling. Secrets and errors are sampled from the centred binomial
distribution with `eta = 2`.

- **KeyGen**: sample small `s`, `e`; `t = A·s + e`.
  `pk = seed || pack(t)`; `sk = pack(s) || pk || H(pk)` where `H` is
  SHA3-256.
- **Encaps(pk)**: sample a random 32-byte message `m` and small
  `r, e1, e2`; `u = A^T·r + e1`; `v = t^T·r + e2 + encode(m)`, where
  `encode` maps message bits to `0` or `(q+1)/2` coefficients.
  `ct = pack(u) || pack(v)`; `ss = SHA3-256(m || H(ct))`.
- **Decaps(sk, ct)**: `m' = decode(v - s^T·u)`;
  `ss = SHA3-256(m' || H(ct))`. Binding `ss` to `H(ct)` is the
  implicit-rejection style of Kyber/ML-KEM: a tampered ciphertext
  yields a pseudorandom secret rather than an error, so decapsulation
  failure is indistinguishable from success until Finished fails.

Decapsulation can fail with small probability when the accumulated
noise crosses the decoding threshold; the benchmark suite measures
the empirical failure rate and reports it with an upper confidence
bound (never as "zero"). A failed decapsulation surfaces as a Finished
verification failure and an aborted handshake.

## 4. Negotiation identifiers

### 4.1 Versions

Versions are 16-bit values in the TLS style, private to this toy:

| Value | Name | Notes |
|---|---|---|
| `0x0304` | lattice-handshake 1.0 | current; the maximum this implementation speaks |
| `0x0303` | lattice-handshake 0.9 | legacy; exists so downgrade protection is testable |

### 4.2 Groups

Group ids are taken from the private-use range `0xFE00`–`0xFEFF` so
toy frames can never be confused with real TLS traffic:

| Value | Name | Key share (client) | Key share (server) | Strength |
|---|---|---|---|---|
| `0xFE01` | `x25519+lattice-toy` | X25519 pub (32) ‖ KEM pk (224) | X25519 pub (32) ‖ KEM ct (288) | 2 (strongest, default) |
| `0xFE02` | `x25519` | X25519 pub (32) | X25519 pub (32) | 1 |
| `0xFE03` | `lattice-toy` | — | — | reserved, not implemented |

Real-world analogues: X25519 is group `0x001D` in TLS; the hybrid
X25519MLKEM768 group is `0x11EC` (draft-ietf-tls-ecdhe-mlkem), with a
1216-byte client share (32 + 1184) and 1120-byte server share
(32 + 1088). The toy hybrid share is 256 bytes client / 320 bytes
server — smaller only because the lattice parameters are insecure.

## 5. Wire format

Every message is one frame: a 1-byte type, a 3-byte big-endian body
length, and the body. All integers are big-endian. Parsing is strict:
truncated frames, trailing bytes, unknown types, bodies over
65536 bytes, duplicate list entries, out-of-range counts (lists hold
1–8 entries) and key shares over 4096 bytes MUST be rejected. A parser
that silently skips bytes it does not understand is how downgrade
attacks get in.

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     type      |              length (body bytes)              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             body ...                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Message types: `1` ClientHello, `2` ServerHello, `3` Finished,
`4` ApplicationData. Type `0` is reserved and MUST be rejected.

### 5.1 ClientHello (type 1)

```
body := versions || groups || client_random || key_shares
  versions:      u8 count, then count * u16   (preference order)
  groups:        u8 count, then count * u16   (preference order)
  client_random: 32 bytes
  key_shares:    u8 count, then count * share
  share:         u16 group, u16 length, length bytes
```

The client MUST send a key share for every group it offers (unlike
TLS, there is no HelloRetryRequest in this toy), generated from one
ephemeral X25519 keypair — reused across group shares — and, if the
hybrid group is offered, one ephemeral KEM keypair. Sending shares
for all offered groups costs bytes but removes a round trip; real
hybrid deployments do the same for the predicted group.

With default offers (versions `0x0304, 0x0303`; groups `0xFE01,
0xFE02`) the ClientHello frame is 343 bytes, of which 256 are the
hybrid share. A classical-only ClientHello is 81 bytes.

### 5.2 ServerHello (type 2)

```
body := chosen_version(u16) || chosen_group(u16)
        || server_random(32) || share
  share: u16 group (MUST equal chosen_group), u16 length, bytes
```

The server chooses the highest mutually supported version and the
strongest mutually supported group for which the client sent a share
(server preference = strength order). If there is no mutual version
or group, the server aborts without sending anything. If the chosen
version is below the server's maximum supported version, the last 8
bytes of `server_random` MUST be overwritten with the downgrade
sentinel (§7). The default hybrid ServerHello frame is 364 bytes.

### 5.3 Finished (type 3)

Body is exactly 32 bytes: the verify_data, HMAC-SHA256 over the
transcript hash under the sender's finished key (§6). The server's
Finished covers `ClientHello || ServerHello`; the client's covers
`ClientHello || ServerHello || server Finished`, binding the two.
Frame size is 36 bytes.

### 5.4 ApplicationData (type 4)

Body is opaque record-layer bytes (ciphertext + MAC tag, §8), at
least 1 byte. Plaintext per record is at most 16384 bytes.

## 6. Handshake flights and key schedule

```
Client                                            Server
------                                            ------
ClientHello
  versions, groups, random,
  key shares (x25519 pub [+ KEM pk])
                        -------->
                                                  ServerHello
                                                    chosen version/group,
                                                    random [sentinel],
                                                    share (x25519 pub [+ KEM ct])
                                                  Finished
                        <--------
[verify server Finished]
Finished
                        -------->
                                                  [verify client Finished]
[ESTABLISHED]                                     [ESTABLISHED]
ApplicationData         <=======>                 ApplicationData
```

Shared secret derivation, per chosen group:

- `x25519+lattice-toy`: client decapsulates the KEM ciphertext with
  its ephemeral `sk`; server encapsulated against the client's `pk`.
  Both compute the X25519 secret. `shared = x25519_secret || kem_ss`.
- `x25519`: `shared = x25519_secret`.

Concatenation into a KDF is the standard hybrid combiner: the result
is secure if *either* component is (in a real deployment; here the
lattice half is a toy, so this is a structural demonstration only).

Key schedule. Let `TH` be the transcript hash after ServerHello
(SHA-256 over the full ClientHello and ServerHello frames, headers
included). All labels are ASCII with the prefix
`lattice-handshake/v1 `:

```
handshake_secret = HKDF(ikm=shared,           salt=TH,
                        info="lattice-handshake/v1 handshake secret", 32)
client_finished  = HKDF(handshake_secret, TH, "... client finished", 32)
server_finished  = HKDF(handshake_secret, TH, "... server finished", 32)
client_app_key   = HKDF(handshake_secret, TH, "... client app key", 32)
client_app_iv    = HKDF(handshake_secret, TH, "... client app iv",  12)
server_app_key   = HKDF(handshake_secret, TH, "... server app key", 32)
server_app_iv    = HKDF(handshake_secret, TH, "... server app iv",  12)
```

Binding `TH` as the HKDF salt at every step means the keys commit to
the exact negotiation: offered lists, chosen values, randoms and key
shares. Any in-flight modification produces different keys on the two
sides and Finished verification fails.

Finished verify_data:

```
server: HMAC-SHA256(server_finished, SHA256(CH || SH))
client: HMAC-SHA256(client_finished, SHA256(CH || SH || server Finished))
```

Verification MUST use a constant-time comparison
(`hmac.compare_digest`). Failure aborts the handshake.

### State machines

```
Client: START -> HELLO_SENT -> KEYS_DERIVED -> FINISHED_VERIFIED
        -> ESTABLISHED
Server: START -> HELLO_RECEIVED -> KEYS_DERIVED -> FINISHED_VERIFIED
        -> ESTABLISHED
Any verification failure, from any state: -> ABORTED (terminal)
```

No application data may be sent or accepted before ESTABLISHED.
Sending early is local API misuse and raises without aborting (nothing
reached the wire); receiving early is a peer protocol violation and
aborts. An ABORTED endpoint rejects every further operation.

## 7. Downgrade protection

A downgrade attack strips the strong options from the ClientHello in
flight so the peers negotiate something weaker — here, classical-only
X25519 instead of the hybrid group, or version 0.9 instead of 1.0.
Three independent layers defend against it; the test suite exercises
each one with a simulated man-in-the-middle.

**(a) Transcript binding.** The transcript hash covers the full
offered version and group lists exactly as each side saw them. If a
MITM strips the hybrid group, the server's transcript contains the
stripped ClientHello and the client's contains the original; the key
schedules diverge and the server Finished MAC does not verify on the
client. The handshake aborts even if both sides would have accepted
the weaker group. This is the same mechanism TLS 1.3 relies on.

**(b) Client strength policy.** By default the client refuses a
chosen group weaker than the strongest group it offered, aborting
before key derivation. This is stricter than TLS (where offering a
group implies willingness to use it) and makes fallback a deliberate,
explicit choice: a client that must interoperate with a
classical-only server opts in with `allow_weaker_group=True`, and
layer (a) still catches in-flight stripping in that configuration.
The default exists because silent fallback is exactly what a
post-quantum migration must not do — a peer that cannot do hybrid
should be a visible configuration decision, not a negotiation outcome.

**(c) Version sentinel.** A server that negotiates below its maximum
supported version overwrites the last 8 bytes of its random with the
fixed sentinel `LH-DOWN1` (0x4C 0x48 0x2D 0x44 0x4F 0x57 0x4E 0x31),
mirroring the TLS 1.3 downgrade sentinel (RFC 8446 §4.1.3). A client
that offered a higher version than the one chosen and sees the
sentinel aborts: the server could have done better, so something
stripped the client's offer. A genuinely legacy server (maximum
version 0.9) sends no sentinel and negotiates 0.9 cleanly.

Additionally, the client MUST abort if the server chooses a version
or group that was not offered, or if the ServerHello key-share group
does not match the chosen group.

## 8. Record layer

Application data is protected per direction with the keys/IVs from
§6: ChaCha20 (RFC 8439) encryption, then HMAC-SHA256 over the
ciphertext (encrypt-then-MAC), with the nonce formed by XORing the
direction IV with a per-direction sequence number starting at 0 and
incrementing per record. Sequence numbers are never transmitted; a
replayed or reordered record fails MAC verification under the
expected sequence number and aborts the session. This is an
educational construction — real protocols use AEAD (e.g.
ChaCha20-Poly1305) — but encrypt-then-MAC with independent keys is
the correct shape.

## 9. Security considerations

**The parameters are insecure.** `n = 64, k = 2` Module-LWE is within
reach of lattice-reduction attacks on commodity hardware; the KEM
secret must be assumed recoverable by an attacker who records the
handshake. The hybrid construction means a session is at most as
strong as its X25519 half against a classical attacker, and offers
no post-quantum protection at all. Never use this for real data.

**No side-channel resistance.** Pure-Python arithmetic is
variable-time; decapsulation, X25519 and ChaCha20 here leak through
timing and cache behaviour. Real ML-KEM implementations are
constant-time and heavily audited (FIPS 203 validation exists for a
reason).

**Decapsulation failure.** At these parameters the noise occasionally
crosses the decoding threshold and the two sides derive different
secrets; Finished then fails and the handshake aborts. The benchmark
suite reports the measured failure rate with a confidence bound.
Real ML-KEM parameters make failure cryptographically negligible
(~2^-138 for ML-KEM-768) precisely so this never happens in practice
and cannot be used as a decryption oracle.

**No authentication.** Like raw TLS key exchange without
certificates, this handshake is unauthenticated: an active MITM who
terminates both sides (rather than modifying frames in flight, which
§7 catches) is not detected. Authentication — certificates and
CertificateVerify in TLS — is out of scope for the toy.

**No 0-RTT, no resumption, no HelloRetryRequest.** Deliberately: each
omission is a place real protocols have had real bugs, and the toy's
job is to make the core flights legible.

**Why real systems use ML-KEM-768 / X25519MLKEM768.** ML-KEM
(FIPS 203, standardised from Kyber) at `n = 256, k = 3` targets
NIST security category 3 with a decade of cryptanalysis behind the
parameter choice; hybridising with X25519 hedges against a break in
either component during migration, at the cost of ~1.2 KB key shares.
This toy reproduces that architecture at 1/4 the ring degree so the
mechanics — encapsulation, transcript binding, downgrade defence —
can be read end-to-end in an afternoon.

## 10. References

- FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism
  Standard* (ML-KEM), NIST, 2024.
- RFC 8446, *The Transport Layer Security (TLS) Protocol Version
  1.3* — handshake shape, transcript hashing, downgrade sentinel
  (§4.1.3).
- RFC 7748, *Elliptic Curves for Security* — X25519.
- RFC 5869, *HMAC-based Extract-and-Expand Key Derivation Function
  (HKDF)*.
- RFC 8439, *ChaCha20 and Poly1305 for IETF Protocols* — ChaCha20.
- draft-ietf-tls-ecdhe-mlkem, *Post-quantum hybrid ECDHE-MLKEM Key
  Agreement for TLS 1.3* — X25519MLKEM768 group `0x11EC` and share
  sizes cited in §4.2.
- RFC 2119, *Key words for use in RFCs to Indicate Requirement
  Levels*.

---

*Educational toy. Insecure parameters, no security claim, never use
for real data.*
