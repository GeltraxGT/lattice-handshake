"""Module-LWE toy KEM (Kyber/ML-KEM style, deliberately tiny parameters).

WARNING: EDUCATIONAL TOY. Parameters (n=64, q=3329, k=2, eta=2) are
deliberately tiny and INSECURE. Never use for real data. Not ML-KEM,
not a TLS replacement. No side-channel resistance whatsoever.

Design (binding CONTRACT.md):
  Ring R_q = Z_q[x] / (x^n + 1), n=64, q=3329, module rank k=2.
  Secrets/errors from a centred binomial distribution with eta=2.
  Matrix A expanded from a 32-byte seed via SHAKE-128 rejection sampling.
  KeyGen: s, e small; t = A.s + e; pk = seed || pack(t);
          sk = pack(s) || pk || H(pk), H = SHA3-256.
  Encaps: message m (32 bytes); r, e1, e2 small;
          u = A^T.r + e1; v = t^T.r + e2 + encode(m);
          ct = pack(u) || pack(v); ss = SHA3-256(m || H(ct)).
  Decaps: m' = decode(v - s^T.u); ss = SHA3-256(m' || H(ct)).
  Coefficients packed at 12 bits each (q < 4096), little-endian bitstream.

encode(m) packs the 256 message bits as 64 nibbles (4 bits per
coefficient), each scaled by round(q/16); decode rounds to the nearest
multiple. The decapsulation noise e^T.r + e2 - s^T.e1 has per-coefficient
standard deviation ~16 against a decode half-spacing of ~104, so honest
decapsulation failures are astronomically rare at these parameters
(measured in tests; never claimed to be zero).
"""

import hashlib
import os

# --- Parameters (toy; see module docstring) --------------------------------
N = 64            # ring degree: R_q = Z_q[x] / (x^N + 1)
Q = 3329          # coefficient modulus (same prime as Kyber/ML-KEM)
K = 2             # module rank
ETA = 2           # centred binomial parameter for secrets/errors
SEED_BYTES = 32   # public seed rho from which A is expanded
MSG_BYTES = 32    # encapsulated message m
HASH_BYTES = 32   # SHA3-256 output
COEFF_BITS = 12   # packing width per coefficient (Q < 2**12)

# --- Exact sizes, computed from the parameters (never hand-typed) ----------
POLY_BYTES = N * COEFF_BITS // 8                 # one packed polynomial
PK_BYTES = SEED_BYTES + K * POLY_BYTES           # seed || pack(t)
CT_BYTES = (K + 1) * POLY_BYTES                  # pack(u) || pack(v)
SK_BYTES = K * POLY_BYTES + PK_BYTES + HASH_BYTES  # pack(s) || pk || H(pk)
SS_BYTES = HASH_BYTES                            # SHA3-256 output

PARAMS = {
    "n": N, "q": Q, "k": K, "eta": ETA,
    "pk_bytes": PK_BYTES, "ct_bytes": CT_BYTES,
    "sk_bytes": SK_BYTES, "ss_bytes": SS_BYTES,
}


def _h(data: bytes) -> bytes:
    """H = SHA3-256 (toy KEM; see module docstring)."""
    return hashlib.sha3_256(data).digest()


# --- Polynomial arithmetic in R_q (naive, negacyclic) -----------------------

def _poly_add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def _poly_sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def _poly_mul(a, b):
    """Negacyclic product a*b in Z_q[x]/(x^N+1).

    Iterates over b's coefficients and skips zeros; in this KEM one
    operand is always small (many zero coefficients), which keeps the
    naive O(N^2) convolution fast enough for a toy.
    """
    out = [0] * N
    for j, bj in enumerate(b):
        if bj == 0:
            continue
        for i, ai in enumerate(a):
            idx = i + j
            if idx < N:
                out[idx] += ai * bj
            else:
                out[idx - N] -= ai * bj
    return [c % Q for c in out]


def _mat_vec_mul(mat, vec):
    """(mat . vec)_i = sum_j mat[i][j] * vec[j]."""
    result = []
    for row in mat:
        acc = [0] * N
        for a_ij, v_j in zip(row, vec):
            acc = _poly_add(acc, _poly_mul(a_ij, v_j))
        result.append(acc)
    return result


def _transpose(mat):
    return [[mat[j][i] for j in range(K)] for i in range(K)]


def _dot(vec_a, vec_b):
    acc = [0] * N
    for a_i, b_i in zip(vec_a, vec_b):
        acc = _poly_add(acc, _poly_mul(a_i, b_i))
    return acc


# --- Sampling ---------------------------------------------------------------

def _expand_matrix(seed: bytes):
    """Expand A (K x K polynomials) from a 32-byte seed.

    Each A[i][j] is rejection-sampled from SHAKE-128(seed || j || i):
    the stream is read as a little-endian 12-bit bitstream and values
    >= Q are rejected (Kyber-style). SHAKE output is prefix-extendable,
    so asking for a longer digest simply continues the same stream.
    """
    mat = []
    for i in range(K):
        row = []
        for j in range(K):
            coeffs = []
            stream_len = 512
            while len(coeffs) < N:
                stream = hashlib.shake_128(
                    seed + bytes([j, i])).digest(stream_len)
                acc = int.from_bytes(stream, "little")
                for pos in range(stream_len * 8 // COEFF_BITS):
                    val = (acc >> (pos * COEFF_BITS)) & ((1 << COEFF_BITS) - 1)
                    if val < Q:
                        coeffs.append(val)
                        if len(coeffs) == N:
                            break
                stream_len *= 2
            row.append(coeffs)
        mat.append(row)
    return mat


def _sample_cbd(seed: bytes, nonce: int):
    """One polynomial with centred-binomial(ETA) coefficients.

    Bits come from SHAKE-256(seed || nonce); each coefficient is
    (sum of ETA bits) - (sum of ETA bits), in [-ETA, ETA], stored mod Q.
    """
    nbits = N * 2 * ETA
    stream = hashlib.shake_256(seed + bytes([nonce])).digest(nbits // 8)
    acc = int.from_bytes(stream, "little")
    coeffs = []
    for idx in range(N):
        chunk = (acc >> (idx * 2 * ETA)) & ((1 << (2 * ETA)) - 1)
        pos = bin(chunk & ((1 << ETA) - 1)).count("1")
        neg = bin(chunk >> ETA).count("1")
        coeffs.append((pos - neg) % Q)
    return coeffs


def _sample_vec(seed: bytes, start_nonce: int):
    """K small polynomials; returns (vector, next_nonce)."""
    vec = [_sample_cbd(seed, start_nonce + i) for i in range(K)]
    return vec, start_nonce + K


# --- Packing: 12 bits per coefficient, little-endian bitstream --------------

def pack_poly(poly) -> bytes:
    """Pack one polynomial (N coefficients in [0, Q)) into POLY_BYTES."""
    if len(poly) != N:
        raise ValueError(f"polynomial must have {N} coefficients")
    acc = 0
    for idx, coeff in enumerate(poly):
        if not 0 <= coeff < (1 << COEFF_BITS):
            raise ValueError("coefficient out of packable range")
        acc |= coeff << (idx * COEFF_BITS)
    return acc.to_bytes(POLY_BYTES, "little")


def unpack_poly(data: bytes):
    """Inverse of pack_poly. Coefficients are returned as stored
    (values in [0, 4096); honest packings are always < Q)."""
    if len(data) != POLY_BYTES:
        raise ValueError(f"packed polynomial must be {POLY_BYTES} bytes")
    acc = int.from_bytes(data, "little")
    mask = (1 << COEFF_BITS) - 1
    return [(acc >> (idx * COEFF_BITS)) & mask for idx in range(N)]


def _pack_vec(vec) -> bytes:
    return b"".join(pack_poly(p) for p in vec)


def _unpack_vec(data: bytes):
    return [unpack_poly(data[i * POLY_BYTES:(i + 1) * POLY_BYTES])
            for i in range(K)]


# --- Message encode/decode: 4 bits per coefficient --------------------------

_BITS_PER_COEFF = MSG_BYTES * 8 // N  # 4


def _encode_msg(m: bytes):
    """Encode 32 message bytes as one polynomial (nibble * round(Q/16))."""
    acc = int.from_bytes(m, "little")
    scale = round(Q / (1 << _BITS_PER_COEFF))
    mask = (1 << _BITS_PER_COEFF) - 1
    return [((acc >> (i * _BITS_PER_COEFF)) & mask) * scale % Q
            for i in range(N)]


def _decode_msg(poly) -> bytes:
    """Decode by rounding each coefficient to the nearest multiple."""
    acc = 0
    levels = 1 << _BITS_PER_COEFF
    for i, coeff in enumerate(poly):
        nibble = round(coeff * levels / Q) % levels
        acc |= nibble << (i * _BITS_PER_COEFF)
    return acc.to_bytes(MSG_BYTES, "little")


# --- KEM --------------------------------------------------------------------

def keygen(coins: bytes = None):
    """Generate (pk, sk). `coins` (32 bytes) makes it deterministic
    for tests; normally leave it None to draw from os.urandom."""
    if coins is None:
        coins = os.urandom(SEED_BYTES)
    if len(coins) != SEED_BYTES:
        raise ValueError(f"coins must be {SEED_BYTES} bytes")
    # Kyber-style split: rho seeds A (public), sigma seeds s and e.
    expanded = hashlib.sha3_512(coins).digest()
    rho, sigma = expanded[:SEED_BYTES], expanded[SEED_BYTES:]
    mat_a = _expand_matrix(rho)
    s, nonce = _sample_vec(sigma, 0)
    e, _ = _sample_vec(sigma, nonce)
    t = [_poly_add(x, y) for x, y in zip(_mat_vec_mul(mat_a, s), e)]
    pk = rho + _pack_vec(t)
    sk = _pack_vec(s) + pk + _h(pk)
    return pk, sk


def encaps(pk: bytes, coins: bytes = None):
    """Encapsulate to `pk`; returns (ct, shared_secret).

    `coins` (32 bytes) is the message m itself and makes encapsulation
    deterministic for tests; the small polynomials r, e1, e2 are then
    derived from SHAKE-256(m || H(pk)), Kyber-style. Normally leave
    `coins` None so m is drawn from os.urandom.
    """
    if len(pk) != PK_BYTES:
        raise ValueError(f"public key must be {PK_BYTES} bytes")
    if coins is None:
        coins = os.urandom(MSG_BYTES)
    if len(coins) != MSG_BYTES:
        raise ValueError(f"coins must be {MSG_BYTES} bytes")
    m = coins
    rho = pk[:SEED_BYTES]
    t = _unpack_vec(pk[SEED_BYTES:])
    mat_a = _expand_matrix(rho)
    seed = hashlib.shake_256(m + _h(pk)).digest(SEED_BYTES)
    r, nonce = _sample_vec(seed, 0)
    e1, nonce = _sample_vec(seed, nonce)
    e2 = _sample_cbd(seed, nonce)
    u = [_poly_add(x, y)
         for x, y in zip(_mat_vec_mul(_transpose(mat_a), r), e1)]
    v = _poly_add(_poly_add(_dot(t, r), e2), _encode_msg(m))
    ct = _pack_vec(u) + pack_poly(v)
    return ct, _h(m + _h(ct))


def decaps(sk: bytes, ct: bytes) -> bytes:
    """Decapsulate `ct` with `sk`; returns the shared secret.

    No re-encryption (FO) check: the contract makes it optional, and
    the ss = SHA3-256(m' || H(ct)) binding already gives implicit-
    rejection flavour -- a tampered ciphertext yields an unrelated
    secret rather than an error. Toy only; see module docstring.
    """
    if len(sk) != SK_BYTES:
        raise ValueError(f"secret key must be {SK_BYTES} bytes")
    if len(ct) != CT_BYTES:
        raise ValueError(f"ciphertext must be {CT_BYTES} bytes")
    s = _unpack_vec(sk[:K * POLY_BYTES])
    u = _unpack_vec(ct[:K * POLY_BYTES])
    v = unpack_poly(ct[K * POLY_BYTES:])
    m_prime = _decode_msg(_poly_sub(v, _dot(s, u)))
    return _h(m_prime + _h(ct))
