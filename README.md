# Lattice Handshake

> ⚠️ **EDUCATIONAL TOY — INSECURE PARAMETERS. Never use for real data.**
> A simplified lattice-based key exchange + TLS-like handshake built to
> learn from, not to deploy. Real systems use ML-KEM (FIPS 203) hybridised
> with X25519.

Crazy Concepts "Future Stack" — what a post-quantum handshake looks like
from the inside: a Module-LWE KEM (Kyber-style, toy parameters), hybrid
X25519 + lattice key exchange, transcript hashing, Finished MACs and
downgrade protection, in pure Python stdlib.

Full protocol: [SPEC.md](SPEC.md). Demo and benchmarks land with the
integration PR.

MIT licence.
