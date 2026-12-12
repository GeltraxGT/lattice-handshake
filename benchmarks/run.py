"""Benchmarks for Lattice Handshake (Slice C).

WARNING: EDUCATIONAL TOY. Parameters are deliberately tiny and INSECURE.
Never use for real data. Not a TLS replacement, not ML-KEM. Latencies
below measure a pure-Python toy; they say nothing about real ML-KEM
performance and must never be quoted as such.

Measures (stdlib only):
- KeyGen / Encaps / Decaps latency, median of N trials.
- Full handshake latency (in-process, both sides) and bytes on the wire
  per flight, computed from real encoded frames.
- A size comparison table against cited reference values (X25519 share
  32 B, RFC 7748; ML-KEM-768 encapsulation key 1184 B / ciphertext
  1088 B, FIPS 203; X25519MLKEM768 hybrid share 1216 B client / 1120 B
  server, draft-ietf-tls-ecdhe-mlkem; TLS 1.3 flight sizes labelled
  approximate reference, never measured claims). Toy sizes are taken
  from the actual key/ciphertext objects produced at runtime and
  cross-checked against Slice A's size constants when present -- never
  hand-typed.
- Decapsulation failure rate over >= 2000 trials by default. Zero
  observed failures is reported as 0/N with a one-sided 95% upper
  confidence bound, never as "zero failure".

Slice A/B are imported lazily (``lattice.kem`` / ``lattice.handshake``).
If they are absent the CLI exits 2 with a clear message and prints no
numbers -- benchmarks are never fabricated. Tests inject stub crypto
through :func:`run_benchmarks` instead.

Expected Slice A interface: ``kem.keygen() -> (pk, sk)``,
``kem.encaps(pk) -> (ct, ss)``, ``kem.decaps(sk, ct) -> ss`` (tuple
order is disambiguated by object sizes, so ``(sk, pk)``/``(ss, ct)``
also work), plus optional size constants such as ``PK_BYTES`` /
``CT_BYTES`` / ``SS_BYTES``. Expected Slice B interface: see
``lattice/trace.py``.

Usage:
    python benchmarks/run.py [--trials N] [--handshake-trials N]
        [--failure-trials N] [--format both|json|table]
        [--output results.json]
"""

from __future__ import annotations

import argparse
import importlib
import json
import math
import statistics
import sys
import time
from pathlib import Path

# Allow running as `python benchmarks/run.py` from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lattice.trace import (  # noqa: E402
    REFERENCE_SIZE_ROWS,
    TOY_BANNER,
    MissingSliceError,
    drive_handshake,
    load_handshake_module,
)

X25519_SHARE_BYTES = 32  # RFC 7748 reference value
CONTRACT_MIN_FAILURE_TRIALS = 2000

_PK_CONSTANTS = ("PK_BYTES", "PUBLIC_KEY_BYTES", "EK_BYTES",
                 "ENCAPSULATION_KEY_BYTES", "PK_SIZE", "PUBLIC_KEY_SIZE")
_SK_CONSTANTS = ("SK_BYTES", "SECRET_KEY_BYTES", "DK_BYTES",
                 "DECAPSULATION_KEY_BYTES", "SK_SIZE", "SECRET_KEY_SIZE")
_CT_CONSTANTS = ("CT_BYTES", "CIPHERTEXT_BYTES", "CT_SIZE", "CIPHERTEXT_SIZE")
_SS_CONSTANTS = ("SS_BYTES", "SHARED_SECRET_BYTES", "SS_SIZE",
                 "SHARED_SECRET_SIZE")

ANALYTIC_NOISE_DISCUSSION = (
    "Analytic noise-bound discussion (approximate, assumptions stated): "
    "with the contract parameters (n=64, q=3329, k=2, centred binomial "
    "eta=2) the decryption noise per coefficient is roughly "
    "e^T r + e2 - s^T e1 plus encoding rounding. A CBD(eta=2) sample "
    "has variance eta/2 = 1, so each product term has variance ~1 and "
    "the k*n = 128-term inner products give total noise variance "
    "~257, i.e. a standard deviation of ~16, against a decode "
    "threshold of q/4 ~ 832 (>50 standard deviations). A Gaussian "
    "approximation therefore puts the failure probability far below "
    "anything an empirical run can observe; the exact tail depends on "
    "Slice A's encoding details, so no exact analytic probability is "
    "claimed here. The empirical 0/N result below is reported with an "
    "upper confidence bound, never as 'zero failure'."
)


# --------------------------------------------------------------------------
# Slice A adapter
# --------------------------------------------------------------------------

def load_kem(module_name="lattice.kem"):
    """Import Slice A KEM, or raise a clear MissingSliceError."""
    try:
        module = importlib.import_module(module_name)
    except ImportError as exc:
        raise MissingSliceError(
            "%s is not available (%s). Slice A (crypto) must be "
            "integrated before real benchmarks can run; refusing to "
            "fabricate numbers." % (module_name, exc)
        ) from exc
    for fn in ("keygen", "encaps", "decaps"):
        if not callable(getattr(module, fn, None)):
            raise MissingSliceError(
                "%s has no callable %s(); expected the contract "
                "keygen/encaps/decaps interface." % (module_name, fn))
    return module


def _split_pair(pair, what):
    if not isinstance(pair, (tuple, list)) or len(pair) != 2:
        raise MissingSliceError(
            "%s returned %r; expected a 2-tuple." % (what, type(pair).__name__))
    a, b = bytes(pair[0]), bytes(pair[1])
    return a, b


def kem_keygen(kem):
    """Return (pk, sk), disambiguating tuple order by size.

    Contract sizes make sk strictly larger than pk (sk embeds pk), so
    the longer object is the secret key either way round.
    """
    a, b = _split_pair(kem.keygen(), "kem.keygen()")
    return (a, b) if len(a) <= len(b) else (b, a)


def kem_encaps(kem, pk):
    """Return (ct, ss); the shared secret is the shorter object."""
    a, b = _split_pair(kem.encaps(pk), "kem.encaps(pk)")
    return (a, b) if len(a) >= len(b) else (b, a)


def _constant(kem, names):
    for name in names:
        value = getattr(kem, name, None)
        if isinstance(value, int):
            return value
    return None


def kem_sizes(kem):
    """Toy sizes measured from real objects, cross-checked vs constants."""
    pk, sk = kem_keygen(kem)
    ct, ss = kem_encaps(kem, pk)
    measured = {
        "public_key_bytes": len(pk),
        "secret_key_bytes": len(sk),
        "ciphertext_bytes": len(ct),
        "shared_secret_bytes": len(ss),
    }
    declared = {
        "public_key_bytes": _constant(kem, _PK_CONSTANTS),
        "secret_key_bytes": _constant(kem, _SK_CONSTANTS),
        "ciphertext_bytes": _constant(kem, _CT_CONSTANTS),
        "shared_secret_bytes": _constant(kem, _SS_CONSTANTS),
    }
    warnings = []
    for key, value in declared.items():
        if value is not None and value != measured[key]:
            warnings.append(
                "size constant for %s declares %d B but a real object "
                "is %d B" % (key, value, measured[key]))
    return measured, declared, warnings


# --------------------------------------------------------------------------
# Measurement helpers
# --------------------------------------------------------------------------

def _median_latency(fn, trials):
    """Median wall time of fn() over `trials` runs (1 warmup excluded)."""
    if trials < 1:
        raise ValueError("trials must be >= 1")
    fn()  # warmup, not counted
    samples_ns = []
    for _ in range(trials):
        start = time.perf_counter_ns()
        fn()
        samples_ns.append(time.perf_counter_ns() - start)
    samples_ms = sorted(s / 1e6 for s in samples_ns)
    return {
        "trials": trials,
        "median_ms": statistics.median(samples_ms),
        "min_ms": samples_ms[0],
        "mean_ms": statistics.fmean(samples_ms),
        "p95_ms": samples_ms[min(len(samples_ms) - 1,
                                  math.ceil(0.95 * len(samples_ms)) - 1)],
    }


def failure_rate(kem, trials):
    """Empirical decapsulation failure rate over `trials` fresh runs."""
    if trials < 1:
        raise ValueError("failure trials must be >= 1")
    failures = 0
    for _ in range(trials):
        pk, sk = kem_keygen(kem)
        ct, ss = kem_encaps(kem, pk)
        if bytes(kem.decaps(sk, ct)) != ss:
            failures += 1
    result = {
        "trials": trials,
        "failures": failures,
        "observed_rate": failures / trials,
        "below_contract_minimum": trials < CONTRACT_MIN_FAILURE_TRIALS,
        "analytic_discussion": ANALYTIC_NOISE_DISCUSSION,
    }
    if failures == 0:
        # One-sided 95% Clopper-Pearson upper bound for 0/N:
        # 1 - 0.05**(1/N)  (the "rule of three", ~3/N).
        result["upper_bound_95"] = 1.0 - 0.05 ** (1.0 / trials)
        result["summary"] = (
            "0/%d failures observed; true failure rate is below %.3g "
            "with 95%% confidence (one-sided Clopper-Pearson upper "
            "bound). This is not 'zero failure'."
            % (trials, result["upper_bound_95"]))
    else:
        # Wilson score interval, 95%.
        z = 1.959964
        p = failures / trials
        denom = 1 + z * z / trials
        centre = (p + z * z / (2 * trials)) / denom
        half = (z * math.sqrt(p * (1 - p) / trials
                              + z * z / (4 * trials * trials)) / denom)
        result["wilson_interval_95"] = [max(0.0, centre - half),
                                        min(1.0, centre + half)]
        result["summary"] = (
            "%d/%d failures observed (rate %.3g, 95%% Wilson interval "
            "[%.3g, %.3g])."
            % (failures, trials, p,
               result["wilson_interval_95"][0],
               result["wilson_interval_95"][1]))
    return result


def size_comparison(sizes):
    """Toy row measured from real objects + cited reference rows."""
    toy = {
        "name": "Lattice Handshake toy hybrid (this project, measured)",
        "kind": "measured_toy",
        "client_share_bytes": X25519_SHARE_BYTES + sizes["public_key_bytes"],
        "server_share_bytes": X25519_SHARE_BYTES + sizes["ciphertext_bytes"],
        "source": (
            "Measured at runtime: X25519 share %d B + toy KEM public "
            "key %d B (client) / ciphertext %d B (server), taken from "
            "real objects, never hand-typed. Toy parameters, insecure."
            % (X25519_SHARE_BYTES, sizes["public_key_bytes"],
               sizes["ciphertext_bytes"])),
    }
    return [toy] + [dict(row) for row in REFERENCE_SIZE_ROWS]


# --------------------------------------------------------------------------
# Top level
# --------------------------------------------------------------------------

def run_benchmarks(kem=None, client_factory=None, server_factory=None,
                   trials=50, handshake_trials=20,
                   failure_trials=CONTRACT_MIN_FAILURE_TRIALS):
    """Run all benchmarks and return the results dict (JSON-ready).

    With no arguments this lazily imports Slice A/B and raises
    MissingSliceError if they are absent. Tests inject stubs.
    """
    if kem is None:
        kem = load_kem()
    if client_factory is None or server_factory is None:
        module = load_handshake_module()
        client_factory = client_factory or module.Client
        server_factory = server_factory or module.Server

    sizes, declared, warnings = kem_sizes(kem)

    pk, sk = kem_keygen(kem)
    ct, _ss = kem_encaps(kem, pk)
    latency = {
        "keygen": _median_latency(lambda: kem.keygen(), trials),
        "encaps": _median_latency(lambda: kem.encaps(pk), trials),
        "decaps": _median_latency(lambda: kem.decaps(sk, ct), trials),
    }

    def one_handshake():
        result = drive_handshake(client_factory(), server_factory())
        if result["error"] is not None:
            raise MissingSliceError(
                "handshake aborted during benchmark: %r" % (result["error"],))
        if not result["established"]:
            raise MissingSliceError(
                "handshake did not reach ESTABLISHED during benchmark "
                "(client=%s, server=%s)"
                % (result["client_state"], result["server_state"]))
        return result

    wire = one_handshake()
    latency["handshake"] = _median_latency(one_handshake, handshake_trials)

    return {
        "schema": "lattice-handshake-benchmarks",
        "schema_version": 1,
        "toy_banner": TOY_BANNER,
        "note": (
            "Pure-Python toy measurements on this machine; not "
            "comparable to production ML-KEM implementations."),
        "kem_sizes_bytes": sizes,
        "kem_declared_size_constants": declared,
        "warnings": warnings,
        "latency_ms": latency,
        "handshake_wire": {
            "flights": wire["flights"],
            "total_bytes": wire["total_bytes"],
            "source": "computed from real encoded frames of an actual run",
        },
        "size_comparison": size_comparison(sizes),
        "decapsulation_failure_rate": failure_rate(kem, failure_trials),
    }


def format_table(results):
    lines = []
    lines.append(TOY_BANNER)
    lines.append("")
    lines.append("Lattice Handshake benchmarks (pure-Python toy, this machine)")
    lines.append("=" * 72)
    sizes = results["kem_sizes_bytes"]
    lines.append(
        "Toy KEM sizes (measured from real objects): pk %d B, sk %d B, "
        "ct %d B, ss %d B"
        % (sizes["public_key_bytes"], sizes["secret_key_bytes"],
           sizes["ciphertext_bytes"], sizes["shared_secret_bytes"]))
    for warning in results["warnings"]:
        lines.append("WARNING: " + warning)
    lines.append("")
    lines.append("Latency (median of N, ms):")
    for name, stats in results["latency_ms"].items():
        lines.append(
            "  %-10s median %9.3f ms   min %9.3f   p95 %9.3f   (N=%d)"
            % (name, stats["median_ms"], stats["min_ms"],
               stats["p95_ms"], stats["trials"]))
    lines.append("")
    lines.append("Handshake bytes on the wire (real encoded frames):")
    for flight in results["handshake_wire"]["flights"]:
        lines.append(
            "  flight %d  %-15s %6d B  (%d frame(s))"
            % (flight["flight"], flight["direction"], flight["bytes"],
               flight["frames"]))
    lines.append("  total               %6d B"
                 % results["handshake_wire"]["total_bytes"])
    lines.append("")
    lines.append("Key-share size comparison (client share / server share):")
    for row in results["size_comparison"]:
        client = ("%d B" % row["client_share_bytes"]
                  if row["client_share_bytes"] is not None else "  --  ")
        server = ("%d B" % row["server_share_bytes"]
                  if row["server_share_bytes"] is not None else "  --  ")
        lines.append("  %-46s %8s / %8s  [%s]"
                     % (row["name"], client, server, row["kind"]))
        lines.append("      %s" % row["source"])
    lines.append("")
    failure = results["decapsulation_failure_rate"]
    lines.append("Decapsulation failure rate:")
    lines.append("  " + failure["summary"])
    if failure["below_contract_minimum"]:
        lines.append(
            "  WARNING: %d trials is below the contract minimum of %d; "
            "for a reportable result re-run with --failure-trials %d."
            % (failure["trials"], CONTRACT_MIN_FAILURE_TRIALS,
               CONTRACT_MIN_FAILURE_TRIALS))
    lines.append("  " + failure["analytic_discussion"])
    lines.append("")
    lines.append(TOY_BANNER)
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Lattice Handshake benchmarks. " + TOY_BANNER)
    parser.add_argument("--trials", type=int, default=50,
                        help="latency trials per KEM operation (default 50)")
    parser.add_argument("--handshake-trials", type=int, default=20,
                        help="full-handshake latency trials (default 20)")
    parser.add_argument("--failure-trials", type=int,
                        default=CONTRACT_MIN_FAILURE_TRIALS,
                        help="decapsulation failure trials (default %d, "
                             "the contract minimum)"
                             % CONTRACT_MIN_FAILURE_TRIALS)
    parser.add_argument("--format", choices=("both", "json", "table"),
                        default="both")
    parser.add_argument("--output", default=None,
                        help="also write the JSON results to this path")
    args = parser.parse_args(argv)
    print(TOY_BANNER, file=sys.stderr)
    try:
        results = run_benchmarks(
            trials=args.trials,
            handshake_trials=args.handshake_trials,
            failure_trials=args.failure_trials)
    except MissingSliceError as exc:
        print("error: %s" % exc, file=sys.stderr)
        print("No numbers printed: benchmarks are never fabricated.",
              file=sys.stderr)
        return 2
    if args.format in ("both", "table"):
        print(format_table(results))
    if args.format in ("both", "json"):
        if args.format == "both":
            print("\n--- JSON ---")
        print(json.dumps(results, indent=2))
    if args.output:
        Path(args.output).write_text(
            json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print("wrote %s" % args.output, file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
