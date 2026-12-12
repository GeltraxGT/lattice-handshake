"""Slice C tests: benchmarks, trace schema, web contract.

WARNING: EDUCATIONAL TOY. Insecure parameters; never use for real data.

Slices A/B are not in this clone, so benchmark/trace logic is tested
with stub crypto and a stub handshake injected through the public
dependency-injection points. The stubs are test doubles only -- they
are never shipped as the real implementation and their sizes/numbers
never appear in the demo or placeholder trace.
"""

import hashlib
import importlib.util
import json
import re
import unittest
from pathlib import Path
from types import SimpleNamespace

from lattice import trace as trace_mod
from lattice.trace import MissingSliceError

ROOT = Path(__file__).resolve().parent.parent


def _load_benchmarks():
    spec = importlib.util.spec_from_file_location(
        "bench_run", ROOT / "benchmarks" / "run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bench = _load_benchmarks()


# --------------------------------------------------------------------------
# Stubs (test doubles only)
# --------------------------------------------------------------------------

class StubKem:
    """Deterministic fake KEM with distinctive, non-contract sizes."""

    PK_BYTES = 40
    CT_BYTES = 36
    SS_BYTES = 32

    def __init__(self, fail_every=0):
        self.fail_every = fail_every
        self.decaps_calls = 0

    def keygen(self):
        return b"P" * self.PK_BYTES, b"S" * 72  # (pk, sk); sk embeds pk

    def encaps(self, pk):
        assert len(pk) == self.PK_BYTES
        return b"C" * self.CT_BYTES, b"K" * self.SS_BYTES  # (ct, ss)

    def decaps(self, sk, ct):
        self.decaps_calls += 1
        if self.fail_every and self.decaps_calls % self.fail_every == 0:
            return b"X" * self.SS_BYTES
        return b"K" * self.SS_BYTES


class _StubParty:
    def __init__(self, groups=None):
        self.groups = groups or ["x25519+lattice-toy", "x25519"]
        self.state = "START"
        self._transcript = hashlib.sha256()
        self.keys = {}

    def _absorb(self, frame):
        self._transcript.update(frame)

    @property
    def transcript_hash(self):
        return self._transcript.digest()


class StubClient(_StubParty):
    def start(self):
        frame = b"\x01ClientHello:" + ",".join(self.groups).encode()
        self._absorb(frame)
        self.state = "HELLO_SENT"
        return frame

    def handle(self, frame):
        self._absorb(frame)
        if b"chosen=x25519;" in frame and "x25519+lattice-toy" in self.groups \
                and self.groups == ["x25519+lattice-toy"]:
            self.state = "ABORTED"
            raise ValueError("downgrade refused: weaker group chosen")
        self.keys = {"client_finished_key": b"client-secret-material",
                     "app_key": b"shared-app-secret"}
        self.state = "ESTABLISHED"
        reply = b"\x03ClientFinished"
        self._absorb(reply)
        return reply


class StubServer(_StubParty):
    def handle(self, frame):
        self._absorb(frame)
        if self.state == "START":
            chosen = self.groups[0]
            self.state = "KEYS_DERIVED"
            self.keys = {"server_finished_key": b"server-secret-material",
                         "app_key": b"shared-app-secret"}
            reply = b"\x02ServerHello:chosen=" + chosen.encode() + b";Finished"
            self._absorb(reply)
            return reply
        self.state = "ESTABLISHED"
        return None


def run_stub_benchmarks(**overrides):
    kwargs = dict(kem=StubKem(), client_factory=StubClient,
                  server_factory=StubServer, trials=5,
                  handshake_trials=3, failure_trials=25)
    kwargs.update(overrides)
    return bench.run_benchmarks(**kwargs)


# --------------------------------------------------------------------------
# Benchmarks
# --------------------------------------------------------------------------

class BenchmarkSchemaTests(unittest.TestCase):
    def test_output_schema_and_measured_sizes(self):
        results = run_stub_benchmarks()
        self.assertEqual(results["schema"], "lattice-handshake-benchmarks")
        self.assertIn("TOY", results["toy_banner"])
        sizes = results["kem_sizes_bytes"]
        self.assertEqual(sizes["public_key_bytes"], StubKem.PK_BYTES)
        self.assertEqual(sizes["ciphertext_bytes"], StubKem.CT_BYTES)
        self.assertEqual(sizes["shared_secret_bytes"], StubKem.SS_BYTES)
        self.assertEqual(results["warnings"], [])
        for op in ("keygen", "encaps", "decaps", "handshake"):
            stats = results["latency_ms"][op]
            self.assertGreaterEqual(stats["median_ms"], 0)
            self.assertGreaterEqual(stats["p95_ms"], stats["min_ms"])
        wire = results["handshake_wire"]
        self.assertEqual(
            wire["total_bytes"],
            sum(f["bytes"] for f in wire["flights"]))
        self.assertEqual([f["direction"] for f in wire["flights"]],
                         ["client->server", "server->client",
                          "client->server"])
        json.dumps(results)  # must be JSON-serialisable

    def test_comparison_table_reference_values(self):
        rows = {r["name"]: r for r in run_stub_benchmarks()["size_comparison"]}
        toy = next(r for r in rows.values() if r["kind"] == "measured_toy")
        # Toy share = X25519 32 B + measured stub object sizes.
        self.assertEqual(toy["client_share_bytes"], 32 + StubKem.PK_BYTES)
        self.assertEqual(toy["server_share_bytes"], 32 + StubKem.CT_BYTES)
        self.assertEqual(rows["X25519 (classical only)"]["client_share_bytes"], 32)
        mlkem = rows["ML-KEM-768 (KEM only)"]
        self.assertEqual((mlkem["client_share_bytes"],
                          mlkem["server_share_bytes"]), (1184, 1088))
        self.assertIn("FIPS 203", mlkem["source"])
        hybrid = rows["X25519MLKEM768 (hybrid)"]
        self.assertEqual((hybrid["client_share_bytes"],
                          hybrid["server_share_bytes"]), (1216, 1120))
        self.assertIn("draft-ietf-tls-ecdhe-mlkem", hybrid["source"])
        tls = next(r for r in rows.values()
                   if r["kind"] == "approximate_reference")
        self.assertIsNone(tls["client_share_bytes"])
        self.assertIn("Approximate", tls["source"])

    def test_zero_failures_reports_upper_bound_not_zero(self):
        failure = run_stub_benchmarks(failure_trials=2000)[
            "decapsulation_failure_rate"]
        self.assertEqual((failure["failures"], failure["trials"]), (0, 2000))
        self.assertFalse(failure["below_contract_minimum"])
        self.assertGreater(failure["upper_bound_95"], 0)
        self.assertLess(failure["upper_bound_95"], 0.01)
        self.assertIn("not 'zero failure'", failure["summary"])
        self.assertIn("Analytic noise-bound", failure["analytic_discussion"])

    def test_failures_are_counted_with_interval(self):
        failure = bench.failure_rate(StubKem(fail_every=4), 40)
        self.assertEqual(failure["failures"], 10)
        lo, hi = failure["wilson_interval_95"]
        self.assertLess(lo, 0.25)
        self.assertGreater(hi, 0.25)
        self.assertTrue(failure["below_contract_minimum"])

    def test_swapped_tuple_order_is_disambiguated(self):
        swapped = SimpleNamespace(
            keygen=lambda: (b"S" * 72, b"P" * 40),
            encaps=lambda pk: (b"K" * 32, b"C" * 36),
            decaps=lambda sk, ct: b"K" * 32)
        pk, sk = bench.kem_keygen(swapped)
        self.assertEqual((len(pk), len(sk)), (40, 72))
        ct, ss = bench.kem_encaps(swapped, pk)
        self.assertEqual((len(ct), len(ss)), (36, 32))

    def test_missing_slice_a_is_a_clear_error(self):
        with self.assertRaises(MissingSliceError) as ctx:
            bench.load_kem("lattice.definitely_not_a_module")
        self.assertIn("refusing to fabricate", str(ctx.exception))

    def test_human_table_has_banner_and_references(self):
        table = bench.format_table(run_stub_benchmarks())
        self.assertIn("EDUCATIONAL TOY", table)
        self.assertIn("FIPS 203", table)
        self.assertIn("flight 1", table)


# --------------------------------------------------------------------------
# Trace
# --------------------------------------------------------------------------

class TraceSchemaTests(unittest.TestCase):
    def build_stub_trace(self):
        return trace_mod.build_trace(client_factory=StubClient,
                                     server_factory=StubServer)

    def test_recorded_trace_validates_and_establishes(self):
        trace = self.build_stub_trace()
        self.assertEqual(trace_mod.validate_trace(trace), [])
        self.assertFalse(trace["placeholder"])
        self.assertEqual(trace["status"], "recorded")
        self.assertTrue(trace["handshake"]["established"])
        self.assertGreater(trace["handshake"]["total_bytes"], 0)
        kinds = [s["kind"] for s in trace["handshake"]["steps"]]
        self.assertIn("key_schedule", kinds)
        self.assertIn("finished_verify", kinds)
        self.assertEqual(kinds[-1], "established")
        flight_steps = [s for s in trace["handshake"]["steps"]
                        if s["kind"] == "flight"]
        self.assertTrue(all(s["frame_bytes"] > 0 for s in flight_steps))
        self.assertTrue(all(
            re.fullmatch(r"[0-9a-f]{64}", s["transcript_hash_after"])
            for s in flight_steps))

    def test_trace_never_contains_raw_secrets(self):
        blob = json.dumps(self.build_stub_trace())
        for secret in ("client-secret-material", "server-secret-material",
                       "shared-app-secret"):
            self.assertNotIn(secret, blob)
            self.assertNotIn(secret.encode().hex(), blob)
        fingerprint = hashlib.sha256(b"shared-app-secret").hexdigest()
        self.assertIn(fingerprint, blob)  # fingerprint, labelled as such
        self.assertIn("fingerprint", blob)

    def test_downgrade_run_aborts(self):
        trace = self.build_stub_trace()
        downgrade = trace["downgrade_attack"]
        self.assertTrue(downgrade["aborted"])
        self.assertIn("downgrade", downgrade["abort_reason"].lower())
        self.assertEqual(downgrade["steps"][-1]["kind"], "abort")
        self.assertIn("ABORTED", downgrade["steps"][-1]["status_text"])

    def test_missing_slice_b_is_a_clear_error(self):
        with self.assertRaises(MissingSliceError) as ctx:
            trace_mod.load_handshake_module("lattice.definitely_not_a_module")
        self.assertIn("refusing to fabricate", str(ctx.exception))

    def test_placeholder_trace_is_honest(self):
        trace = trace_mod.placeholder_trace()
        self.assertEqual(trace_mod.validate_trace(trace), [])
        self.assertTrue(trace["placeholder"])
        self.assertIsNone(trace["handshake"]["established"])
        self.assertIsNone(trace["downgrade_attack"]["aborted"])
        for step in trace["handshake"]["steps"]:
            self.assertIsNone(step["frame_bytes"])
            self.assertIsNone(step["transcript_hash_after"])
            self.assertIn("Pending integration", step["status_text"])
        toy = trace["size_comparison"][0]
        self.assertEqual(toy["kind"], "measured_toy")
        self.assertIsNone(toy["client_share_bytes"])
        self.assertIn("pending integration", toy["source"])

    def test_shipped_trace_json_is_labelled_placeholder(self):
        shipped = json.loads((ROOT / "web" / "trace.json").read_text())
        # Until integration regenerates it, the shipped file must be the
        # placeholder. If a recorded trace has landed, it must validate
        # as recorded instead -- either way, never unlabelled numbers.
        self.assertEqual(trace_mod.validate_trace(shipped), [])
        if shipped["placeholder"]:
            self.assertEqual(shipped["status"],
                             "placeholder_pending_integration")

    def test_validate_trace_rejects_fabricated_placeholder(self):
        trace = trace_mod.placeholder_trace()
        trace["handshake"]["steps"][0]["frame_bytes"] = 999
        errors = trace_mod.validate_trace(trace)
        self.assertTrue(any("fabricated" in e for e in errors))


# --------------------------------------------------------------------------
# Web contract
# --------------------------------------------------------------------------

class WebContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (ROOT / "web" / "index.html").read_text()
        cls.css = (ROOT / "web" / "demo.css").read_text()
        cls.js = (ROOT / "web" / "demo.js").read_text()

    def test_toy_banner_prominent(self):
        self.assertIn("EDUCATIONAL TOY", self.html)
        self.assertIn("INSECURE", self.html)
        self.assertLess(self.html.index("EDUCATIONAL TOY"),
                        self.html.index("<main>"))

    def test_no_external_resources(self):
        for name, content in (("index.html", self.html),
                              ("demo.css", self.css),
                              ("demo.js", self.js)):
            self.assertNotIn("http://", content, name)
            self.assertNotIn("https://", content, name)
            self.assertNotIn("//cdn", content, name)
        self.assertNotIn("@import", self.css)
        self.assertNotIn("url(", self.css)
        # Only relative local assets are referenced.
        refs = re.findall(r'(?:src|href)="([^"]+)"', self.html)
        self.assertTrue(refs)
        for ref in refs:
            self.assertFalse(ref.startswith(("/", "data:")), ref)

    def test_loading_and_error_states_present(self):
        self.assertIn('id="loading"', self.html)
        self.assertIn("Loading handshake trace", self.html)
        self.assertIn('id="error"', self.html)
        self.assertIn("trace.json", self.js)
        self.assertIn("showError", self.js)

    def test_accessibility_contract(self):
        self.assertIn("aria-live", self.html)
        self.assertIn("prefers-reduced-motion", self.css)
        self.assertIn("prefers-reduced-motion", self.js)
        self.assertIn("ArrowRight", self.js)
        self.assertIn("ArrowLeft", self.js)
        # Status in words, not colour alone.
        self.assertIn("status_text", self.js)
        self.assertIn("PLACEHOLDER", self.js)
        self.assertIn("Recorded trace", self.js)


if __name__ == "__main__":
    unittest.main()
